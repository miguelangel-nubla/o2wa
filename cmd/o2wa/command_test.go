package o2wa

import (
	"context"
	"html"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

var yes, no = true, false

// endpointServer serves public endpoints at their paths, plus a page whose template prints the CSRF token. An
// endpoint that does not say runs without the question (Confirm false), so each test is about one thing.
func endpointServer(t *testing.T, endpoints ...Endpoint) (*httptest.Server, *http.Client, string) {
	t.Helper()
	f := newFakeIssuer(t)
	app := NewServer("client", "secret", f.srv.URL, "https://app/callback")
	page := filepath.Join(t.TempDir(), "page.html")
	os.WriteFile(page, []byte(`<p id="csrf">{{.CSRFToken}}</p><p id="x">{{.GET.x}}</p>`), 0o600)

	mux := http.NewServeMux()
	mux.HandleFunc("/page", app.Handler(Endpoint{Path: "/page", Public: true, Command: []string{"true"}, HTMLFile: page, Confirm: &no}))
	for _, e := range endpoints {
		if e.Confirm == nil {
			e.Confirm = &no
		}
		if e.HTMLFile == "page" {
			e.HTMLFile = page
		}
		mux.HandleFunc(e.Path, app.Handler(e))
	}
	srv := httptest.NewTLSServer(app.SessionMiddleware(mux))
	t.Cleanup(srv.Close)
	client := srv.Client()
	client.Jar, _ = cookiejar.New(nil)
	client.Timeout = 10 * time.Second // a hung command fails the test instead of blocking it

	_, body := get(t, client, srv.URL+"/page")
	m := regexp.MustCompile(`<p id="csrf">([^<]*)</p>`).FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no CSRF token in the page: %q", body)
	}
	return srv, client, html.UnescapeString(m[1])
}

func run(t *testing.T, client *http.Client, u, token string, form url.Values) (*http.Response, string) {
	t.Helper()
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, u, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if token != "" {
		req.Header.Set("X-CSRF-Token", token)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, string(body)
}

func TestPageEscapesRequestValues(t *testing.T) {
	srv, client, _ := endpointServer(t)
	resp, body := get(t, client, srv.URL+"/page?x="+url.QueryEscape(`<script>alert(1)</script>`))
	if strings.Contains(body, "<script>") || !strings.Contains(body, "&lt;script&gt;") {
		t.Errorf("GET value not escaped: %q", body)
	}
	if resp.Header.Get("Content-Type") != "text/html; charset=utf-8" || resp.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("page headers: %v", resp.Header)
	}
}

func TestPublicCommandWithoutLogin(t *testing.T) {
	srv, client, token := endpointServer(t, Endpoint{Path: "/hello", Public: true, Command: []string{"echo", "hi"}})
	resp, body := run(t, client, srv.URL+"/hello", token, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"text":"hi"`) {
		t.Fatalf("public command: got %d %q", resp.StatusCode, body)
	}
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("command output may be cached: %v", resp.Header)
	}
	if resp, _ := run(t, client, srv.URL+"/hello", "wrong", nil); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("wrong CSRF token: got %d, want 400", resp.StatusCode)
	}
	req, _ := http.NewRequest(http.MethodPut, srv.URL+"/hello", nil)
	if resp, err := client.Do(req); err != nil || resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("PUT: got %v %v, want 405", resp.StatusCode, err)
	}
}

func TestConfirmation(t *testing.T) {
	// The same rules with the built-in page, with a page of the endpoint's own, and when the setting is left out.
	srv, client, token := endpointServer(t,
		Endpoint{Path: "/builtin", Public: true, Command: []string{"echo", "ran {{.GET.x}}"}, Confirm: &yes},
		Endpoint{Path: "/custom", Public: true, Command: []string{"echo", "ran {{.GET.x}}"}, Confirm: &yes, HTMLFile: "page"},
		Endpoint{Path: "/off", Public: true, Command: []string{"echo", "ran"}, HTMLFile: "page"})
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if !(Endpoint{}).confirms() {
		t.Error("an endpoint without the setting does not confirm")
	}

	for _, path := range []string{"/builtin", "/custom"} {
		u := srv.URL + path + "?x=1"
		refused := func(when string) {
			t.Helper()
			if resp, body := run(t, client, u, token, nil); resp.StatusCode != http.StatusForbidden || strings.Contains(body, "ran") {
				t.Errorf("%s: command POST %s: got %d %q, want 403", path, when, resp.StatusCode, body)
			}
		}
		asks := func(when string) {
			t.Helper()
			resp, body := get(t, client, u)
			if !strings.Contains(body, "Are you sure you want to run") || !strings.Contains(body, `action="`+path+`?x=1"`) ||
				strings.Contains(body, `id="csrf"`) || strings.Contains(body, "fetch(") {
				t.Errorf("%s: GET %s: got %q, want the question and not the endpoint's page", path, when, body)
			}
			if resp.Header.Get("Cache-Control") != "no-store" {
				t.Errorf("%s: the question may be cached: %v", path, resp.Header)
			}
		}
		say := func(form url.Values) *http.Response {
			t.Helper()
			resp, _ := run(t, client, u, "", form)
			return resp
		}

		refused("without a confirmation")
		asks("at first")
		refused("after the question was only shown")

		// The yes needs the CSRF token, and runs nothing itself.
		if resp := say(url.Values{confirmFormField: {"yes"}, "csrfToken": {"wrong"}}); resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: yes with a wrong token: got %d, want 400", path, resp.StatusCode)
		}
		resp := say(url.Values{confirmFormField: {"yes"}, "csrfToken": {token}})
		if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != path+"?x=1" {
			t.Fatalf("%s: yes: got %d %q, want a redirect to the page", path, resp.StatusCode, resp.Header.Get("Location"))
		}
		// Yes alone does not let a POST through: the page has to be served first, and the yes is gone then.
		refused("right after the yes, without the page")
		asks("after a refused run")

		// Yes, page, one run.
		say(url.Values{confirmFormField: {"yes"}, "csrfToken": {token}})
		// It is for this URL only.
		if resp, body := run(t, client, srv.URL+path+"?x=2", token, nil); resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s: another query: got %d %q, want 403", path, resp.StatusCode, body)
		}
		if _, body := get(t, client, srv.URL+path+"?x=2"); !strings.Contains(body, "Are you sure") {
			t.Errorf("%s: another query: got %q, want the question", path, body)
		}
		head, _ := http.NewRequest(http.MethodHead, u, nil)
		if resp, err := client.Do(head); err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: HEAD: %v %v", path, resp, err)
		}
		if _, body := get(t, client, u); strings.Contains(body, "Are you sure") {
			t.Fatalf("%s: GET after the yes: got the question again: %q", path, body)
		}
		if resp, body := run(t, client, u, token, nil); resp.StatusCode != http.StatusOK || !strings.Contains(body, `"text":"ran 1"`) {
			t.Fatalf("%s: confirmed run: got %d %q", path, resp.StatusCode, body)
		}
		refused("a second time")
		asks("after the run")

		// Yes, page, and the page again (a reload): the question again, and no run left over.
		say(url.Values{confirmFormField: {"yes"}, "csrfToken": {token}})
		get(t, client, u)
		asks("on a reload")
		refused("after a reload")
	}

	// confirm: false: the page at once, and every POST runs.
	if _, body := get(t, client, srv.URL+"/off"); !strings.Contains(body, `id="csrf"`) {
		t.Errorf("confirm off: got %q, want the endpoint's page", body)
	}
	for i := 0; i < 2; i++ {
		if resp, body := run(t, client, srv.URL+"/off", token, nil); resp.StatusCode != http.StatusOK || !strings.Contains(body, `"text":"ran"`) {
			t.Errorf("confirm off: run %d: got %d %q", i, resp.StatusCode, body)
		}
	}
}

func TestConfirmationIsPerSession(t *testing.T) {
	srv, client, token := endpointServer(t, Endpoint{Path: "/c", Public: true, Command: []string{"echo", "ran"}, Confirm: &yes})
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	// Another browser's yes is not this one's.
	run(t, client, srv.URL+"/c", "", url.Values{confirmFormField: {"yes"}, "csrfToken": {token}})
	other := srv.Client()
	otherJar, _ := cookiejar.New(nil)
	other = &http.Client{Transport: other.Transport, Jar: otherJar}
	if _, body := get(t, other, srv.URL+"/c"); !strings.Contains(body, "Are you sure") {
		t.Errorf("another session: got %q, want the question", body)
	}
	if _, body := get(t, client, srv.URL+"/c"); strings.Contains(body, "Are you sure") {
		t.Errorf("the session that said yes: got the question: %q", body)
	}
}

func TestFormPostWithCSRFField(t *testing.T) {
	srv, client, token := endpointServer(t,
		Endpoint{Path: "/echo", Public: true, Command: []string{"echo", "{{.POST.name}}|{{.POST.csrfToken}}|{{.GET.none}}"}})
	resp, body := run(t, client, srv.URL+"/echo", "", url.Values{"csrfToken": {token}, "name": {"value"}})
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"text":"value|\u003cno value\u003e|\u003cno value\u003e"`) {
		t.Errorf("form post: got %d %q, want the POST value, no token, <no value> for missing ones", resp.StatusCode, body)
	}
	if resp, _ := run(t, client, srv.URL+"/echo", "", url.Values{"csrfToken": {"wrong"}}); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("form post with a wrong token: got %d, want 400", resp.StatusCode)
	}
}

func TestLongOutputLineStopsTheStream(t *testing.T) {
	// A 3 MB line: over the limit, so stdout stops with an error, nothing of it is shown as a line, and the command
	// still finishes (its output is read to the end) while stderr keeps flowing.
	srv, client, token := endpointServer(t, Endpoint{Path: "/long", Public: true,
		Command: []string{"sh", "-c", `echo before; head -c 3000000 /dev/zero | tr '\0' a; echo; echo after; echo err >&2`}})
	resp, body := run(t, client, srv.URL+"/long", token, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"text":"before"`) ||
		!strings.Contains(body, "stdout line longer than 1048576 bytes") || !strings.Contains(body, `"text":"err"`) {
		t.Errorf("long line: got %d %q", resp.StatusCode, body[:min(len(body), 600)])
	}
	if strings.Contains(body, "aaaa") || strings.Contains(body, `"text":"after"`) {
		t.Errorf("output after the long line was passed on")
	}
}

func TestBinaryOutput(t *testing.T) {
	srv, client, token := endpointServer(t,
		Endpoint{Path: "/file", Public: true, BinaryOutput: true, ContentType: "application/x-test", FileName: "my file.bin",
			Command: []string{"sh", "-c", `head -c 300000 /dev/zero >&2; printf data`}},
		Endpoint{Path: "/fail", Public: true, BinaryOutput: true, FileName: "f.bin", Command: []string{"sh", "-c", `echo nope >&2; exit 3`}})

	// 300 KB on stderr would fill the pipe and block the command if nobody read it.
	resp, body := run(t, client, srv.URL+"/file", token, nil)
	if resp.StatusCode != http.StatusOK || body != "data" {
		t.Fatalf("binary output: got %d %q", resp.StatusCode, body)
	}
	if ct, cd := resp.Header.Get("Content-Type"), resp.Header.Get("Content-Disposition"); ct != "application/x-test" ||
		cd != `attachment; filename="my file.bin"` {
		t.Errorf("binary headers: Content-Type %q, Content-Disposition %q", ct, cd)
	}

	resp, body = run(t, client, srv.URL+"/fail", token, nil)
	if resp.StatusCode != http.StatusInternalServerError || !strings.Contains(body, "exit status 3") {
		t.Errorf("failing binary command: got %d %q, want 500", resp.StatusCode, body)
	}
	if cd := resp.Header.Get("Content-Disposition"); cd != "" {
		t.Errorf("failing binary command: the error would be saved as a file (Content-Disposition %q)", cd)
	}
}

func TestTimeoutKillsTheCommand(t *testing.T) {
	// The sleep child keeps the pipes open after sh is killed: the request must end anyway.
	srv, client, token := endpointServer(t,
		Endpoint{Path: "/slow", Public: true, Timeout: "300ms", Command: []string{"sh", "-c", "echo started; sleep 30; echo done"}},
		Endpoint{Path: "/slowfile", Public: true, BinaryOutput: true, FileName: "f.bin", Timeout: "300ms", Command: []string{"sh", "-c", "sleep 30"}})
	resp, body := run(t, client, srv.URL+"/slow", token, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"text":"started"`) ||
		!strings.Contains(body, "command timed out after 300ms") || strings.Contains(body, `"text":"done"`) {
		t.Errorf("timeout: got %d %q", resp.StatusCode, body)
	}
	resp, body = run(t, client, srv.URL+"/slowfile", token, nil)
	if resp.StatusCode != http.StatusInternalServerError || !strings.Contains(body, "timed out after 300ms") {
		t.Errorf("binary timeout: got %d %q, want 500", resp.StatusCode, body)
	}
	if err := (Endpoint{Path: "/x", Timeout: "soon"}).Validate(); err == nil {
		t.Errorf("an invalid timeout must fail validation")
	}
}

func TestResponsesHideCredentialsAndForbidFraming(t *testing.T) {
	srv, client, _ := endpointServer(t)
	resp, _ := get(t, client, srv.URL+"/page")
	if resp.Header.Get("X-Frame-Options") != "DENY" || !strings.Contains(resp.Header.Get("Content-Security-Policy"), "frame-ancestors 'none'") ||
		resp.Header.Get("X-Content-Type-Options") != "nosniff" || resp.Header.Get("Referrer-Policy") != "same-origin" ||
		resp.Header.Get("Cross-Origin-Opener-Policy") != "same-origin" {
		t.Errorf("page headers: %v", resp.Header)
	}
	// o2wa's own pages run no script and load nothing.
	srv, client, _ = endpointServer(t, Endpoint{Path: "/c", Public: true, Command: []string{"true"}, Confirm: &yes})
	resp, _ = get(t, client, srv.URL+"/c")
	if csp := resp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'none'") ||
		!strings.Contains(csp, "form-action 'self'") || !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Errorf("confirm page policy: %q", csp)
	}
	app := NewServer("client", "secret", newFakeIssuer(t).srv.URL, "https://app/callback")
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Cookie", "__Host-session=abc")
	req.Header.Set("Authorization", "Bearer abc")
	req.Header.Set("X-Other", "kept")
	var vars templateVariables
	app.SessionMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		vars = app.templateVariables(w, r)
	})).ServeHTTP(httptest.NewRecorder(), req)
	if _, ok := vars.HTTPRequestHeaders["Cookie"]; ok || vars.HTTPRequestHeaders["Authorization"] != "" || vars.HTTPRequestHeaders["X-Other"] != "kept" {
		t.Errorf("request headers given to templates: %v", vars.HTTPRequestHeaders)
	}
}
