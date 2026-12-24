package o2wa

import (
	"fmt"
	"net/http"
	"net/url"
	"testing"
	"time"
)

func TestSessionStoreIsBounded(t *testing.T) {
	s := newSessionStore(3)
	now := time.Now()
	s.Commit("user", []byte("u"), now.Add(24*time.Hour))
	for i := 0; i < 10; i++ {
		s.Commit(fmt.Sprintf("anon-%d", i), []byte("a"), now.Add(time.Duration(i+1)*time.Minute))
	}
	if n := s.len(); n != 3 {
		t.Fatalf("store holds %d sessions, want 3", n)
	}
	if _, found, _ := s.Find("user"); !found {
		t.Fatal("the session that expires last was evicted")
	}
	if _, found, _ := s.Find("anon-9"); !found {
		t.Fatal("the newest session is not stored")
	}
	if _, found, _ := s.Find("anon-0"); found {
		t.Fatal("the session that expires first was kept")
	}

	// an existing session is updated in place, an expired one is not found and gives its place
	s.Commit("user", []byte("u2"), now.Add(24*time.Hour))
	if b, _, _ := s.Find("user"); string(b) != "u2" || s.len() != 3 {
		t.Fatalf("update: got %q with %d sessions", b, s.len())
	}
	s.Commit("gone", []byte("g"), now.Add(-time.Second))
	if _, found, _ := s.Find("gone"); found {
		t.Fatal("an expired session was found")
	}
	s.Commit("next", []byte("n"), now.Add(time.Hour))
	if _, found, _ := s.Find("user"); !found || s.len() != 3 {
		t.Fatal("the expired session did not give its place")
	}
}

// maxAge returns the Max-Age of the session cookie the response sets, -1 when it sets none.
func maxAge(resp *http.Response) int {
	for _, c := range resp.Cookies() {
		if c.Name == "__Host-session" {
			return c.MaxAge
		}
	}
	return -1
}

func TestSessionLivesShortUntilLogin(t *testing.T) {
	f := newFakeIssuer(t)
	f.groups = []string{"admins"}
	app := NewServer("client", "secret", f.srv.URL, "https://app/callback")
	srv, client := serve(t, app, nil)

	resp, err := client.Get(srv.URL + "/cmd?x=1")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if age := maxAge(resp); age < 590 || age > 600 {
		t.Fatalf("session before the login: Max-Age %d, want about 600", age)
	}
	auth, _ := url.Parse(resp.Header.Get("Location"))
	f.nonce = auth.Query().Get("nonce")

	resp, err = client.Get(callback(srv.URL, auth.Query().Get("state"), "code", "code-1"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("callback: got %d", resp.StatusCode)
	}
	if age := maxAge(resp); age < 86390 || age > 86400 {
		t.Fatalf("session after the login: Max-Age %d, want about 86400", age)
	}

	// a page with no login and no login started (a visit from another site) creates no session at all
	req, _ := http.NewRequest("GET", srv.URL+"/cmd", nil)
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	resp, err = client.Transport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if age := maxAge(resp); age != -1 {
		t.Fatalf("the Continue page set a session cookie (Max-Age %d)", age)
	}
}
