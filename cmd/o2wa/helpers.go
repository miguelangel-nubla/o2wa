package o2wa

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	htmltemplate "html/template"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/grokify/go-pkce"
	"golang.org/x/oauth2"
)

// csrfFormField is the form field a plain HTML form posts the CSRF token in (scripts send the X-CSRF-Token header).
const csrfFormField = "csrfToken"

// loginState travels in the OAuth2 state parameter next to the random part, so a callback whose session data is
// gone (o2wa restarted, the login was started in another browser, the callback was reloaded) still knows where
// the user was going. It is not trusted: the redirect is checked to be local, and nothing else depends on it.
type loginState struct {
	Redirect string `json:"r"`
	Retry    bool   `json:"t,omitempty"` // this login already replaces a stale one: do not start another
}

func (app *Server) oauth2Start(w http.ResponseWriter, r *http.Request, redirectURL string, retry bool) {
	random, err := randString(16)
	if err != nil {
		handleError(w, "Internal error", http.StatusInternalServerError)
		return
	}
	nonce, err := randString(16)
	if err != nil {
		handleError(w, "Internal error", http.StatusInternalServerError)
		return
	}

	codeVerifier, err := pkce.NewCodeVerifier(96)
	if err != nil {
		handleError(w, "Internal error", http.StatusInternalServerError)
		return
	}

	redirectURL = localRedirect(redirectURL)
	state := encodeState(random, loginState{Redirect: redirectURL, Retry: retry})

	flowData := oauthFlowData{State: state, Nonce: nonce, Redirect: redirectURL, CodeVerifier: codeVerifier}
	app.sessionManager.Put(r.Context(), app.oauthKey, flowData)
	// Only callers without a login get here. Their session lives just long enough to log in: one request creates
	// one, so many of them must not stay for a day.
	app.sessionManager.SetDeadline(r.Context(), time.Now().Add(loginLifetime))

	codeChallenge := pkce.CodeChallengeS256(codeVerifier)

	authURL := app.config.AuthCodeURL(
		state,
		oidc.Nonce(nonce),
		oauth2.SetAuthURLParam(pkce.ParamCodeChallenge, codeChallenge),
		oauth2.SetAuthURLParam(pkce.ParamCodeChallengeMethod, pkce.MethodS256),
	)

	http.Redirect(w, r, authURL, http.StatusFound)
}

func encodeState(random string, s loginState) string {
	data, _ := json.Marshal(s) // a struct of a string and a bool always marshals
	return random + "." + base64.RawURLEncoding.EncodeToString(data)
}

func decodeState(state string) (loginState, error) {
	var s loginState
	_, encoded, ok := strings.Cut(state, ".")
	if !ok {
		return s, errors.New("state has no login data")
	}
	data, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return s, err
	}
	if err := json.Unmarshal(data, &s); err != nil {
		return s, err
	}
	s.Redirect = localRedirect(s.Redirect)
	return s, nil
}

// localRedirect returns target when it is a path on this server, "/" otherwise, so neither a crafted state nor a
// request URL can send the user to another site after the login.
func localRedirect(target string) string {
	if !strings.HasPrefix(target, "/") || strings.HasPrefix(target, "//") || strings.HasPrefix(target, "/\\") {
		return "/"
	}
	u, err := url.Parse(target)
	if err != nil || u.Scheme != "" || u.Host != "" {
		return "/"
	}
	return target
}

func (app *Server) setAuth(r *http.Request, data *authData) error {
	app.sessionManager.Put(r.Context(), app.sessionKey, *data) // a value: auth() reads one back, also within this request
	return nil
}

// auth returns the session's login, nil when the user is not logged in.
func (app *Server) auth(r *http.Request) *authData {
	data, ok := app.sessionManager.Get(r.Context(), app.sessionKey).(authData)
	if !ok {
		return nil
	}
	return &data
}

func (app *Server) csrfToken(r *http.Request) string {
	value := app.sessionManager.Get(r.Context(), app.csrfKey)
	if value != nil {
		csrfToken, ok := value.(string)
		if ok {
			return csrfToken
		}
	}

	b := make([]byte, 32)
	_, err := rand.Read(b)
	if err != nil {
		log.Fatal("Failed to generate CSRF token:", err)
	}

	csrfToken := base64.StdEncoding.EncodeToString(b)
	app.sessionManager.Put(r.Context(), app.csrfKey, csrfToken)

	return csrfToken
}

// validateCSRFToken accepts the token in the X-CSRF-Token header (fetch from the page's script) or in the
// csrfToken field of a form post (a plain form, so the browser itself handles the response, e.g. a file to open).
// The form must already be parsed.
func (app *Server) validateCSRFToken(r *http.Request) bool {
	sent := r.Header.Get("X-CSRF-Token")
	if sent == "" {
		sent = r.PostForm.Get(csrfFormField)
	}

	token, ok := app.sessionManager.Get(r.Context(), app.csrfKey).(string)
	return ok && token != "" && subtle.ConstantTimeCompare([]byte(token), []byte(sent)) == 1
}

func randString(nByte int) (string, error) {
	b := make([]byte, nByte)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// interstitialStyle is the look of o2wa's own pages (the question before a command, the link after a navigation
// from another site), close to the built-in command page.
//
// interstitialCSP is their policy: no script at all, nothing loaded, forms only to o2wa itself.
const interstitialCSP = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"

const interstitialStyle = `
body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
  background: black; color: white; padding: 20px; text-align: center; }
a, button { display: inline-block; margin-top: 20px; padding: 14px 28px; border: none; border-radius: 6px;
  background: #007bff; color: white; text-decoration: none; font: inherit; font-size: 1.1em; cursor: pointer; }
code { word-break: break-all; }
`

var continueTemplate = htmltemplate.Must(htmltemplate.New("continue").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Continue</title>
<style>` + interstitialStyle + `</style>
</head>
<body>
<p>You came here from another site or app.</p>
<a href="{{.}}">Continue to <code>{{.}}</code></a>
</body>
</html>
`))

// continuePage answers a navigation on which the browser withholds the session cookie with a link to target: the
// navigation the user starts from this page carries the cookie. A link the user has to follow, not a redirect or a
// script: the page of an endpoint that does not confirm runs its command on load, and another site must not be
// able to trigger that.
func continuePage(w http.ResponseWriter, target string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", interstitialCSP)
	w.Header().Set("Cache-Control", "no-store")
	if err := continueTemplate.Execute(w, localRedirect(target)); err != nil {
		log.Printf("continue page: %s", err)
	}
}

func handleError(w http.ResponseWriter, err string, code int) {
	http.Error(w, err, code)
}
