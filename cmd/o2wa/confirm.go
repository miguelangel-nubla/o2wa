package o2wa

import (
	"encoding/gob"
	htmltemplate "html/template"
	"log"
	"net/http"
	"time"
)

// confirmFormField is the form field with which o2wa's own question posts its "yes". A POST that carries it never
// runs the command.
const confirmFormField = "o2waConfirm"

// confirmationTTL is how long a "yes" waits for the page it leads to: the redirect that follows it, no more.
const confirmationTTL = time.Minute

// maxConfirmations bounds what a session holds for confirmations given and never used (pages closed half way).
const maxConfirmations = 32

// confirmation is one "yes" to o2wa's question for one URL (path and query), kept in the session. It is good for
// one page load, and that page load for one run: granted by the POST of the question, then the GET that serves the
// endpoint's page marks it PageServed, then the command POST uses it up. So the command cannot run more often than
// the user said yes, whoever wrote the page, and a reload of the page asks again.
type confirmation struct {
	At         time.Time
	PageServed bool
}

func init() {
	gob.Register(map[string]confirmation{})
}

func (app *Server) confirmations(r *http.Request) map[string]confirmation {
	stored, _ := app.sessionManager.Get(r.Context(), app.confirmKey).(map[string]confirmation)
	// A copy: the stored map belongs to the session, which other requests of the same session read meanwhile.
	c := make(map[string]confirmation, len(stored)+1)
	for k, v := range stored {
		c[k] = v
	}
	return c
}

func (app *Server) confirmationGrant(r *http.Request) {
	c := app.confirmations(r)
	if len(c) >= maxConfirmations {
		c = map[string]confirmation{}
	}
	c[r.URL.RequestURI()] = confirmation{At: time.Now()}
	app.sessionManager.Put(r.Context(), app.confirmKey, c)
}

// confirmationServePage reports whether the endpoint's page may be served for this GET: only right after a "yes".
// Any other state (none, expired, a page already served for it) is cleared, so the question comes again.
func (app *Server) confirmationServePage(r *http.Request) bool {
	c := app.confirmations(r)
	uri := r.URL.RequestURI()
	granted, ok := c[uri]
	if !ok {
		return false
	}
	fresh := !granted.PageServed && time.Since(granted.At) <= confirmationTTL
	if fresh {
		granted.PageServed = true
		c[uri] = granted
	} else {
		delete(c, uri)
	}
	app.sessionManager.Put(r.Context(), app.confirmKey, c)
	return fresh
}

// confirmationUse reports whether the command may run for this POST, and uses the confirmation up.
func (app *Server) confirmationUse(r *http.Request) bool {
	c := app.confirmations(r)
	uri := r.URL.RequestURI()
	granted, ok := c[uri]
	if !ok {
		return false
	}
	delete(c, uri)
	app.sessionManager.Put(r.Context(), app.confirmKey, c)
	return granted.PageServed
}

var confirmTemplate = htmltemplate.Must(htmltemplate.New("confirm").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Confirm</title>
<style>` + interstitialStyle + `</style>
</head>
<body>
<p>Are you sure you want to run <code>{{.Target}}</code>?</p>
<form method="post" action="{{.Target}}">
<input type="hidden" name="csrfToken" value="{{.CSRFToken}}">
<button name="` + confirmFormField + `" value="yes">Yes, run it</button>
</form>
</body>
</html>
`))

// confirmPage asks the question. The "yes" is a form post with the session's CSRF token, so only this page, shown
// to this user, can give it: no link, no other site and no script of the endpoint's own page.
func (app *Server) confirmPage(w http.ResponseWriter, r *http.Request) {
	noStore(w) // the page carries the session's CSRF token
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", interstitialCSP)
	err := confirmTemplate.Execute(w, struct{ Target, CSRFToken string }{localRedirect(r.URL.RequestURI()), app.csrfToken(r)})
	if err != nil {
		log.Printf("confirm page: %s", err)
	}
}
