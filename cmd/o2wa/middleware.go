package o2wa

import (
	"log"
	"net/http"
	"time"
)

func (app *Server) AuthMiddleware(requiredGroups []string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		userInfo := app.auth(r)
		if userInfo != nil && time.Now().Unix() >= userInfo.IDTokenClaims.Exp {
			// Claims are only as fresh as the ID token: renew them, or log in again.
			if err := app.refreshAuth(r, userInfo); err != nil {
				log.Printf("%s: session refresh failed, new login required: %s", userInfo.IDTokenClaims.PreferredUsername, err)
				app.sessionManager.Remove(r.Context(), app.sessionKey)
				userInfo = nil
			} else {
				userInfo = app.auth(r)
			}
		}
		if userInfo == nil {
			if r.Method != http.MethodGet {
				// A command POST comes from the page's script, which cannot follow a login redirect.
				http.Error(w, "Session expired: reload the page to log in again", http.StatusUnauthorized)
				return
			}
			if r.Header.Get("Sec-Fetch-Site") == "cross-site" {
				// The browser withholds the SameSite=Strict session cookie for the whole navigation, the redirects
				// of a login included, so a login started now could not finish (and a user who is logged in looks
				// logged out). A link the user follows on this page is a navigation of this site: the cookie comes.
				continuePage(w, r.URL.RequestURI())
				return
			}
			app.oauth2Start(w, r, r.URL.RequestURI(), false)
			return
		}

		if !app.requireGroups(userInfo, requiredGroups) {
			http.Error(w, "Forbidden: insufficient group permissions", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	}
}

func (a *Server) SessionMiddleware(handler http.Handler) http.Handler {
	return a.sessionManager.LoadAndSave(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// No page may be framed: a page of another site (or of a sibling host, which SameSite=Strict lets through)
		// cannot overlay the confirmation of a command.
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Security-Policy", "frame-ancestors 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		// A URL here may carry values for a command in its query: it is not told to the sites a page links to.
		w.Header().Set("Referrer-Policy", "same-origin")
		// A window of another site that opened this one (or was opened by it) keeps no handle on it.
		w.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
		handler.ServeHTTP(w, r)
	}))
}
