package httpx

import (
	"html/template"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Cadoles/hydra-oidc-go/internal/flowstate"
	"github.com/Cadoles/hydra-oidc-go/internal/metrics"
)

// attemptParam marks the second attempt of a logout whose provider did not
// answer the first one; logoutWaitDelay is the time between the two.
const (
	attemptParam    = "attempt"
	logoutWaitDelay = 5 * time.Second
)

// checkProviderLogout reports why the browser must not be sent to the
// provider's logout, nil when it can (or when UPSTREAM_LOGOUT_CHECK is off).
func (s *Server) checkProviderLogout(r *http.Request) error {
	if !s.Config.UpstreamLogoutCheck {
		return nil
	}
	return s.Upstream.LogoutReachable(r.Context())
}

// statusClientGone is what a request nobody waits for any more is counted as
// (the 499 of nginx).
const statusClientGone = 499

// clientGone reports whether the browser gave the request up (a double click,
// a tab closed): the failure of the check says nothing of the provider then.
func (s *Server) clientGone(w http.ResponseWriter, r *http.Request) bool {
	if r.Context().Err() == nil {
		return false
	}
	w.WriteHeader(statusClientGone)
	return true
}

// leaveProviderSession records that the provider's session may stay open: the
// failure mark, and for /logout/retry the id_token, renewed to last as long.
func (s *Server) leaveProviderSession(w http.ResponseWriter, idToken string) {
	if s.Config.LogoutRetryReturnURL != "" {
		if err := s.Flow.SetSession(w, idToken); err != nil {
			s.Logger.Error("could not keep the session for a retry", "err", err)
		}
	}
	s.markLogoutFailed(w)
}

// sendToProviderLogout sends the browser to the provider's logout; ls is
// completed with the state that its return must carry. The failure mark is set
// before leaving, and cleared at the return: the provider tells nobody when it
// does not complete a logout. On an error, nothing is answered yet.
func (s *Server) sendToProviderLogout(w http.ResponseWriter, r *http.Request, idToken string, ls flowstate.LogoutState) error {
	ls.State = flowstate.RandString(24)
	if err := s.Flow.SetLogout(w, ls); err != nil {
		return err
	}
	s.leaveProviderSession(w, idToken)
	s.Metrics.ProviderLogout(metrics.LogoutSent)
	s.Logger.Debug("logout through the provider", "challenge", ls.LogoutChallenge, "retry", ls.Retry)
	http.Redirect(w, r, s.Upstream.LogoutURL(idToken, ls.State, s.Config.BaseURL+s.Config.LogoutCallbackPath), http.StatusSeeOther)
	return nil
}

// logoutWithoutProvider accepts Hydra's logout although the provider's session
// is still open.
func (s *Server) logoutWithoutProvider(w http.ResponseWriter, r *http.Request, challenge, idToken string, cause error) {
	s.Metrics.ProviderLogout(metrics.LogoutUnreachable)
	s.logError(http.StatusBadGateway, "provider unreachable twice, its session is left open", cause)
	s.leaveProviderSession(w, idToken)
	redirect, err := s.Hydra.AcceptLogout(r.Context(), challenge)
	if err != nil {
		s.hydraFailed(w, r, "could not accept logout", err)
		return
	}
	s.Logger.Info("logout accepted, without the provider", "challenge", challenge)
	http.Redirect(w, r, redirect, http.StatusSeeOther)
}

// logoutRetry handles GET /logout/retry: the logout of the provider, and
// Hydra's with it when the provider never returned from the first one, which
// left it waiting. Without an answer from the provider, or an id_token to
// hand it, the user goes back with the failure mark untouched.
func (s *Server) logoutRetry(w http.ResponseWriter, r *http.Request) {
	idToken, _ := s.Flow.ReadSession(r)
	if idToken == "" || !s.Upstream.CanLogout() {
		s.Logger.Info("no provider session to end on retry")
		http.Redirect(w, r, s.Config.LogoutRetryReturnURL, http.StatusSeeOther)
		return
	}
	if err := s.checkProviderLogout(r); err != nil {
		if s.clientGone(w, r) {
			return
		}
		s.Metrics.ProviderLogout(metrics.LogoutUnreachable)
		s.Logger.Warn("provider unreachable on a logout retry", "err", err)
		http.Redirect(w, r, s.Config.LogoutRetryReturnURL, http.StatusSeeOther)
		return
	}
	ls := flowstate.LogoutState{Retry: true}
	if pending, err := s.Flow.ReadLogout(r); err == nil {
		ls.LogoutChallenge = pending.LogoutChallenge
	}
	if err := s.sendToProviderLogout(w, r, idToken, ls); err != nil {
		s.errorRedirect(w, r, http.StatusInternalServerError, "could not set logout state", err)
	}
}

// logoutRetried ends a retry the provider returned from. Its session is ended:
// a logout that Hydra no longer knows is no error for the user.
func (s *Server) logoutRetried(w http.ResponseWriter, r *http.Request, ls *flowstate.LogoutState) {
	s.Flow.ClearLogout(w)
	s.Flow.ClearSession(w)
	to := s.Config.LogoutRetryReturnURL
	if ls.LogoutChallenge != "" {
		redirect, err := s.Hydra.AcceptLogout(r.Context(), ls.LogoutChallenge)
		if err != nil {
			s.Logger.Warn("could not accept the logout left waiting", "challenge", ls.LogoutChallenge, "err", err)
		} else {
			to = redirect
		}
	}
	s.Logger.Info("provider logout completed on retry", "challenge", ls.LogoutChallenge)
	http.Redirect(w, r, to, http.StatusSeeOther)
}

func (s *Server) markLogoutFailed(w http.ResponseWriter) {
	s.setLogoutFailed(w, "1", int(s.Config.SessionTTL.Seconds()))
}

func (s *Server) clearLogoutFailed(w http.ResponseWriter) { s.setLogoutFailed(w, "", -1) }

func (s *Server) setLogoutFailed(w http.ResponseWriter, value string, maxAge int) {
	if s.Config.LogoutFailedCookie == "" {
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     s.Config.LogoutFailedCookie,
		Value:    value,
		Path:     "/",
		HttpOnly: true,
		Secure:   s.Config.HTTPS(),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   maxAge,
	})
}

var waitPage = template.Must(template.New("wait").Parse(`<!DOCTYPE html>
<html lang="{{.Lang}}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="refresh" content="{{.Delay}};url={{.Next}}">
<title>{{.Title}}</title>
</head>
<body style="font-family:sans-serif;max-width:36rem;margin:4rem auto;padding:0 1rem">
<h1>{{.Title}}</h1>
<p role="status">{{.Message}}</p>
<p><a href="{{.Next}}">{{.Link}}</a></p>
</body>
</html>
`))

type waitText struct{ Lang, Title, Message, Link string }

var waitTexts = map[string]waitText{
	"en": {"en", "Signing out", "The identity service is not answering. A new attempt starts in a few seconds, do not close this page.", "Try again now"},
	"fr": {"fr", "Déconnexion en cours", "Le service d'identité ne répond pas. Un nouvel essai démarre dans quelques secondes, ne fermez pas cette page.", "Réessayer maintenant"},
}

// logoutWait answers a page that asks for the second attempt by itself: the
// wait is the browser's, no request is held open.
func (s *Server) logoutWait(w http.ResponseWriter, r *http.Request, challenge string) {
	text := waitTexts["en"]
	if strings.HasPrefix(strings.ToLower(r.Header.Get("Accept-Language")), "fr") {
		text = waitTexts["fr"]
	}
	next := url.Values{"logout_challenge": {challenge}, attemptParam: {"2"}}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	err := waitPage.Execute(w, struct {
		waitText
		Delay int
		Next  string
	}{text, int(logoutWaitDelay.Seconds()), s.Config.BaseURL + LogoutPath + "?" + next.Encode()})
	if err != nil {
		s.Logger.Error("could not write the wait page", "err", err)
	}
}
