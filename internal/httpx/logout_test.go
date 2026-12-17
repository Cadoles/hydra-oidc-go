package httpx

import (
	"bytes"
	"context"
	"errors"
	"html"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Cadoles/hydra-oidc-go/internal/config"
	"github.com/Cadoles/hydra-oidc-go/internal/oidctest"
)

const (
	siteURL = "https://app.test/"
	appURL  = "https://app.test/auth/oidc"
)

// logoutProvider is a provider whose logout endpoint answers status, or drops
// the connection when status is 0, after delay.
type logoutProvider struct {
	url    string
	status atomic.Int32
	delay  atomic.Int64
	probes atomic.Int32
}

func newLogoutProvider(t *testing.T) *logoutProvider {
	p := &logoutProvider{}
	p.status.Store(http.StatusBadRequest)
	mux := http.NewServeMux()
	mux.HandleFunc("/down", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) })
	mux.HandleFunc("/session/end", func(w http.ResponseWriter, r *http.Request) {
		p.probes.Add(1)
		if r.URL.RawQuery != "" {
			t.Errorf("the check must send nothing of the user: %q", r.URL.RawQuery)
		}
		select {
		case <-time.After(time.Duration(p.delay.Load())):
		case <-r.Context().Done():
		}
		status := int(p.status.Load())
		if status == 0 {
			panic(http.ErrAbortHandler)
		}
		w.Header().Set("Location", "/down")
		w.WriteHeader(status)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	p.url = srv.URL + "/session/end"
	return p
}

// configure turns the three settings on, for an app behind /auth/oidc.
func (p *logoutProvider) configure(cfg *config.Config) {
	cfg.BaseURL = appURL
	cfg.CookiePath = "/auth/oidc"
	cfg.OIDCLogoutEndpoint = p.url + "?%s"
	cfg.UpstreamLogoutCheck = true
	cfg.LogoutFailedCookie = "logout_failed"
	cfg.LogoutRetryReturnURL = siteURL
	cfg.SessionTTL = time.Hour
}

type reports struct{ n int }

func (r *reports) Capture(error) { r.n++ }

// logoutBrowser is a browser in front of the app and of its proxy.
type logoutBrowser struct {
	t        *testing.T
	s        *Server
	h        http.Handler
	fh       *fakeHydra
	idp      *logoutProvider
	jar      *cookiejar.Jar
	logs     bytes.Buffer
	reported reports
}

// newLogoutBrowser returns a browser that holds an id_token of the provider.
func newLogoutBrowser(t *testing.T, mutate func(*config.Config)) *logoutBrowser {
	t.Helper()
	b := &logoutBrowser{t: t, fh: &fakeHydra{errs: map[string]error{}}, idp: newLogoutProvider(t)}
	s, flow := newServer(t, b.fh, func(cfg *config.Config) {
		b.idp.configure(cfg)
		if mutate != nil {
			mutate(cfg)
		}
	})
	b.open(s)
	seed := httptest.NewRecorder()
	if err := flow.SetSession(seed, "ID_TOKEN"); err != nil {
		t.Fatal(err)
	}
	b.keep("/login", seed)
	return b
}

func (b *logoutBrowser) open(s *Server) {
	s.Logger = slog.New(slog.NewTextHandler(&b.logs, nil))
	s.Reporter = &b.reported
	b.jar, _ = cookiejar.New(nil)
	b.s, b.h = s, s.Routes()
}

func address(target string) *url.URL {
	u, _ := url.Parse(appURL + target)
	return u
}

func (b *logoutBrowser) keep(target string, rec *httptest.ResponseRecorder) {
	b.jar.SetCookies(address(target), rec.Result().Cookies())
}

func (b *logoutBrowser) get(target string) *httptest.ResponseRecorder {
	b.t.Helper()
	return b.getContext(context.Background(), target)
}

func (b *logoutBrowser) getContext(ctx context.Context, target string) *httptest.ResponseRecorder {
	b.t.Helper()
	req := httptest.NewRequest(http.MethodGet, target, nil).WithContext(ctx)
	req.Header.Set("Accept-Language", "fr-FR,fr;q=0.9")
	for _, c := range b.jar.Cookies(address(target)) {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	b.h.ServeHTTP(rec, req)
	if ctx.Err() == nil {
		b.keep(target, rec)
	}
	return rec
}

// has reports whether the app would receive the cookie.
func (b *logoutBrowser) has(name string) bool {
	for _, c := range b.jar.Cookies(address("/logout")) {
		if c.Name == name {
			return true
		}
	}
	return false
}

// warned reports whether the site would receive the mark; it must receive no
// other cookie.
func (b *logoutBrowser) warned() bool {
	b.t.Helper()
	u, _ := url.Parse(siteURL)
	cookies := b.jar.Cookies(u)
	for _, c := range cookies {
		if c.Name != "logout_failed" {
			b.t.Errorf("the site must not receive %s", c.Name)
		}
	}
	return len(cookies) == 1
}

// state checks that rec leaves for the provider, and returns the state sent.
func (b *logoutBrowser) state(rec *httptest.ResponseRecorder) string {
	b.t.Helper()
	u, _ := url.Parse(rec.Header().Get("Location"))
	if rec.Code != http.StatusSeeOther || u.Path != "/session/end" || u.Query().Get("id_token_hint") == "" ||
		u.Query().Get("post_logout_redirect_uri") != appURL+"/logout/callback" {
		b.t.Fatalf("want the provider's logout, got %d %q", rec.Code, u)
	}
	return url.QueryEscape(u.Query().Get("state"))
}

func (b *logoutBrowser) goesTo(rec *httptest.ResponseRecorder, want string) {
	b.t.Helper()
	if got := rec.Header().Get("Location"); rec.Code != http.StatusSeeOther || got != want {
		b.t.Errorf("got %d %q, want %q", rec.Code, got, want)
	}
}

func (b *logoutBrowser) counts(sent, returned, unreachable string) {
	b.t.Helper()
	rec := httptest.NewRecorder()
	b.h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	for step, want := range map[string]string{"sent": sent, "returned": returned, "unreachable": unreachable} {
		if line := `provider_logouts_total{step="` + step + `"} ` + want + "\n"; !strings.Contains(rec.Body.String(), line) {
			b.t.Errorf("want %s", line)
		}
	}
}

func TestLogoutMarkedUntilTheProviderReturns(t *testing.T) {
	b := newLogoutBrowser(t, nil)
	b.counts("0", "0", "0")

	rec := b.get("/logout?logout_challenge=l1")
	state := b.state(rec)
	mark, session := setCookie(rec, "logout_failed"), setCookie(rec, "oidc_session")
	if !b.warned() || !mark.HttpOnly || !mark.Secure || mark.MaxAge != 3600 {
		t.Fatalf("the mark must be set before leaving, for the whole host: %+v", mark)
	}
	if session == nil || session.MaxAge != mark.MaxAge {
		t.Errorf("the id_token must last as long as the mark: %+v", session)
	}

	if b.get("/logout/callback?state=forged"); !b.warned() {
		t.Error("a forged return must leave the mark")
	}
	b.goesTo(b.get("/logout/callback?state="+state), "https://hydra/after-logout")
	if b.fh.logoutAccepted != "l1" {
		t.Errorf("accepted %q", b.fh.logoutAccepted)
	}
	if b.warned() || b.has("oidc_session") || b.has("oidc_logout") {
		t.Error("nothing must be left once the provider returned")
	}
	b.counts("1", "1", "0")
}

// The provider returned: its session is ended, even if Hydra then fails, and
// the page loaded again is not another return.
func TestLogoutReturnWhenHydraFails(t *testing.T) {
	b := newLogoutBrowser(t, nil)
	state := b.state(b.get("/logout?logout_challenge=l1"))
	b.fh.errs["accept logout"] = errors.New("boom")
	for range 2 {
		if rec := b.get("/logout/callback?state=" + state); rec.Code != http.StatusBadGateway || b.warned() {
			t.Errorf("callback: %d, warned = %v", rec.Code, b.warned())
		}
	}
	delete(b.fh.errs, "accept logout")
	b.goesTo(b.get("/logout/callback?state="+state), "https://hydra/after-logout")
	b.counts("1", "1", "0")
}

func TestLogoutProviderUnreachable(t *testing.T) {
	for name, status := range map[string]int32{"no answer": 0, "503": http.StatusServiceUnavailable} {
		t.Run(name, func(t *testing.T) {
			b := newLogoutBrowser(t, nil)
			b.idp.status.Store(status)

			rec := b.get("/logout?logout_challenge=l1%26x%22")
			body := rec.Body.String()
			m := regexp.MustCompile(`http-equiv="refresh" content="5;url=([^"]+)"`).FindStringSubmatch(body)
			if rec.Code != http.StatusOK || m == nil || !strings.Contains(body, `lang="fr"`) || rec.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("want the wait page: %d %v %s", rec.Code, rec.Header(), body)
			}
			if b.fh.logoutAccepted != "" {
				t.Fatal("the logout must wait for the second attempt")
			}
			next := html.UnescapeString(m[1])
			if u, err := url.Parse(next); err != nil || u.Query().Get("logout_challenge") != `l1&x"` || !strings.HasPrefix(next, appURL+"/logout?") {
				t.Fatalf("second attempt = %q (%v)", next, err)
			}
			b.counts("0", "0", "0")

			rec = b.get(strings.TrimPrefix(next, appURL))
			b.goesTo(rec, "https://hydra/after-logout")
			if b.fh.logoutAccepted != `l1&x"` {
				t.Errorf("accepted %q", b.fh.logoutAccepted)
			}
			if !b.warned() || setCookie(rec, "oidc_session") == nil {
				t.Error("the mark must be set and the id_token renewed")
			}
			if !strings.Contains(b.logs.String(), "unreachable twice") || b.reported.n != 1 {
				t.Errorf("the failure must be logged and reported: %d, %s", b.reported.n, b.logs.String())
			}
			b.counts("0", "0", "1")

			// Still down: back to the site, the message stays.
			b.goesTo(b.get("/logout/retry"), siteURL)
			if !b.warned() || !b.has("oidc_session") {
				t.Error("a retry that fails must change nothing")
			}

			// Up again: Hydra's logout is done, the provider's alone is ended.
			b.idp.status.Store(http.StatusBadRequest)
			b.fh.logoutAccepted = ""
			b.goesTo(b.get("/logout/callback?state="+b.state(b.get("/logout/retry"))), siteURL)
			if b.fh.logoutAccepted != "" || b.warned() || b.has("oidc_session") || b.has("oidc_logout") {
				t.Errorf("after the retry: hydra %q, warned %v", b.fh.logoutAccepted, b.warned())
			}
			b.counts("1", "1", "2")
		})
	}
}

// Only the wait page's own value skips the wait.
func TestLogoutAttempts(t *testing.T) {
	b := newLogoutBrowser(t, nil)
	b.idp.status.Store(0)
	for _, attempt := range []string{"", "1", "3", "x"} {
		if rec := b.get("/logout?logout_challenge=l1&attempt=" + attempt); rec.Code != http.StatusOK || b.fh.logoutAccepted != "" {
			t.Errorf("attempt=%q: %d, want the wait page", attempt, rec.Code)
		}
	}
	b.idp.status.Store(http.StatusBadRequest)
	b.state(b.get("/logout?logout_challenge=l1&attempt=2"))
}

// A redirect is an answer: where it leads is not looked at.
func TestLogoutCheckFollowsNoRedirect(t *testing.T) {
	b := newLogoutBrowser(t, nil)
	b.idp.status.Store(http.StatusFound)
	b.state(b.get("/logout?logout_challenge=l1"))
}

func TestLogoutCheckTimeout(t *testing.T) {
	b := newLogoutBrowser(t, nil)
	b.idp.delay.Store(int64(10 * time.Second))
	start := time.Now()
	rec := b.get("/logout?logout_challenge=l1")
	if took := time.Since(start); rec.Code != http.StatusOK || took < 2*time.Second || took > 5*time.Second {
		t.Errorf("want the wait page after 3 s: %d after %s", rec.Code, took)
	}
}

// Hydra refuses the logout of a provider given up: the provider's session is
// open all the same.
func TestLogoutMarkedWhenHydraRefusesAfterGivingUp(t *testing.T) {
	b := newLogoutBrowser(t, nil)
	b.idp.status.Store(0)
	b.fh.errs["accept logout"] = errors.New("boom")
	rec := b.get("/logout?logout_challenge=l1&attempt=2")
	if rec.Code != http.StatusBadGateway || !b.warned() || setCookie(rec, "oidc_session") == nil {
		t.Errorf("got %d, warned %v", rec.Code, b.warned())
	}
}

// A request the browser gave up says nothing of the provider.
func TestLogoutCheckCancelled(t *testing.T) {
	for _, target := range []string{"/logout?logout_challenge=l1", "/logout?logout_challenge=l1&attempt=2", "/logout/retry"} {
		t.Run(target, func(t *testing.T) {
			b := newLogoutBrowser(t, nil)
			b.idp.delay.Store(int64(time.Second))
			ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
			defer cancel()
			if rec := b.getContext(ctx, target); rec.Code != statusClientGone {
				t.Errorf("got %d", rec.Code)
			}
			if b.fh.logoutAccepted != "" || b.reported.n != 0 || strings.Contains(b.logs.String(), "unreachable") {
				t.Errorf("accepted %q, reported %d, logs %s", b.fh.logoutAccepted, b.reported.n, b.logs.String())
			}
			b.counts("0", "0", "0")
		})
	}
}

// The provider never returned from the first logout: the retry completes
// Hydra's too, which is still waiting.
func TestLogoutRetryCompletesTheLogoutLeftWaiting(t *testing.T) {
	for name, tc := range map[string]struct {
		refusal error
		want    string
	}{
		"still valid": {nil, "https://hydra/after-logout"},
		"expired":     {gone, siteURL},
	} {
		t.Run(name, func(t *testing.T) {
			b := newLogoutBrowser(t, nil)
			b.state(b.get("/logout?logout_challenge=l1"))

			// The provider down for the first retry: the second still knows.
			b.idp.status.Store(0)
			b.goesTo(b.get("/logout/retry"), siteURL)
			b.idp.status.Store(http.StatusBadRequest)

			state := b.state(b.get("/logout/retry"))
			b.fh.errs["accept logout"] = tc.refusal
			b.goesTo(b.get("/logout/callback?state="+state), tc.want)
			if tc.refusal == nil && b.fh.logoutAccepted != "l1" {
				t.Errorf("accepted %q", b.fh.logoutAccepted)
			}
			if b.warned() || b.has("oidc_session") || b.has("oidc_logout") {
				t.Error("nothing must be left")
			}
		})
	}
}

func TestLogoutRetryWithoutIDToken(t *testing.T) {
	b := newLogoutBrowser(t, nil)
	b.jar, _ = cookiejar.New(nil)
	b.goesTo(b.get("/logout/retry"), siteURL)
}

// The settings off: no check, no mark, no route, the cookies of before.
func TestLogoutFailureSettingsOff(t *testing.T) {
	b := newLogoutBrowser(t, func(cfg *config.Config) {
		cfg.UpstreamLogoutCheck, cfg.LogoutFailedCookie, cfg.LogoutRetryReturnURL = false, "", ""
	})
	b.idp.status.Store(0)
	rec := b.get("/logout?logout_challenge=l1")
	b.state(rec)
	if set := rec.Result().Cookies(); b.idp.probes.Load() != 0 || len(set) != 1 || set[0].Name != "oidc_logout" {
		t.Errorf("probes = %d, cookies = %v", b.idp.probes.Load(), set)
	}
	if rec := b.get("/logout/retry"); rec.Code != http.StatusNotFound {
		t.Errorf("retry must not be served: %d", rec.Code)
	}
}

// failedLogin brings a browser to a login that fails once the provider has
// answered, with UPSTREAM_LOGOUT_ON_ERROR.
func failedLogin(t *testing.T) (*logoutBrowser, *journey) {
	t.Helper()
	b := &logoutBrowser{t: t, idp: newLogoutProvider(t)}
	j := startLogin(t, func(cfg *config.Config, _ *oidctest.Provider) {
		b.idp.configure(cfg)
		cfg.UpstreamLogoutOnError = true
		cfg.RedirectOnErrorURL = errorPage
	})
	b.fh = j.fh
	b.open(j.s)
	b.jar.SetCookies(address("/login"), j.cookies)
	j.provider(j.idToken(nil), userinfoOf("user-123"))
	j.fh.errs["accept login"] = errors.New("boom")
	return b, j
}

func (b *logoutBrowser) callback(j *journey) *httptest.ResponseRecorder {
	b.t.Helper()
	return b.get("/callback?code=good-code&state=" + url.QueryEscape(j.state))
}

func (b *logoutBrowser) showsError(rec *httptest.ResponseRecorder) {
	b.t.Helper()
	if to := rec.Header().Get("Location"); !strings.HasPrefix(to, errorPage+"?") || !strings.Contains(to, "could+not+accept+login") {
		b.t.Errorf("want the error of the login, got %d %q", rec.Code, to)
	}
}

func TestLoginErrorProviderUnreachable(t *testing.T) {
	b, j := failedLogin(t)
	b.idp.status.Store(http.StatusServiceUnavailable)
	b.showsError(b.callback(j))
	if !b.warned() || !b.has("oidc_session") {
		t.Error("the mark and the id_token must be set")
	}
	b.counts("0", "0", "1")

	b.idp.status.Store(http.StatusBadRequest)
	b.goesTo(b.get("/logout/callback?state="+b.state(b.get("/logout/retry"))), siteURL)
	if b.warned() {
		t.Error("the mark must be cleared")
	}
}

func TestLoginErrorMarkedUntilTheProviderReturns(t *testing.T) {
	b, j := failedLogin(t)
	state := b.state(b.callback(j))
	if !b.warned() {
		t.Error("the mark must be set before leaving")
	}
	b.showsError(b.get("/logout/callback?state=" + state))
	if b.warned() || b.has("oidc_session") {
		t.Error("nothing must be left")
	}
	b.counts("1", "1", "0")
}

func TestLoginClearsTheMark(t *testing.T) {
	b, j := failedLogin(t)
	delete(b.fh.errs, "accept login")
	b.jar.SetCookies(address("/"), []*http.Cookie{{Name: "logout_failed", Value: "1", Path: "/"}})
	b.goesTo(b.callback(j), "https://hydra/after-login")
	if b.warned() || !b.has("oidc_session") {
		t.Error("a new login must clear the mark and keep its id_token")
	}
}
