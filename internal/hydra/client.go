// Package hydra wraps the official Ory Hydra admin SDK behind a small,
// domain-shaped interface so handlers don't depend on the generated client and
// can be tested with a fake.
package hydra

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	ory "github.com/ory/hydra-client-go/v26"
)

var (
	// ErrChallengeNotFound: expired, already used, or never issued.
	ErrChallengeNotFound = errors.New("challenge not found")
	// ErrUnavailable: the admin API is unreachable or failed.
	ErrUnavailable = errors.New("hydra unavailable")
)

// ChallengeGoneError is ErrChallengeNotFound, plus the URL Hydra gives for a
// challenge it still knows (already used, or expired): it leads back to the
// client that started the flow, so each user returns to their own site.
// RedirectTo is empty when Hydra has no trace of the challenge at all.
type ChallengeGoneError struct {
	Op         string
	Status     int
	RedirectTo string
}

func (e *ChallengeGoneError) Error() string {
	return fmt.Sprintf("%s: %v (status %d)", e.Op, ErrChallengeNotFound, e.Status)
}

func (e *ChallengeGoneError) Unwrap() error { return ErrChallengeNotFound }

// RedirectTo returns the way back to the client for a gone challenge, or "".
func RedirectTo(err error) string {
	var gone *ChallengeGoneError
	if errors.As(err, &gone) {
		return gone.RedirectTo
	}
	return ""
}

// redirectToOf reads redirect_to from the raw body the SDK keeps on its error.
func redirectToOf(err error) string {
	var body interface{ Body() []byte }
	if !errors.As(err, &body) {
		return ""
	}
	var payload struct {
		RedirectTo string `json:"redirect_to"`
	}
	if json.Unmarshal(body.Body(), &payload) != nil {
		return ""
	}
	return payload.RedirectTo
}

// LoginRequest is the subset of Hydra's login request the app cares about.
type LoginRequest struct {
	Challenge string
	Skip      bool
	Subject   string
	UiLocales []string
	LoginHint string // OIDC login_hint, used to prefill the username field
}

// ConsentRequest is the subset of Hydra's consent request the app cares about.
// Context carries whatever was stashed at login accept (the user attributes).
type ConsentRequest struct {
	Challenge                    string
	ClientName                   string
	Subject                      string
	Skip                         bool
	RequestedScope               []string
	RequestedAccessTokenAudience []string
	Context                      interface{}
}

// LoginAccept is the data sent when accepting a login request.
type LoginAccept struct {
	Subject     string
	Context     interface{} // round-trips to the consent request (user attributes)
	Remember    bool
	RememberFor int64
	AMR         []string // authentication methods references, e.g. ["pwd"]
	ACR         string   // authentication context class reference
}

// ConsentAccept is the data sent when accepting a consent request.
type ConsentAccept struct {
	GrantScope    []string
	GrantAudience []string
	IDToken       interface{} // session.id_token claims
	Remember      bool
	RememberFor   int64
}

// Client is the behavior the app needs from Hydra's admin API.
type Client interface {
	GetLoginRequest(ctx context.Context, challenge string) (*LoginRequest, error)
	AcceptLogin(ctx context.Context, challenge string, accept LoginAccept) (redirectTo string, err error)
	GetConsentRequest(ctx context.Context, challenge string) (*ConsentRequest, error)
	AcceptConsent(ctx context.Context, challenge string, accept ConsentAccept) (redirectTo string, err error)
	AcceptLogout(ctx context.Context, challenge string) (redirectTo string, err error)
}

// SDKClient is the production Client backed by the Ory SDK.
type SDKClient struct {
	api    ory.OAuth2API
	logger *slog.Logger
}

// New builds an SDKClient targeting the given admin base URL with a request
// timeout. apiPathPrefix replaces the SDK's hard-coded "/admin" path segment:
// pass "/admin" for a real Ory Hydra v2 admin API, or "" for the Cadoles
// hydra-dispatcher (which serves the v1-style "/oauth2/auth/requests/..." paths).
// When logger is nil, slog.Default() is used.
func New(adminBaseURL, apiPathPrefix string, timeout time.Duration, logger *slog.Logger) *SDKClient {
	if logger == nil {
		logger = slog.Default()
	}
	cfg := ory.NewConfiguration()
	cfg.Servers = ory.ServerConfigurations{{URL: adminBaseURL}}
	cfg.HTTPClient = &http.Client{
		Timeout:   timeout,
		Transport: &adminPathRewriter{prefix: apiPathPrefix, base: http.DefaultTransport},
	}
	return &SDKClient{api: ory.NewAPIClient(cfg).OAuth2API, logger: logger}
}

// adminPathRewriter rewrites the leading "/admin" segment that the Ory SDK
// prepends, so the same client works against both Hydra v2 (/admin/...) and the
// dispatcher (/...).
type adminPathRewriter struct {
	prefix string
	base   http.RoundTripper
}

func (t *adminPathRewriter) RoundTrip(req *http.Request) (*http.Response, error) {
	if t.prefix != "/admin" && strings.HasPrefix(req.URL.Path, "/admin/") {
		clone := req.Clone(req.Context())
		clone.URL.Path = t.prefix + strings.TrimPrefix(req.URL.Path, "/admin")
		req = clone
	}
	return t.base.RoundTrip(req)
}

func (c *SDKClient) GetLoginRequest(ctx context.Context, challenge string) (*LoginRequest, error) {
	c.logger.Debug("hydra api", "op", "get_login_request", "challenge", challenge)
	req, resp, err := c.api.GetOAuth2LoginRequest(ctx).LoginChallenge(challenge).Execute() //nolint:bodyclose // Execute reads and closes the body, and keeps a copy.
	if err := apiErr("get login request", resp, err); err != nil {
		c.logFailure(ctx, "get_login_request", challenge, err)
		return nil, err
	}
	out := &LoginRequest{
		Challenge: req.GetChallenge(),
		Skip:      req.GetSkip(),
		Subject:   req.GetSubject(),
	}
	if oidc, ok := req.GetOidcContextOk(); ok && oidc != nil {
		out.UiLocales = oidc.GetUiLocales()
		out.LoginHint = oidc.GetLoginHint()
	}
	return out, nil
}

func (c *SDKClient) AcceptLogin(ctx context.Context, challenge string, accept LoginAccept) (string, error) {
	c.logger.Debug("hydra api", "op", "accept_login", "challenge", challenge, "subject", accept.Subject)
	body := ory.NewAcceptOAuth2LoginRequest(accept.Subject)
	body.SetRemember(accept.Remember)
	if accept.RememberFor > 0 {
		body.SetRememberFor(accept.RememberFor)
	}
	if accept.Context != nil {
		body.SetContext(accept.Context)
	}
	if len(accept.AMR) > 0 {
		body.SetAmr(accept.AMR)
	}
	if accept.ACR != "" {
		body.SetAcr(accept.ACR)
	}
	redirect, resp, err := c.api.AcceptOAuth2LoginRequest(ctx).
		LoginChallenge(challenge).
		AcceptOAuth2LoginRequest(*body).
		Execute() //nolint:bodyclose // Execute reads and closes the body, and keeps a copy.
	if err := apiErr("accept login request", resp, err); err != nil {
		c.logFailure(ctx, "accept_login", challenge, err)
		return "", err
	}
	return redirect.GetRedirectTo(), nil
}

func (c *SDKClient) GetConsentRequest(ctx context.Context, challenge string) (*ConsentRequest, error) {
	c.logger.Debug("hydra api", "op", "get_consent_request", "challenge", challenge)
	req, resp, err := c.api.GetOAuth2ConsentRequest(ctx).ConsentChallenge(challenge).Execute() //nolint:bodyclose // Execute reads and closes the body, and keeps a copy.
	if err := apiErr("get consent request", resp, err); err != nil {
		c.logFailure(ctx, "get_consent_request", challenge, err)
		return nil, err
	}
	out := &ConsentRequest{
		Challenge:                    req.GetChallenge(),
		Subject:                      req.GetSubject(),
		Skip:                         req.GetSkip(),
		RequestedScope:               req.GetRequestedScope(),
		RequestedAccessTokenAudience: req.GetRequestedAccessTokenAudience(),
		Context:                      req.GetContext(),
	}
	if client, ok := req.GetClientOk(); ok && client != nil {
		out.ClientName = client.GetClientName()
		if out.ClientName == "" {
			out.ClientName = client.GetClientId()
		}
	}
	return out, nil
}

func (c *SDKClient) AcceptConsent(ctx context.Context, challenge string, accept ConsentAccept) (string, error) {
	c.logger.Debug("hydra api", "op", "accept_consent", "challenge", challenge, "scopes", accept.GrantScope)
	body := ory.NewAcceptOAuth2ConsentRequest()
	body.SetGrantScope(accept.GrantScope)
	if len(accept.GrantAudience) > 0 {
		body.SetGrantAccessTokenAudience(accept.GrantAudience)
	}
	body.SetSession(ory.AcceptOAuth2ConsentRequestSession{IdToken: accept.IDToken})
	body.SetRemember(accept.Remember)
	if accept.RememberFor > 0 {
		body.SetRememberFor(accept.RememberFor)
	}
	redirect, resp, err := c.api.AcceptOAuth2ConsentRequest(ctx).
		ConsentChallenge(challenge).
		AcceptOAuth2ConsentRequest(*body).
		Execute() //nolint:bodyclose // Execute reads and closes the body, and keeps a copy.
	if err := apiErr("accept consent request", resp, err); err != nil {
		c.logFailure(ctx, "accept_consent", challenge, err)
		return "", err
	}
	return redirect.GetRedirectTo(), nil
}

func (c *SDKClient) AcceptLogout(ctx context.Context, challenge string) (string, error) {
	c.logger.Debug("hydra api", "op", "accept_logout", "challenge", challenge)
	redirect, resp, err := c.api.AcceptOAuth2LogoutRequest(ctx).LogoutChallenge(challenge).Execute() //nolint:bodyclose // Execute reads and closes the body, and keeps a copy.
	if err := apiErr("accept logout request", resp, err); err != nil {
		c.logFailure(ctx, "accept_logout", challenge, err)
		return "", err
	}
	return redirect.GetRedirectTo(), nil
}

// apiErr normalizes SDK errors and non-2xx responses into one classified error.
// The status is read even when the SDK also returned an error, since for a
// non-2xx it returns both.
func apiErr(op string, resp *http.Response, err error) error {
	status := 0
	if resp != nil {
		status = resp.StatusCode
	}

	switch {
	case status == http.StatusNotFound || status == http.StatusGone:
		return &ChallengeGoneError{Op: op, Status: status, RedirectTo: redirectToOf(err)}
	case status >= 500:
		return fmt.Errorf("%s: %w (status %d)", op, ErrUnavailable, status)
	}

	if err != nil {
		if resp == nil {
			return fmt.Errorf("%s: %w: %w", op, ErrUnavailable, err)
		}
		return fmt.Errorf("%s: %w", op, err)
	}
	if status != 0 && (status < 200 || status >= 300) {
		return fmt.Errorf("%s: unexpected status %d", op, status)
	}
	return nil
}

var _ Client = (*SDKClient)(nil)

// logFailure logs a failed admin call. A gone challenge is routine (expired or
// already used) and is logged at debug so it does not look like an outage.
func (c *SDKClient) logFailure(ctx context.Context, op, challenge string, err error) {
	lvl := slog.LevelError
	if errors.Is(err, ErrChallengeNotFound) {
		lvl = slog.LevelDebug
	}
	c.logger.Log(ctx, lvl, "hydra api failed", "op", op, "challenge", challenge, "err", err)
}
