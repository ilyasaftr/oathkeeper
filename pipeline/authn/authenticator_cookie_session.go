// Copyright © 2023 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package authn

import (
	"cmp"
	"context"
	"encoding/json"
	"net/http"
	"net/url"

	"github.com/pkg/errors"
	"github.com/tidwall/gjson"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"

	"github.com/ory/oathkeeper/x/header"
	"github.com/ory/x/otelx"

	"github.com/ory/herodot"

	"github.com/ory/oathkeeper/helper"
	"github.com/ory/oathkeeper/pipeline"
)

func init() {
	gjson.AddModifier("this", func(json, arg string) string {
		return json
	})
}

type AuthenticatorCookieSessionFilter struct{}

type AuthenticatorCookieSessionConfiguration struct {
	Only               []string                                     `json:"only"`
	CheckSessionURL    string                                       `json:"check_session_url"`
	PreserveQuery      bool                                         `json:"preserve_query"`
	PreservePath       bool                                         `json:"preserve_path"`
	ExtraFrom          string                                       `json:"extra_from"`
	SubjectFrom        string                                       `json:"subject_from"`
	PreserveHost       bool                                         `json:"preserve_host"`
	ForwardHTTPHeaders []string                                     `json:"forward_http_headers"`
	SetHeaders         map[string]string                            `json:"additional_headers"`
	ForceMethod        string                                       `json:"force_method"`
	HTTPClient         helper.HTTPClientConfig                      `json:"http_client"`
	CSRF               *AuthenticatorCookieSessionCSRFConfiguration `json:"csrf"`
}

// AuthenticatorCookieSessionCSRFConfiguration mirrors upstream v26.4.30:
// with csrf.enabled, the session cookie only authenticates same-origin
// Fetch Metadata requests, GET/HEAD navigations, or requests whose Origin
// is in TrustedOrigins. Everything else falls through to the next
// authenticator, so a sibling subdomain cannot act with the victim's
// cookie. The edge proxy must forward Origin and Sec-Fetch-* headers.
type AuthenticatorCookieSessionCSRFConfiguration struct {
	Enabled        bool     `json:"enabled"`
	TrustedOrigins []string `json:"trusted_origins"`
}

func (a *AuthenticatorCookieSessionConfiguration) GetCheckSessionURL() string {
	return a.CheckSessionURL
}

func (a *AuthenticatorCookieSessionConfiguration) GetPreserveQuery() bool {
	return a.PreserveQuery
}

func (a *AuthenticatorCookieSessionConfiguration) GetPreservePath() bool {
	return a.PreservePath
}

func (a *AuthenticatorCookieSessionConfiguration) GetPreserveHost() bool {
	return a.PreserveHost
}

func (a *AuthenticatorCookieSessionConfiguration) GetForwardHTTPHeaders() []string {
	return a.ForwardHTTPHeaders
}

func (a *AuthenticatorCookieSessionConfiguration) GetSetHeaders() map[string]string {
	return a.SetHeaders
}

func (a *AuthenticatorCookieSessionConfiguration) GetForceMethod() string {
	return a.ForceMethod
}

func (a *AuthenticatorCookieSessionConfiguration) GetHTTPClient() helper.HTTPClientConfig {
	return a.HTTPClient
}

type AuthenticatorCookieSession struct {
	d       dependencies
	clients *helper.BoundedClientCache
}

var _ AuthenticatorForwardConfig = new(AuthenticatorCookieSessionConfiguration)

func NewAuthenticatorCookieSession(d dependencies) *AuthenticatorCookieSession {
	return &AuthenticatorCookieSession{
		d:       d,
		clients: helper.NewBoundedClientCache(),
	}
}

func (a *AuthenticatorCookieSession) GetID() string { return "cookie_session" }

func (a *AuthenticatorCookieSession) Validate(config json.RawMessage) error {
	if !a.d.Config().AuthenticatorIsEnabled(a.GetID()) {
		return NewErrAuthenticatorNotEnabled(a)
	}

	_, err := a.Config(config)
	return err
}

func (a *AuthenticatorCookieSession) Config(config json.RawMessage) (*AuthenticatorCookieSessionConfiguration, error) {
	var c AuthenticatorCookieSessionConfiguration
	if err := a.d.Config().AuthenticatorConfig(a.GetID(), config, &c); err != nil {
		return nil, NewErrAuthenticatorMisconfigured(a, err)
	}

	if _, _, _, err := c.HTTPClient.Resolved(); err != nil {
		return nil, NewErrAuthenticatorMisconfigured(a, err)
	}

	if len(c.ExtraFrom) == 0 {
		c.ExtraFrom = "extra"
	}

	if len(c.SubjectFrom) == 0 {
		c.SubjectFrom = "subject"
	}

	// Add Authorization and Cookie headers for backward compatibility
	c.ForwardHTTPHeaders = append(c.ForwardHTTPHeaders, []string{header.Cookie}...)

	return &c, nil
}

func (a *AuthenticatorCookieSession) Authenticate(r *http.Request, session *AuthenticationSession, config json.RawMessage, _ pipeline.Rule) (err error) {
	ctx, span := a.d.Tracer(r.Context()).Tracer().Start(r.Context(), "pipeline.authn.AuthenticatorCookieSession.Authenticate")
	defer otelx.End(span, &err)
	r = r.WithContext(ctx)

	cf, err := a.Config(config)
	if err != nil {
		return err
	}

	if !cookieSessionResponsible(r, cf.Only) {
		return errors.WithStack(ErrAuthenticatorNotResponsible)
	}

	if cf.CSRF != nil && cf.CSRF.Enabled && !cookieSessionCSRFAllowed(r, cf.CSRF.TrustedOrigins) {
		return errors.WithStack(ErrAuthenticatorNotResponsible)
	}

	client, err := a.clients.Get(cf.HTTPClient, func(rt http.RoundTripper) http.RoundTripper {
		return otelhttp.NewTransport(rt, otelhttp.WithTracerProvider(a.d.Tracer(context.Background()).Provider()))
	})
	if err != nil {
		return NewErrAuthenticatorMisconfigured(a, err)
	}

	body, err := forwardRequestToSessionStore(client, r, cf)
	if err != nil {
		return err
	}

	var (
		subject string
		extra   map[string]interface{}

		subjectRaw = []byte(cmp.Or(gjson.GetBytes(body, cf.SubjectFrom).Raw, "null"))
		extraRaw   = []byte(cmp.Or(gjson.GetBytes(body, cf.ExtraFrom).Raw, "null"))
	)

	if err = json.Unmarshal(subjectRaw, &subject); err != nil {
		return helper.ErrForbidden().WithReasonf("The configured subject_from GJSON path returned an error on JSON output: %s", err.Error()).WithDebugf("GJSON path: %s\nBody: %s\nResult: %s", cf.SubjectFrom, body, subjectRaw).WithTrace(err)
	}

	if err = json.Unmarshal(extraRaw, &extra); err != nil {
		return helper.ErrForbidden().WithReasonf("The configured extra_from GJSON path returned an error on JSON output: %s", err.Error()).WithDebugf("GJSON path: %s\nBody: %s\nResult: %s", cf.ExtraFrom, body, extraRaw).WithTrace(err)
	}

	session.Subject = subject
	session.Extra = extra
	return nil
}

func cookieSessionResponsible(r *http.Request, only []string) bool {
	if len(only) == 0 && len(r.Cookies()) > 0 {
		return true
	}

	for _, cookieName := range only {
		if _, err := r.Cookie(cookieName); err == nil {
			return true
		}
	}

	return false
}

func forwardRequestToSessionStore(client *http.Client, r *http.Request, cf AuthenticatorForwardConfig) (json.RawMessage, error) {
	req, err := PrepareRequest(r, cf)
	if err != nil {
		return nil, err
	}

	res, err := client.Do(req.WithContext(r.Context()))
	if err != nil {
		return nil, helper.ErrForbidden().WithReason(err.Error()).WithTrace(err)
	}

	defer func() { _ = res.Body.Close() }()

	switch res.StatusCode {
	default:
		if res.StatusCode == http.StatusUnauthorized && res.Header.Get("WWW-Authenticate") != "" {
			return json.RawMessage{}, errors.WithStack(helper.NewErrUnauthorizedWithHeaders(res))
		}
		return json.RawMessage{}, errors.WithStack(helper.ErrUnauthorized())
	case http.StatusOK:
		body, err := helper.ReadBoundedBody(res, cf.GetHTTPClient())
		if err != nil {
			return json.RawMessage{}, errors.WithStack(herodot.ErrInternalServerError().WithReasonf("Unable to fetch cookie session context from remote: %+v", err))
		}
		return body, nil
	case http.StatusTooManyRequests:
		return json.RawMessage{}, errors.WithStack(helper.NewErrTooManyRequestsWithHeaders(res))
	}
}

func PrepareRequest(r *http.Request, cf AuthenticatorForwardConfig) (http.Request, error) {
	reqURL, err := url.Parse(cf.GetCheckSessionURL())
	if err != nil {
		return http.Request{}, errors.WithStack(herodot.ErrInternalServerError().WithReasonf("Unable to parse session check URL: %s", err))
	}

	if !cf.GetPreservePath() {
		reqURL.Path = r.URL.Path
	}

	if !cf.GetPreserveQuery() {
		reqURL.RawQuery = r.URL.RawQuery
	}

	m := cf.GetForceMethod()
	if m == "" {
		m = r.Method
	}

	req := http.Request{
		Method: m,
		URL:    reqURL,
		Header: http.Header{},
	}

	// We need to copy only essential and configurable headers
	for requested, v := range r.Header {
		for _, allowed := range cf.GetForwardHTTPHeaders() {
			// Check against canonical names of header
			if requested == header.Canonical(allowed) {
				req.Header[requested] = v
			}
		}
	}

	for k, v := range cf.GetSetHeaders() {
		req.Header.Set(k, v)
	}

	if cf.GetPreserveHost() {
		req.Header.Set(header.XForwardedHost, r.Host)
	}
	return req, nil
}

// cookieSessionCSRFAllowed implements the upstream v26.4.30 csrf semantics.
// Sec-Fetch-Site is browser-asserted and cannot be spoofed by web content;
// Origin is the fallback for clients without Fetch Metadata. A request
// with neither header is not a browser request carrying ambient cookie
// authority we can attribute, so it falls through (bearer_token can still
// authenticate it).
func cookieSessionCSRFAllowed(r *http.Request, trustedOrigins []string) bool {
	origin := r.Header.Get("Origin")
	for _, trusted := range trustedOrigins {
		if origin != "" && origin == trusted {
			return true
		}
	}

	switch r.Header.Get("Sec-Fetch-Site") {
	case "same-origin", "none":
		return true
	case "same-site", "cross-site":
		// Only top-level GET/HEAD navigations may carry the cookie
		// cross-origin; subresource/fetch requests must come from a
		// trusted origin (checked above).
		return (r.Method == http.MethodGet || r.Method == http.MethodHead) &&
			r.Header.Get("Sec-Fetch-Mode") == "navigate"
	case "":
		// No Fetch Metadata: require a trusted Origin for anything but
		// safe navigations we cannot distinguish, so only same-origin
		// Origin (matching Host) passes here.
		if origin == "" {
			return false
		}
		u, err := url.Parse(origin)
		return err == nil && u.Host != "" && u.Host == r.Host
	default:
		return false
	}
}
