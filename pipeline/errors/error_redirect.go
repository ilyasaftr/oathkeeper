// Copyright © 2023 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package errors

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/ory/oathkeeper/driver/configuration"
	"github.com/ory/oathkeeper/pipeline"
	"github.com/ory/x/httpx"
)

var _ Handler = new(ErrorRedirect)

const (
	xForwardedProto = "X-Forwarded-Proto"
	xForwardedHost  = "X-Forwarded-Host"
	xForwardedUri   = "X-Forwarded-Uri"
)

// ForwardedHeaders carries the X-Forwarded-* values of the original request.
// The proxy strips these headers from the outbound request when forwarded
// headers are not trusted for rule matching, so it stashes them in the
// request context instead; the redirect handler can then still use them for
// the return_to URL when a rule explicitly opts in via
// trust_forwarded_headers, without forwarding client-supplied values to the
// upstream.
type ForwardedHeaders struct {
	Proto string
	Host  string
	Uri   string
}

type forwardedHeadersContextKey struct{}

// WithForwardedHeaders returns a context carrying the forwarded headers of
// the original request.
func WithForwardedHeaders(ctx context.Context, f ForwardedHeaders) context.Context {
	return context.WithValue(ctx, forwardedHeadersContextKey{}, f)
}

func forwardedHeadersFromContext(ctx context.Context) (ForwardedHeaders, bool) {
	f, ok := ctx.Value(forwardedHeadersContextKey{}).(ForwardedHeaders)
	return f, ok
}

type (
	ErrorRedirectConfig struct {
		To                 string `json:"to"`
		Code               int    `json:"code"`
		ReturnToQueryParam string `json:"return_to_query_param"`
		// TrustForwardedHeaders opts in to building the return_to URL from
		// X-Forwarded-Proto/Host/Uri. Only enable it for rules where a
		// trusted reverse proxy sets or overwrites those headers;
		// serve.proxy.trust_forwarded_headers also enables it.
		TrustForwardedHeaders bool `json:"trust_forwarded_headers"`
	}
	ErrorRedirect struct {
		c configuration.Configuration
		d ErrorRedirectDependencies
	}
	ErrorRedirectDependencies interface {
		httpx.WriterProvider
	}
)

func NewErrorRedirect(
	c configuration.Configuration,
	d ErrorRedirectDependencies,
) *ErrorRedirect {
	return &ErrorRedirect{c: c, d: d}
}

func (a *ErrorRedirect) Handle(w http.ResponseWriter, r *http.Request, config json.RawMessage, _ pipeline.Rule, _ error) error {
	c, err := a.Config(config)
	if err != nil {
		return err
	}

	if c.TrustForwardedHeaders || a.c.ProxyTrustForwardedHeaders() {
		f, ok := forwardedHeadersFromContext(r.Context())
		if !ok {
			f = ForwardedHeaders{
				Proto: r.Header.Get(xForwardedProto),
				Host:  r.Header.Get(xForwardedHost),
				Uri:   r.Header.Get(xForwardedUri),
			}
		}
		applyForwardedHeaders(r.URL, f)
	}

	http.Redirect(w, r, a.RedirectURL(r.URL, c), c.Code)
	return nil
}

// applyForwardedHeaders applies validated forwarded values to u. Invalid
// values are ignored so the redirect falls back to the actual request URL
// instead of an attacker-chosen destination.
func applyForwardedHeaders(u *url.URL, f ForwardedHeaders) {
	if proto := strings.ToLower(f.Proto); proto == "http" || proto == "https" {
		u.Scheme = proto
	}
	if isValidForwardedHost(f.Host) {
		u.Host = f.Host
	}
	if f.Uri != "" {
		rawPath, rawQuery, _ := strings.Cut(f.Uri, "?")
		if isValidForwardedUri(rawPath) {
			if decoded, err := url.PathUnescape(rawPath); err == nil {
				u.Path = decoded
				u.RawPath = ""
				if escaped := u.EscapedPath(); escaped != rawPath {
					u.RawPath = rawPath
				}
				u.RawQuery = rawQuery
			}
		}
	}
}

func isValidForwardedUri(uri string) bool {
	if !strings.HasPrefix(uri, "/") || strings.HasPrefix(uri, "//") {
		return false
	}
	return !strings.ContainsAny(uri, "\\ \t\r\n")
}

func isValidForwardedHost(host string) bool {
	if host == "" || strings.ContainsAny(host, " \t\r\n/@?#\\") {
		return false
	}
	if h, port, err := net.SplitHostPort(host); err == nil {
		if h == "" {
			return false
		}
		if _, err := strconv.Atoi(port); err != nil {
			return false
		}
		host = h
	} else if strings.Count(host, ":") > 1 && !strings.HasPrefix(host, "[") {
		return false
	}
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	if host == "" {
		return false
	}
	for _, c := range []byte(host) {
		switch {
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9':
		case c == '-' || c == '.' || c == '_' || c == ':':
		default:
			return false
		}
	}
	return true
}

func (a *ErrorRedirect) Validate(config json.RawMessage) error {
	if !a.c.ErrorHandlerIsEnabled(a.GetID()) {
		return NewErrErrorHandlerNotEnabled(a)
	}
	_, err := a.Config(config)
	return err
}

func (a *ErrorRedirect) Config(config json.RawMessage) (*ErrorRedirectConfig, error) {
	var c ErrorRedirectConfig
	if err := a.c.ErrorHandlerConfig(a.GetID(), config, &c); err != nil {
		return nil, NewErrErrorHandlerMisconfigured(a, err)
	}

	if c.Code < 301 || c.Code > 302 {
		c.Code = http.StatusFound
	}

	return &c, nil
}

func (a *ErrorRedirect) GetID() string {
	return "redirect"
}

func (a *ErrorRedirect) RedirectURL(uri *url.URL, c *ErrorRedirectConfig) string {
	if c.ReturnToQueryParam == "" {
		return c.To
	}

	u, err := url.Parse(c.To)
	if err != nil {
		return c.To
	}

	q := u.Query()
	q.Set(c.ReturnToQueryParam, uri.String())
	u.RawQuery = q.Encode()
	return u.String()
}
