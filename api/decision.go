// Copyright © 2023 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/ory/x/httprouterx"
	"github.com/ory/x/httpx"
	"github.com/ory/x/logrusx"

	"github.com/ory/oathkeeper/driver/configuration"
	"github.com/ory/oathkeeper/pipeline/authn"
	"github.com/ory/oathkeeper/proxy"
	"github.com/ory/oathkeeper/rule"
)

const (
	DecisionPath = "/decisions"

	xForwardedMethod = "X-Forwarded-Method"
	xForwardedProto  = "X-Forwarded-Proto"
	xForwardedHost   = "X-Forwarded-Host"
	xForwardedUri    = "X-Forwarded-Uri"
)

type decisionHandlerRegistry interface {
	httpx.WriterProvider
	logrusx.Provider
	configuration.Provider

	RuleMatcher() rule.Matcher
	ProxyRequestHandler() proxy.RequestHandler
}

type DecisionHandler struct {
	r decisionHandlerRegistry
}

func NewJudgeHandler(r decisionHandlerRegistry) *DecisionHandler {
	return &DecisionHandler{r: r}
}

func (h *DecisionHandler) SetRoutes(r httprouterx.Router) {
	r.HandleFunc(DecisionPath+"/", h.Decisions)
	r.HandleFunc(DecisionPath, h.Decisions)
}

// swagger:route GET /decisions api decisions
//
// # Access Control Decision API
//
// > This endpoint works with all HTTP Methods (GET, POST, PUT, ...) and matches every path prefixed with /decisions.
//
// This endpoint mirrors the proxy capability of ORY Oathkeeper's proxy functionality but instead of forwarding the
// request to the upstream server, returns 200 (request should be allowed), 401 (unauthorized), or 403 (forbidden)
// status codes. This endpoint can be used to integrate with other API Proxies like Ambassador, Kong, Envoy, and many more.
//
//	Schemes: http, https
//
//	Responses:
//	  200: emptyResponse
//	  401: genericError
//	  403: genericError
//	  404: genericError
//	  500: genericError
func (h *DecisionHandler) Decisions(w http.ResponseWriter, r *http.Request) {
	if err := h.applyForwardedHeaders(r); err != nil {
		logger := h.r.Logger().WithSpanFromContext(r.Context())
		logger.WithError(err).
			WithField("granted", false).
			Warn("Access request denied")
		h.r.ProxyRequestHandler().HandleError(w, r, nil, err)
		return
	}

	fields := map[string]interface{}{
		"http_method":     r.Method,
		"http_url":        r.URL.String(),
		"http_host":       r.Host,
		"http_user_agent": r.UserAgent(),
	}

	if sess, ok := r.Context().Value(proxy.ContextKeySession).(*authn.AuthenticationSession); ok {
		fields["subject"] = sess.Subject
	}

	logger := h.r.Logger().WithSpanFromContext(r.Context())

	rl, err := h.r.RuleMatcher().Match(r.Context(), r.Method, r.URL, rule.ProtocolHTTP)
	if rl != nil {
		fields["rule_id"] = rl.ID
	}
	if err != nil {
		logger.WithError(err).
			WithFields(fields).
			WithField("granted", false).
			Warn("Access request denied")
		h.r.ProxyRequestHandler().HandleError(w, r, rl, err)
		return
	}

	s, err := h.r.ProxyRequestHandler().HandleRequest(r, rl)
	if err != nil {
		logger.WithError(err).
			WithFields(fields).
			WithField("granted", false).
			Info("Access request denied")
		h.r.ProxyRequestHandler().HandleError(w, r, rl, err)
		return
	}

	logger.
		WithFields(fields).
		WithField("granted", true).
		Info("Access request granted")

	for k := range s.Header {
		// Avoid copying the original Content-Length header from the client
		if strings.ToLower(k) == "content-length" {
			continue
		}

		w.Header().Set(k, s.Header.Get(k))
	}

	w.WriteHeader(http.StatusOK)
}

// applyForwardedHeaders resolves the method, scheme, host, and path that
// access rules are matched against.
//
// The X-Forwarded-* headers are only honoured when
// serve.api.trust_forwarded_headers is enabled, which must only be the case
// when a trusted reverse proxy in front of the API port sets or overwrites
// them and clients cannot reach the API port directly. By default they are
// ignored and stripped, so a client that can reach the decision API cannot
// spoof the request that rules are matched against; the actual request
// method, host, and the path suffix after /decisions are used instead.
func (h *DecisionHandler) applyForwardedHeaders(r *http.Request) error {
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	r.URL.Scheme = scheme
	r.URL.Host = r.Host

	// Path suffix after /decisions, in its original escaped form so that
	// rule matching can normalize (and reject ambiguous encodings).
	escaped := r.URL.EscapedPath()
	suffix := ""
	if strings.HasPrefix(escaped, DecisionPath) {
		suffix = escaped[len(DecisionPath):]
	}
	if err := setURLPath(r.URL, suffix); err != nil {
		return err
	}

	if !h.r.Config().APITrustForwardedHeaders() {
		for _, header := range []string{xForwardedMethod, xForwardedProto, xForwardedHost, xForwardedUri} {
			r.Header.Del(header)
		}
		return nil
	}

	if method := r.Header.Get(xForwardedMethod); method != "" {
		if !isValidMethod(method) {
			return rule.ErrInvalidRequest()
		}
		r.Method = method
	}
	if proto := r.Header.Get(xForwardedProto); proto != "" {
		proto = strings.ToLower(proto)
		if proto != "http" && proto != "https" {
			return rule.ErrInvalidRequest()
		}
		r.URL.Scheme = proto
	}
	if host := r.Header.Get(xForwardedHost); host != "" {
		if !isValidHost(host) {
			return rule.ErrInvalidRequest()
		}
		r.URL.Host = host
	}
	if uri := r.Header.Get(xForwardedUri); uri != "" {
		rawPath, _, _ := strings.Cut(uri, "?")
		if err := setURLPath(r.URL, rawPath); err != nil {
			return err
		}
	}
	return nil
}

// setURLPath sets u.Path from a raw, still percent-encoded path, keeping the
// raw form in RawPath so rule matching sees the original encoding.
func setURLPath(u *url.URL, rawPath string) error {
	if rawPath == "" {
		u.Path = ""
		u.RawPath = ""
		return nil
	}
	decoded, err := url.PathUnescape(rawPath)
	if err != nil {
		return rule.ErrInvalidRequest()
	}
	u.Path = decoded
	u.RawPath = ""
	if escaped := u.EscapedPath(); escaped != rawPath {
		u.RawPath = rawPath
	}
	return nil
}

func isValidMethod(method string) bool {
	if method == "" {
		return false
	}
	for _, c := range []byte(method) {
		if !isTokenChar(c) {
			return false
		}
	}
	return true
}

func isTokenChar(c byte) bool {
	switch {
	case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9':
		return true
	}
	switch c {
	case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
		return true
	}
	return false
}

func isValidHost(host string) bool {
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
		// Bare IPv6 without brackets is not a valid Host value.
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
