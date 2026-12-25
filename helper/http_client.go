// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package helper

import (
	"context"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// HTTPClientConfig bounds outbound HTTP calls made by pipeline handlers
// (session checks, token introspection, remote authorization, hydration).
// It mirrors the upstream v26.4.4 `http_client` config shape so the
// Q1 2027 rebase stays a rename, not a redesign.
//
// Secure defaults: 30s timeout, 5 MiB response cap. Private IPs are
// allowed by default because Klawu's pipeline endpoints (Keto, Kratos,
// Hydra, core-backend) are internal by design; set allow_private_ips to
// false to deny private/link-local destinations except loopback and the
// hosts listed in allowed_private_hosts (the explicit internal carve-out,
// e.g. ["keto", "kratos"]).
type HTTPClientConfig struct {
	// Timeout is the overall client timeout (Go duration). Empty = 30s.
	// "unlimited" or "0s" disables it.
	Timeout string `json:"timeout,omitempty"`
	// MaxResponseBytes caps upstream response bodies. 0 = 5 MiB default,
	// -1 = unlimited.
	MaxResponseBytes int64 `json:"max_response_bytes,omitempty"`
	// Retries is honored by handlers with a resilient retry client
	// (remote_json, oauth2_introspection). Nil = handler default.
	Retries *int `json:"retries,omitempty"`
	// AllowPrivateIPs defaults to true (internal pipeline endpoints).
	AllowPrivateIPs *bool `json:"allow_private_ips,omitempty"`
	// AllowedPrivateHosts are hostnames/IPs exempt from the private-IP
	// guard when AllowPrivateIPs is false.
	AllowedPrivateHosts []string `json:"allowed_private_hosts,omitempty"`
	// MaxRedirects defaults to 5; 0 = do not follow redirects.
	MaxRedirects *int `json:"max_redirects,omitempty"`
	// TLS optionally pins outbound TLS (curve preferences, minimum
	// version, CA bundle). Nil keeps Go's default client behavior.
	TLS *HTTPClientTLSConfig `json:"tls,omitempty"`
}

// HTTPClientTLSConfig pins outbound TLS for handlers whose endpoint
// requires a specific key-establishment group. Keto's native HTTPS
// listener accepts only pure MLKEM1024 over TLS 1.3, which Go's default
// client does not offer, so its remote_json authorizer sets
// curve_preferences to ["MLKEM1024"] and min_version to "1.3".
type HTTPClientTLSConfig struct {
	// CurvePreferences is the exact, ordered list of key-establishment
	// groups to offer, by Go tls.CurveID name: MLKEM1024,
	// X25519MLKEM768, X25519, P256, P384, P521. Listing only MLKEM1024
	// refuses classical-only servers instead of falling back.
	CurvePreferences []string `json:"curve_preferences,omitempty"`
	// MinVersion is "1.2" or "1.3". ML-KEM groups imply "1.3" when
	// unset and reject an explicit "1.2".
	MinVersion string `json:"min_version,omitempty"`
	// CAFile is a PEM CA bundle used as the only trust root. Empty
	// uses the system pool, which honors SSL_CERT_FILE.
	CAFile string `json:"ca_file,omitempty"`
	// CertFile and KeyFile are the PEM client certificate and key
	// presented to the endpoint, for mTLS listeners such as Keto's
	// native HTTPS read/write ports once client_auth is required.
	// Both must be set together; the pair is loaded (and fails
	// closed) when the transport is built, never at first request.
	CertFile string `json:"cert_file,omitempty"`
	KeyFile  string `json:"key_file,omitempty"`
}

// httpClientCurves maps config curve names to Go curve IDs. Names are
// exact and case-sensitive so a typo fails config validation instead
// of silently negotiating something else.
var httpClientCurves = map[string]tls.CurveID{
	"MLKEM1024":      tls.MLKEM1024,
	"X25519MLKEM768": tls.X25519MLKEM768,
	"X25519":         tls.X25519,
	"P256":           tls.CurveP256,
	"P384":           tls.CurveP384,
	"P521":           tls.CurveP521,
}

// validate checks the TLS pin's shape. It does not read CAFile; that
// happens when the transport is built.
func (t *HTTPClientTLSConfig) validate() error {
	if t == nil {
		return nil
	}
	if len(t.CurvePreferences) == 0 && t.MinVersion == "" && t.CAFile == "" && t.CertFile == "" && t.KeyFile == "" {
		return fmt.Errorf("http_client.tls must set at least one of curve_preferences, min_version, ca_file, cert_file/key_file")
	}
	if (t.CertFile == "") != (t.KeyFile == "") {
		return fmt.Errorf("http_client.tls.cert_file and http_client.tls.key_file must be set together")
	}
	seen := make(map[string]bool, len(t.CurvePreferences))
	mlkem := false
	for _, name := range t.CurvePreferences {
		if _, ok := httpClientCurves[name]; !ok {
			return fmt.Errorf("http_client.tls.curve_preferences: unknown curve %q (want MLKEM1024, X25519MLKEM768, X25519, P256, P384 or P521)", name)
		}
		if seen[name] {
			return fmt.Errorf("http_client.tls.curve_preferences: duplicate curve %q", name)
		}
		seen[name] = true
		if name == "MLKEM1024" || name == "X25519MLKEM768" {
			mlkem = true
		}
	}
	switch t.MinVersion {
	case "", "1.2", "1.3":
	default:
		return fmt.Errorf("http_client.tls.min_version %q is not supported (want \"1.2\" or \"1.3\")", t.MinVersion)
	}
	if mlkem && t.MinVersion == "1.2" {
		return fmt.Errorf("http_client.tls: ML-KEM curve preferences require min_version \"1.3\"")
	}
	return nil
}

// tlsConfig builds the client TLS config for the pin, preserving any
// unrelated fields (certificates, ServerName) from a base transport's
// config. Roots come from CAFile when set, else the base config's
// RootCAs when set, else the system pool (SSL_CERT_FILE).
func (t *HTTPClientTLSConfig) tlsConfig(base *tls.Config) (*tls.Config, error) {
	if base != nil && base.InsecureSkipVerify {
		return nil, fmt.Errorf("http_client.tls: base transport has InsecureSkipVerify set, refusing to pin TLS on an unverified transport")
	}
	var cfg *tls.Config
	if base != nil {
		cfg = base.Clone()
	} else {
		cfg = &tls.Config{}
	}
	if len(t.CurvePreferences) > 0 {
		cfg.CurvePreferences = make([]tls.CurveID, 0, len(t.CurvePreferences))
		for _, name := range t.CurvePreferences {
			cfg.CurvePreferences = append(cfg.CurvePreferences, httpClientCurves[name])
		}
	}
	switch t.MinVersion {
	case "1.2":
		cfg.MinVersion = tls.VersionTLS12
	case "1.3":
		cfg.MinVersion = tls.VersionTLS13
	case "":
		// An ML-KEM pin without an explicit floor still means TLS 1.3
		// only; never let it negotiate down.
		for _, curve := range cfg.CurvePreferences {
			if curve == tls.MLKEM1024 || curve == tls.X25519MLKEM768 {
				cfg.MinVersion = tls.VersionTLS13
			}
		}
	}
	if t.CertFile != "" {
		pair, err := tls.LoadX509KeyPair(t.CertFile, t.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("http_client.tls.cert_file/key_file: %w", err)
		}
		cfg.Certificates = []tls.Certificate{pair}
	}
	switch {
	case t.CAFile != "":
		pemBytes, err := os.ReadFile(t.CAFile) //nolint:gosec // operator-configured CA bundle path
		if err != nil {
			return nil, fmt.Errorf("http_client.tls.ca_file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("http_client.tls.ca_file %q contains no certificates", t.CAFile)
		}
		cfg.RootCAs = pool
	case cfg.RootCAs == nil:
		pool, err := x509.SystemCertPool()
		if err != nil {
			return nil, fmt.Errorf("http_client.tls: loading system roots (SSL_CERT_FILE): %w", err)
		}
		cfg.RootCAs = pool
	}
	return cfg, nil
}

const (
	DefaultHTTPClientTimeout      = 30 * time.Second
	DefaultHTTPClientMaxBodyBytes = 5 << 20
	DefaultHTTPClientMaxRedirects = 5
)

// Resolved returns the effective timeout, response cap and private-IP
// posture, validating the config.
func (c HTTPClientConfig) Resolved() (timeout time.Duration, maxBytes int64, allowPrivate bool, err error) {
	timeout = DefaultHTTPClientTimeout
	switch strings.ToLower(strings.TrimSpace(c.Timeout)) {
	case "":
	case "unlimited", "0", "0s":
		timeout = 0
	default:
		timeout, err = time.ParseDuration(c.Timeout)
		if err != nil {
			return 0, 0, false, fmt.Errorf("http_client.timeout: %w", err)
		}
		if timeout < 0 {
			return 0, 0, false, fmt.Errorf("http_client.timeout must not be negative")
		}
	}

	maxBytes = c.MaxResponseBytes
	switch {
	case maxBytes == 0:
		maxBytes = DefaultHTTPClientMaxBodyBytes
	case maxBytes < -1:
		return 0, 0, false, fmt.Errorf("http_client.max_response_bytes must be -1 (unlimited) or >= 0")
	}

	if c.Retries != nil && *c.Retries < 0 {
		return 0, 0, false, fmt.Errorf("http_client.retries must not be negative")
	}
	if c.MaxRedirects != nil && *c.MaxRedirects < 0 {
		return 0, 0, false, fmt.Errorf("http_client.max_redirects must not be negative")
	}

	if err := c.TLS.validate(); err != nil {
		return 0, 0, false, err
	}

	allowPrivate = c.AllowPrivateIPs == nil || *c.AllowPrivateIPs
	return timeout, maxBytes, allowPrivate, nil
}

// NewBoundedHTTPClient builds an http.Client with the configured timeout,
// redirect bound and private-IP guard. A nil base transport clones
// http.DefaultTransport; callers may pass their instrumented transport.
func NewBoundedHTTPClient(cfg HTTPClientConfig, base http.RoundTripper) (*http.Client, error) {
	timeout, _, allowPrivate, err := cfg.Resolved()
	if err != nil {
		return nil, err
	}

	transport, err := boundedTransport(cfg, allowPrivate, base)
	if err != nil {
		return nil, err
	}

	maxRedirects := DefaultHTTPClientMaxRedirects
	if cfg.MaxRedirects != nil {
		maxRedirects = *cfg.MaxRedirects
	}

	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if maxRedirects == 0 {
				return http.ErrUseLastResponse
			}
			if len(via) >= maxRedirects {
				return fmt.Errorf("http_client: stopped after %d redirects", maxRedirects)
			}
			return nil
		},
	}, nil
}

// BoundedTransport returns a transport enforcing the private-IP guard,
// for handlers that build their own retrying client around it.
func BoundedTransport(cfg HTTPClientConfig) (http.RoundTripper, error) {
	_, _, allowPrivate, err := cfg.Resolved()
	if err != nil {
		return nil, err
	}
	return boundedTransport(cfg, allowPrivate, nil)
}

func boundedTransport(cfg HTTPClientConfig, allowPrivate bool, base http.RoundTripper) (http.RoundTripper, error) {
	var tr *http.Transport
	switch b := base.(type) {
	case nil:
		tr = http.DefaultTransport.(*http.Transport).Clone()
	case *http.Transport:
		tr = b.Clone()
	default:
		// Instrumented/custom RoundTripper: wrap it, but neither the
		// dial guard nor a TLS pin can be injected. Only acceptable
		// when neither is configured; fail closed otherwise instead
		// of silently skipping the guard or the pin.
		if !allowPrivate {
			return nil, fmt.Errorf("http_client: allow_private_ips=false requires an *http.Transport base")
		}
		if cfg.TLS != nil {
			return nil, fmt.Errorf("http_client.tls requires an *http.Transport base")
		}
		return base, nil
	}

	if cfg.TLS != nil {
		// A transport that dials TLS itself ignores TLSClientConfig,
		// so the pin would silently not apply. Fail closed.
		if tr.DialTLS != nil || tr.DialTLSContext != nil {
			return nil, fmt.Errorf("http_client.tls: base transport sets DialTLS/DialTLSContext, which bypasses the TLS pin")
		}
		tlsCfg, err := cfg.TLS.tlsConfig(tr.TLSClientConfig)
		if err != nil {
			return nil, err
		}
		tr.TLSClientConfig = tlsCfg
		if tr.TLSNextProto == nil {
			// A non-nil TLSClientConfig conservatively disables
			// HTTP/2; keep attempting it like DefaultTransport does.
			tr.ForceAttemptHTTP2 = true
		}
	}

	if !allowPrivate {
		allowed := make(map[string]bool, len(cfg.AllowedPrivateHosts))
		for _, h := range cfg.AllowedPrivateHosts {
			allowed[strings.ToLower(strings.TrimSpace(h))] = true
		}
		dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			if allowed[strings.ToLower(host)] {
				return dialer.DialContext(ctx, network, addr)
			}
			ips, err := net.DefaultResolver.LookupIP(ctx, "ip", host)
			if err != nil {
				return nil, err
			}
			var lastErr error
			for _, ip := range ips {
				if isBlockedPrivateIP(ip) {
					lastErr = fmt.Errorf("http_client: refusing to dial private IP %s for host %q (allow_private_ips is false; add the host to allowed_private_hosts for internal services such as Keto)", ip, host)
					continue
				}
				conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
				if err == nil {
					return conn, nil
				}
				lastErr = err
			}
			if lastErr == nil {
				lastErr = fmt.Errorf("http_client: no addresses for host %q", host)
			}
			return nil, lastErr
		}
	}
	return tr, nil
}

// isBlockedPrivateIP reports whether ip is a non-loopback private,
// link-local or unspecified address. Loopback is always allowed: internal
// services bound to loopback are the explicit carve-out.
func isBlockedPrivateIP(ip net.IP) bool {
	if ip.IsLoopback() {
		return false
	}
	return ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified()
}

// ReadBoundedBody reads an upstream response body enforcing the configured
// size cap. Oversized bodies fail the request instead of being truncated
// into a parse error or, worse, a partial authorization answer.
func ReadBoundedBody(res *http.Response, cfg HTTPClientConfig) ([]byte, error) {
	_, maxBytes, _, err := cfg.Resolved()
	if err != nil {
		return nil, err
	}
	if maxBytes < 0 {
		return io.ReadAll(res.Body)
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > maxBytes {
		return nil, fmt.Errorf("http_client: upstream response body exceeds max_response_bytes (%d bytes)", maxBytes)
	}
	return body, nil
}

// BoundedBodyReader wraps a response body with the size cap for streaming
// JSON decoders. Reads past the cap return an error.
func BoundedBodyReader(res *http.Response, cfg HTTPClientConfig) (io.Reader, error) {
	_, maxBytes, _, err := cfg.Resolved()
	if err != nil {
		return nil, err
	}
	if maxBytes < 0 {
		return res.Body, nil
	}
	return &boundedReader{r: res.Body, remaining: maxBytes}, nil
}

type boundedReader struct {
	r         io.Reader
	remaining int64
}

func (b *boundedReader) Read(p []byte) (int, error) {
	if b.remaining < 0 {
		return 0, fmt.Errorf("http_client: upstream response body exceeds max_response_bytes")
	}
	if int64(len(p)) > b.remaining+1 {
		p = p[:b.remaining+1]
	}
	n, err := b.r.Read(p)
	b.remaining -= int64(n)
	if b.remaining < 0 {
		return n, fmt.Errorf("http_client: upstream response body exceeds max_response_bytes")
	}
	return n, err
}

// BoundedClientCache caches bounded clients per distinct config so
// connection pooling survives per-request handler config parsing.
type BoundedClientCache struct {
	mu sync.Mutex
	m  map[string]*http.Client
}

func NewBoundedClientCache() *BoundedClientCache {
	return &BoundedClientCache{m: map[string]*http.Client{}}
}

// Get returns the cached client for cfg, building it (and applying wrap,
// e.g. OpenTelemetry instrumentation) on first use.
func (c *BoundedClientCache) Get(cfg HTTPClientConfig, wrap func(http.RoundTripper) http.RoundTripper) (*http.Client, error) {
	keyBytes, err := json.Marshal(cfg)
	if err != nil {
		return nil, err
	}
	key := fmt.Sprintf("%x", sha512.Sum512(keyBytes))

	c.mu.Lock()
	defer c.mu.Unlock()
	if client, ok := c.m[key]; ok {
		return client, nil
	}
	client, err := NewBoundedHTTPClient(cfg, nil)
	if err != nil {
		return nil, err
	}
	if wrap != nil {
		client.Transport = wrap(client.Transport)
	}
	c.m[key] = client
	return client, nil
}
