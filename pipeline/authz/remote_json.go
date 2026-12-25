// Copyright © 2023 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package authz

import (
	"bytes"
	"crypto/sha512"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"text/template"
	"time"

	"github.com/pkg/errors"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"

	"github.com/ory/x/httpx"
	"github.com/ory/x/otelx"

	"github.com/ory/oathkeeper/helper"
	"github.com/ory/oathkeeper/pipeline"
	"github.com/ory/oathkeeper/pipeline/authn"
	"github.com/ory/oathkeeper/x"
)

// AuthorizerRemoteJSONConfiguration represents a configuration for the remote_json authorizer.
type AuthorizerRemoteJSONConfiguration struct {
	Remote                           string                                  `json:"remote"`
	Headers                          map[string]string                       `json:"headers"`
	Payload                          string                                  `json:"payload"`
	ForwardResponseHeadersToUpstream []string                                `json:"forward_response_headers_to_upstream"`
	Retry                            *AuthorizerRemoteJSONRetryConfiguration `json:"retry"`
	HTTPClient                       helper.HTTPClientConfig                 `json:"http_client"`
}

type AuthorizerRemoteJSONRetryConfiguration struct {
	Timeout string `json:"max_delay"`
	MaxWait string `json:"give_up_after"`
}

// PayloadTemplateID returns a string with which to associate the payload template.
func (c *AuthorizerRemoteJSONConfiguration) PayloadTemplateID() string {
	return fmt.Sprintf("%x", sha512.Sum512([]byte(c.Payload)))
}

// AuthorizerRemoteJSON implements the Authorizer interface.
type AuthorizerRemoteJSON struct {
	d dependencies

	clients map[string]*http.Client
	mu      sync.Mutex
	t       *template.Template
}

// NewAuthorizerRemoteJSON creates a new AuthorizerRemoteJSON.
func NewAuthorizerRemoteJSON(d dependencies) *AuthorizerRemoteJSON {
	return &AuthorizerRemoteJSON{
		clients: map[string]*http.Client{},
		t:       x.NewTemplate("remote_json"),
		d:       d,
	}
}

// clientFor builds (and caches) the bounded, retrying client for a config.
// The Keto check path is internal: private IPs stay allowed unless the
// operator explicitly sets http_client.allow_private_ips=false, in which
// case allowed_private_hosts must carry the Keto host.
func (a *AuthorizerRemoteJSON) clientFor(c *AuthorizerRemoteJSONConfiguration) (*http.Client, error) {
	keyBytes, err := json.Marshal(c.HTTPClient)
	if err != nil {
		return nil, err
	}
	retry := c.Retry
	if retry == nil {
		retry = &AuthorizerRemoteJSONRetryConfiguration{}
	}
	key := fmt.Sprintf("%x|%s|%s", sha512.Sum512(keyBytes), retry.Timeout, retry.MaxWait)

	a.mu.Lock()
	defer a.mu.Unlock()
	if client, ok := a.clients[key]; ok {
		return client, nil
	}

	timeout, _, _, err := c.HTTPClient.Resolved()
	if err != nil {
		return nil, err
	}
	transport, err := helper.BoundedTransport(c.HTTPClient)
	if err != nil {
		return nil, err
	}

	opts := []httpx.ResilientOptions{}
	if retry.MaxWait != "" {
		maxWait, err := time.ParseDuration(retry.MaxWait)
		if err != nil {
			return nil, err
		}
		opts = append(opts, httpx.ResilientClientWithMaxRetryWait(maxWait))
	}
	if c.HTTPClient.Retries != nil {
		opts = append(opts, httpx.ResilientClientWithMaxRetry(*c.HTTPClient.Retries))
	}
	if timeout > 0 {
		opts = append(opts, httpx.ResilientClientWithConnectionTimeout(timeout))
	}
	resilient := httpx.NewResilientClient(opts...)
	resilient.HTTPClient.Transport = transport
	client := resilient.StandardClient()
	client.Timeout = timeout
	client.Transport = otelhttp.NewTransport(client.Transport)
	a.clients[key] = client
	return client, nil
}

// GetID implements the Authorizer interface.
func (a *AuthorizerRemoteJSON) GetID() string {
	return "remote_json"
}

// Authorize implements the Authorizer interface.
func (a *AuthorizerRemoteJSON) Authorize(r *http.Request, session *authn.AuthenticationSession, config json.RawMessage, rl pipeline.Rule) (err error) {
	ctx, span := a.d.Tracer(r.Context()).Tracer().Start(r.Context(), "pipeline.authz.AuthorizerRemoteJSON.Authorize")
	defer otelx.End(span, &err)
	r = r.WithContext(ctx)

	c, err := a.Config(config)
	if err != nil {
		return err
	}

	templateID := c.PayloadTemplateID()
	t := a.t.Lookup(templateID)
	if t == nil {
		var err error
		t, err = a.t.New(templateID).Parse(c.Payload)
		if err != nil {
			return errors.WithStack(err)
		}
	}

	var body bytes.Buffer
	if err := t.Execute(&body, session); err != nil {
		return errors.WithStack(err)
	}

	var j json.RawMessage
	if err := json.Unmarshal(body.Bytes(), &j); err != nil {
		return errors.Wrap(err, "payload is not a JSON text")
	}

	req, err := http.NewRequestWithContext(r.Context(), "POST", c.Remote, &body)
	if err != nil {
		return errors.WithStack(err)
	}
	req.Header.Add("Content-Type", "application/json")
	authz := r.Header.Get("Authorization")
	if authz != "" {
		req.Header.Add("Authorization", authz)
	}

	for hdr, templateString := range c.Headers {
		var tmpl *template.Template
		var err error

		templateId := fmt.Sprintf("%s:%s", rl.GetID(), hdr)
		tmpl = a.t.Lookup(templateId)
		if tmpl == nil {
			tmpl, err = a.t.New(templateId).Parse(templateString)
			if err != nil {
				return errors.Wrapf(err, `booo error parsing headers template "%s" in rule "%s"`, templateString, rl.GetID())
			}
		}

		headerValue := bytes.Buffer{}
		err = tmpl.Execute(&headerValue, session)
		if err != nil {
			return errors.Wrapf(err, `error executing headers template "%s" in rule "%s"`, templateString, rl.GetID())
		}
		// Don't send empty headers
		if headerValue.String() == "" {
			continue
		}

		req.Header.Set(hdr, headerValue.String())
	}

	client, err := a.clientFor(c)
	if err != nil {
		return NewErrAuthorizerMisconfigured(a, err)
	}
	res, err := client.Do(req.WithContext(r.Context()))
	if err != nil {
		return errors.WithStack(err)
	}
	defer func() { _ = res.Body.Close() }()
	// Drain under the size cap: an oversized authorizer response fails
	// closed instead of being ignored.
	if _, err := helper.ReadBoundedBody(res, c.HTTPClient); err != nil {
		return errors.WithStack(err)
	}

	if res.StatusCode == http.StatusTooManyRequests {
		return errors.WithStack(helper.NewErrTooManyRequestsWithHeaders(res))
	} else if res.StatusCode == http.StatusForbidden {
		return errors.WithStack(helper.ErrForbidden())
	} else if res.StatusCode != http.StatusOK {
		return errors.Errorf("expected status code %d but got %d", http.StatusOK, res.StatusCode)
	}

	for _, allowedHeader := range c.ForwardResponseHeadersToUpstream {
		session.SetHeader(allowedHeader, res.Header.Get(allowedHeader))
	}

	return nil
}

// Validate implements the Authorizer interface.
func (a *AuthorizerRemoteJSON) Validate(config json.RawMessage) error {
	if !a.d.Config().AuthorizerIsEnabled(a.GetID()) {
		return NewErrAuthorizerNotEnabled(a)
	}

	_, err := a.Config(config)
	return err
}

// Config merges config and the authorizer's configuration and validates the
// resulting configuration. It reports an error if the configuration is invalid.
func (a *AuthorizerRemoteJSON) Config(config json.RawMessage) (*AuthorizerRemoteJSONConfiguration, error) {
	var c AuthorizerRemoteJSONConfiguration
	if err := a.d.Config().AuthorizerConfig(a.GetID(), config, &c); err != nil {
		return nil, NewErrAuthorizerMisconfigured(a, err)
	}

	if c.ForwardResponseHeadersToUpstream == nil {
		c.ForwardResponseHeadersToUpstream = []string{}
	}

	if _, _, _, err := c.HTTPClient.Resolved(); err != nil {
		return nil, NewErrAuthorizerMisconfigured(a, err)
	}
	if c.Retry != nil {
		if c.Retry.Timeout != "" {
			if _, err := time.ParseDuration(c.Retry.Timeout); err != nil {
				return nil, err
			}
		}
		if c.Retry.MaxWait != "" {
			if _, err := time.ParseDuration(c.Retry.MaxWait); err != nil {
				return nil, err
			}
		}
	}

	return &c, nil
}
