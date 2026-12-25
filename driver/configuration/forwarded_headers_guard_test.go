// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package configuration_test

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// D5 guard (Phase C2 item 2): forwarded-header trust is opt-in only.
// Klawu's posture is serve.proxy.trust_forwarded_headers=false and
// serve.api.trust_forwarded_headers=false (pinned explicitly in
// klawu-ory config); the defaults must stay false so a rebase or a
// dropped config line cannot silently start trusting spoofable
// X-Forwarded-* headers for rule matching or return_to building.
// Behaviour with trust off is covered by
// proxy.TestDoNotUseXForwardedWhenUntrusted and the decision API
// tests; this guard pins the defaults themselves.
func TestForwardedHeaderTrustDefaultsOff(t *testing.T) {
	p := setup(t)
	assert.False(t, p.ProxyTrustForwardedHeaders(),
		"serve.proxy.trust_forwarded_headers must default to false")
	assert.False(t, p.APITrustForwardedHeaders(),
		"serve.api.trust_forwarded_headers must default to false")
}

func TestForwardedHeaderTrustSchemaDefaultsOff(t *testing.T) {
	raw, err := os.ReadFile("../../.schema/config.schema.json")
	require.NoError(t, err)
	var schema any
	require.NoError(t, json.Unmarshal(raw, &schema))

	found := 0
	var walk func(v any)
	walk = func(v any) {
		switch node := v.(type) {
		case map[string]any:
			if prop, ok := node["trust_forwarded_headers"].(map[string]any); ok {
				found++
				assert.Equal(t, false, prop["default"],
					"every trust_forwarded_headers schema default must stay false")
			}
			for _, child := range node {
				walk(child)
			}
		case []any:
			for _, child := range node {
				walk(child)
			}
		}
	}
	walk(schema)
	// proxy, api, and error-redirect return_to surfaces.
	assert.GreaterOrEqual(t, found, 3,
		"expected trust_forwarded_headers on proxy, api and redirect schemas")
}
