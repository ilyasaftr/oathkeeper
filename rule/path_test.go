// Copyright © 2023 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package rule

import (
	"context"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ory/oathkeeper/driver/configuration"
)

func TestNormalizePath(t *testing.T) {
	for _, tc := range []struct {
		raw     string
		expect  string
		wantErr bool
	}{
		{raw: "", expect: ""},
		{raw: "/", expect: "/"},
		{raw: "/public/docs", expect: "/public/docs"},
		{raw: "/public/docs/", expect: "/public/docs"},
		{raw: "/public/a%20b", expect: "/public/a b"},
		{raw: "/public/caf%C3%A9", expect: "/public/café"},
		{raw: "/public/%2e%2e/admin", expect: "/admin"},
		{raw: "/public/../admin", expect: "/admin"},
		{raw: "/public/./docs", expect: "/public/docs"},
		{raw: "//admin", expect: "/admin"},
		{raw: "/public//docs", expect: "/public/docs"},
		{raw: "/../admin", expect: "/admin"},
		{raw: "/public/%252e%252e/admin", wantErr: true},
		{raw: "/public/%252fadmin", wantErr: true},
		{raw: "/public%2fadmin", wantErr: true},
		{raw: "/public%2Fadmin", wantErr: true},
		{raw: "/public\\admin", wantErr: true},
		{raw: "/public%5cadmin", wantErr: true},
		{raw: "/public/..\\admin", wantErr: true},
		{raw: "/public/;params/admin", wantErr: true},
		{raw: "/public%3b/admin", wantErr: true},
		{raw: "/public%3fadmin", wantErr: true},
		{raw: "/public%00/admin", wantErr: true},
		{raw: "/public%c0%afadmin", wantErr: true},
		{raw: "/public/%zz", wantErr: true},
		{raw: "public/docs", wantErr: true},
		{raw: "/public/a b", wantErr: true},
	} {
		t.Run(tc.raw, func(t *testing.T) {
			got, err := NormalizePath(tc.raw)
			if tc.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.expect, got)
		})
	}
}

// TestMatchPathNormalizationBypass ensures a path that an upstream would
// serve as /admin cannot match the permissive /public rule.
func TestMatchPathNormalizationBypass(t *testing.T) {
	for _, strategy := range []configuration.MatchingStrategy{configuration.Glob, configuration.Regexp} {
		t.Run(string(strategy), func(t *testing.T) {
			repo := NewRepositoryMemory(&mockRepositoryRegistry{t: t})
			require.NoError(t, repo.SetMatchingStrategy(context.Background(), strategy))
			publicURL := "http://example.com/public/<**>"
			adminURL := "http://example.com/admin<**>"
			if strategy == configuration.Regexp {
				publicURL = "http://example.com/public/<.*>"
				adminURL = "http://example.com/admin<.*>"
			}
			repo.WithRules([]Rule{
				{ID: "public", Match: &Match{URL: publicURL, Methods: []string{"GET"}}},
				{ID: "admin", Match: &Match{URL: adminURL, Methods: []string{"GET"}}},
			})

			match := func(rawURL string) (*Rule, error) {
				u, err := url.Parse(rawURL)
				require.NoError(t, err)
				return repo.Match(context.Background(), "GET", u, ProtocolHTTP)
			}

			for _, rawURL := range []string{
				"http://example.com/public/docs",
				"http://example.com/public/a%20b",
			} {
				rl, err := match(rawURL)
				require.NoError(t, err, rawURL)
				assert.Equal(t, "public", rl.ID, rawURL)
			}

			for _, rawURL := range []string{
				"http://example.com/public/%2e%2e/admin",
				"http://example.com/public/../admin",
				"http://example.com//admin",
				"http://example.com/public/%2e%2e%2fadmin",
			} {
				rl, err := match(rawURL)
				if err == nil {
					assert.Equal(t, "admin", rl.ID, rawURL)
				}
			}

			for _, rawURL := range []string{
				"http://example.com/public/%252e%252e/admin",
				"http://example.com/public%2f..%2fadmin",
				"http://example.com/public/..%5cadmin",
				"http://example.com/public/;x/../admin",
			} {
				rl, err := match(rawURL)
				require.Error(t, err, rawURL)
				assert.Nil(t, rl, rawURL)
			}
		})
	}
}
