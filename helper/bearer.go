// Copyright © 2023 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package helper

import (
	"net/http"
	"strings"
)

const (
	defaultAuthorizationHeader = "Authorization"
)

type BearerTokenLocation struct {
	Header         *string `json:"header"`
	QueryParameter *string `json:"query_parameter"`
	Cookie         *string `json:"cookie"`
}

func BearerTokenFromRequest(r *http.Request, tokenLocation *BearerTokenLocation) string {
	if tokenLocation != nil {
		if tokenLocation.Header != nil {
			if *tokenLocation.Header == defaultAuthorizationHeader {
				return DefaultBearerTokenFromRequest(r)
			}
			return r.Header.Get(*tokenLocation.Header)
		} else if tokenLocation.QueryParameter != nil {
			if r.URL == nil {
				return ""
			}
			return r.URL.Query().Get(*tokenLocation.QueryParameter)
		} else if tokenLocation.Cookie != nil {
			cookie, err := r.Cookie(*tokenLocation.Cookie)
			if err != nil {
				return ""
			}
			return cookie.Value
		}
	}

	return DefaultBearerTokenFromRequest(r)
}

func DefaultBearerTokenFromRequest(r *http.Request) string {
	return authorizationTokenFromRequest(r, "bearer")
}

// AuthorizationTokenFromRequest is BearerTokenFromRequest plus the RFC 9449
// DPoP authorization scheme: when the token comes from the Authorization
// header, both "Bearer <token>" and "DPoP <token>" are accepted and the
// token is returned without its scheme. Custom token locations behave
// exactly as in BearerTokenFromRequest.
//
// Accepting the scheme here does not enforce sender constraining: the
// original Authorization header is forwarded verbatim to the session store
// (see AuthenticatorBearerTokenConfiguration), and the session store is
// responsible for rejecting a DPoP-bound token presented as Bearer (and
// vice versa) with a WWW-Authenticate challenge.
func AuthorizationTokenFromRequest(r *http.Request, tokenLocation *BearerTokenLocation) string {
	if tokenLocation == nil {
		return DefaultAuthorizationTokenFromRequest(r)
	}
	if tokenLocation.Header != nil {
		if *tokenLocation.Header == defaultAuthorizationHeader {
			return DefaultAuthorizationTokenFromRequest(r)
		}
		return r.Header.Get(*tokenLocation.Header)
	}
	if tokenLocation.QueryParameter == nil && tokenLocation.Cookie == nil {
		return DefaultAuthorizationTokenFromRequest(r)
	}
	return BearerTokenFromRequest(r, tokenLocation)
}

// DefaultAuthorizationTokenFromRequest returns the token from an
// Authorization header carrying either the Bearer or the DPoP scheme.
func DefaultAuthorizationTokenFromRequest(r *http.Request) string {
	return authorizationTokenFromRequest(r, "bearer", "dpop")
}

func authorizationTokenFromRequest(r *http.Request, schemes ...string) string {
	split := strings.SplitN(r.Header.Get(defaultAuthorizationHeader), " ", 2)
	if len(split) != 2 {
		return ""
	}
	for _, scheme := range schemes {
		if strings.EqualFold(split[0], scheme) {
			return split[1]
		}
	}
	return ""
}
