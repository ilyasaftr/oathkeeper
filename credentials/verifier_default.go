// Copyright © 2023 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package credentials

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/golang-jwt/jwt/v5"
	"github.com/pkg/errors"

	"github.com/ory/herodot"
	"github.com/ory/oathkeeper/helper"
	"github.com/ory/x/jwtx"
	"github.com/ory/x/stringsx"
)

var _ Verifier = new(VerifierDefault)

type VerifierDefault struct {
	r FetcherRegistry
}

func NewVerifierDefault(f FetcherRegistry) *VerifierDefault {
	return &VerifierDefault{r: f}
}

// Verify verifies an ML-DSA-87 JWT. The jwt authenticator is a
// Klawu-controlled surface (tokens are issued by Hydra or the id_token
// mutator), so any other algorithm in the validation context or the token
// header fails closed instead of falling back to a classical verifier.
func (v *VerifierDefault) Verify(ctx context.Context, token string, r *ValidationContext) (*jwt.Token, error) {
	if len(r.Algorithms) == 0 {
		return nil, herodot.ErrBadRequest().WithReasonf("No allowed algorithms configured; only %s is supported.", AlgorithmMLDSA87)
	}
	for _, alg := range r.Algorithms {
		if alg != AlgorithmMLDSA87 {
			return nil, herodot.ErrBadRequest().WithReasonf("Signing algorithm %q is not allowed; only %s is supported.", alg, AlgorithmMLDSA87)
		}
	}

	jws, err := jose.ParseSignedCompact(token, []jose.SignatureAlgorithm{jose.MLDSA87})
	if err != nil {
		return nil, herodot.ErrUnauthorized().WithReasonf("JSON Web Token is not a valid %s token.", AlgorithmMLDSA87)
	}
	if len(jws.Signatures) != 1 {
		return nil, herodot.ErrBadRequest().WithReason("The JSON Web Token must contain exactly one signature.")
	}
	kid := jws.Signatures[0].Header.KeyID
	if kid == "" {
		return nil, herodot.ErrBadRequest().WithReason("The JSON Web Token must contain a kid header value but did not.")
	}
	key, err := v.r.CredentialsFetcher().ResolveKey(ctx, r.KeyURLs, kid, "sig")
	if err != nil {
		return nil, err
	}
	if key.Algorithm != "" && key.Algorithm != AlgorithmMLDSA87 {
		return nil, herodot.ErrBadRequest().WithReason("The signing key algorithm does not match the algorithm from the token header.")
	}
	pub := key.Public()
	if !IsMLDSA87PublicKey(pub.Key) {
		return nil, herodot.ErrBadRequest().WithReason("The signing key algorithm does not match the algorithm from the token header.")
	}
	payload, err := jws.Verify(pub.Key)
	if err != nil {
		return nil, herodot.ErrUnauthorized().WithReason("JSON Web Token signature is invalid.")
	}
	claims := jwt.MapClaims{}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, herodot.ErrBadRequest().WithReason("Unable to decode JSON Web Token claims.")
	}

	now := time.Now()
	if exp, err := claims.GetExpirationTime(); err == nil && exp != nil && !exp.After(now) {
		return nil, herodot.ErrUnauthorized().WithReason("JSON Web Token is expired.")
	}
	if nbf, err := claims.GetNotBefore(); err == nil && nbf != nil && nbf.After(now) {
		return nil, herodot.ErrUnauthorized().WithReason("JSON Web Token is not yet valid.")
	}
	if iat, err := claims.GetIssuedAt(); err == nil && iat != nil && iat.After(now) {
		return nil, herodot.ErrUnauthorized().WithReason("JSON Web Token was issued in the future.")
	}

	parsedClaims := jwtx.ParseMapStringInterfaceClaims(claims)
	for _, audience := range r.Audiences {
		if !slices.Contains(parsedClaims.Audience, audience) {
			return nil, herodot.ErrUnauthorized().WithReasonf("Token audience %v is not intended for target audience %s.", parsedClaims.Audience, audience)
		}
	}
	if len(r.Issuers) > 0 && !slices.Contains(r.Issuers, parsedClaims.Issuer) {
		return nil, herodot.ErrUnauthorized().WithReasonf("Token issuer does not match any trusted issuer %s.", parsedClaims.Issuer).
			WithDetail("received issuers", strings.Join(r.Issuers, ", "))
	}

	s, k := scope(claims)
	delete(claims, k)
	claims["scp"] = s

	if r.ScopeStrategy != nil {
		for _, sc := range r.Scope {
			if !r.ScopeStrategy(s, sc) {
				return nil, herodot.ErrUnauthorized().WithReasonf(`JSON Web Token is missing required scope "%s".`, sc)
			}
		}
	} else if len(r.Scope) > 0 {
		return nil, errors.WithStack(helper.ErrRuleFeatureDisabled().WithReason("Scope validation was requested but scope strategy is set to \"none\"."))
	}

	return &jwt.Token{
		Raw:    token,
		Method: jwt.SigningMethodNone,
		Header: map[string]interface{}{"alg": AlgorithmMLDSA87, "kid": kid},
		Claims: claims,
		Valid:  true,
	}, nil
}

func scope(claims map[string]interface{}) ([]string, string) {
	var ok bool
	var interim interface{}
	var key string

	for _, k := range []string{"scp", "scope", "scopes"} {
		if interim, ok = claims[k]; ok {
			key = k
			break
		}
	}

	if !ok {
		return []string{}, key
	}

	switch i := interim.(type) {
	case []string:
		return i, key
	case []interface{}:
		vs := make([]string, len(i))
		for k, v := range i {
			if vv, ok := v.(string); ok {
				vs[k] = vv
			}
		}
		return vs, key
	case string:
		return stringsx.Splitx(i, " "), key
	default:
		return []string{}, key
	}
}
