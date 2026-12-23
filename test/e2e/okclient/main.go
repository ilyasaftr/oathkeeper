// Copyright © 2023 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/golang-jwt/jwt/v5"

	"github.com/ory/oathkeeper/x"
	"github.com/ory/x/cmdx"
	"github.com/ory/x/urlx"
)

var tokenValid = func() string {
	raw, err := os.ReadFile("./jwks-authn.json")
	cmdx.Must(err, "%s", err)
	var keys jose.JSONWebKeySet
	cmdx.Must(json.Unmarshal(raw, &keys), "")
	key := keys.Keys[0]

	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.MLDSA87, Key: key.Key},
		(&jose.SignerOptions{}).WithHeader("kid", key.KeyID).WithType("JWT"),
	)
	cmdx.Must(err, "%s", err)
	payload, err := json.Marshal(jwt.MapClaims{
		"sub": "foobar",
		"exp": time.Now().UTC().Add(time.Hour).Unix(),
	})
	cmdx.Must(err, "%s", err)
	obj, err := signer.Sign(payload)
	cmdx.Must(err, "%s", err)
	signed, err := obj.CompactSerialize()
	cmdx.Must(err, "%s", err)
	return signed
}()

func main() {
	res, body := requestWithJWT(tokenValid)
	if res.StatusCode != 200 {
		panic("proxy: expected 200: " + body)
	}

	res, body = requestWithJWT("not.valid.token")
	if res.StatusCode != 401 {
		panic("proxy: expected 401: " + body)
	}

	res, body = decisionWithJWT(tokenValid)
	if res.StatusCode != 200 {
		panic("decision: expected 200: " + body)
	}

	res, body = decisionWithJWT("not.valid.token")
	if res.StatusCode != 401 {
		panic("decision: expected 401: " + body)
	}
}

func requestWithJWT(token string) (*http.Response, string) {
	pu := x.ParseURLOrPanic(os.Getenv("OATHKEEPER_PROXY"))
	req, err := http.NewRequest("GET", urlx.AppendPaths(pu, "/jwt").String(), nil)
	cmdx.Must(err, "%s", err)
	req.Header.Set("Authorization", "Bearer "+token)
	res, err := http.DefaultClient.Do(req)
	cmdx.Must(err, "%s", err)
	defer res.Body.Close() //nolint:errcheck
	body, err := io.ReadAll(res.Body)
	cmdx.Must(err, "%s", err)
	return res, string(body)
}

func decisionWithJWT(token string) (*http.Response, string) {
	pu := x.ParseURLOrPanic(os.Getenv("OATHKEEPER_API"))
	req, err := http.NewRequest("GET", urlx.AppendPaths(pu, "decisions", "jwt").String(), nil)
	cmdx.Must(err, "%s", err)
	req.Header.Set("Authorization", "Bearer "+token)
	res, err := http.DefaultClient.Do(req)
	cmdx.Must(err, "%s", err)
	defer res.Body.Close() //nolint:errcheck
	body, err := io.ReadAll(res.Body)
	cmdx.Must(err, "%s", err)
	return res, string(body)
}
