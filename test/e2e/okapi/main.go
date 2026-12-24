// Copyright © 2023 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/urfave/negroni"

	"github.com/ory/oathkeeper/x"
	"github.com/ory/x/urlx"
)

// verifyMLDSA87 verifies the id_token minted by the Oathkeeper mutator
// against the JWKS Oathkeeper broadcasts. ML-DSA-87 only.
func verifyMLDSA87(token string) error {
	u := x.ParseURLOrPanic(os.Getenv("OATHKEEPER_API"))
	res, err := http.Get(urlx.AppendPaths(u, "/.well-known/jwks.json").String()) //nolint:gosec // e2e test server
	if err != nil {
		return err
	}
	defer res.Body.Close() //nolint:errcheck
	var set jose.JSONWebKeySet
	if err := json.NewDecoder(res.Body).Decode(&set); err != nil {
		return err
	}

	jws, err := jose.ParseSignedCompact(token, []jose.SignatureAlgorithm{jose.MLDSA87})
	if err != nil {
		return err
	}
	kid := jws.Signatures[0].Header.KeyID
	keys := set.Key(kid)
	if len(keys) == 0 {
		return fmt.Errorf("unknown kid %q", kid)
	}
	payload, err := jws.Verify(keys[0].Key)
	if err != nil {
		return err
	}
	var claims struct {
		Issuer string `json:"iss"`
		Expiry int64  `json:"exp"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return err
	}
	if claims.Issuer != "https://my-oathkeeper/" {
		return fmt.Errorf("unexpected issuer %q", claims.Issuer)
	}
	if claims.Expiry <= time.Now().Unix() {
		return fmt.Errorf("token expired")
	}
	return nil
}

func main() {
	router := http.NewServeMux()
	router.HandleFunc("GET /jwt", jwtHandler)

	port := os.Getenv("PORT")
	if port == "" {
		port = "6677"
	}

	n := negroni.Classic()
	n.UseHandler(router)
	n.UseFunc(func(w http.ResponseWriter, r *http.Request, next http.HandlerFunc) {
		token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if err := verifyMLDSA87(token); err != nil {
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		next(w, r)
	})
	server := http.Server{ //nolint:gosec // test server without custom timeouts is acceptable
		Addr:    fmt.Sprintf(":%s", port),
		Handler: n,
	}
	if err := server.ListenAndServe(); err != nil {
		panic(err)
	}
}

func jwtHandler(w http.ResponseWriter, _ *http.Request) {
	_, _ = w.Write([]byte("ok"))
}
