// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package helper_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ory/herodot"

	"github.com/ory/oathkeeper/helper"
)

// Upstream v26.2.5: shared mutable herodot error globals leaked details
// (JWT claims, issuers) across requests. The pinned herodot already
// returns fresh instances from every constructor; pin that behaviour for
// both herodot and the fork's helper constructors so a future bump or
// refactor cannot silently reintroduce shared globals.
func TestErrorConstructorsReturnFreshInstances(t *testing.T) {
	t.Parallel()

	constructors := map[string]func() *herodot.DefaultError{
		"herodot.ErrNotFound":            herodot.ErrNotFound,
		"herodot.ErrUnauthorized":        herodot.ErrUnauthorized,
		"herodot.ErrForbidden":           herodot.ErrForbidden,
		"herodot.ErrInternalServerError": herodot.ErrInternalServerError,
		"herodot.ErrBadRequest":          herodot.ErrBadRequest,
		"helper.ErrForbidden":            helper.ErrForbidden,
		"helper.ErrUnauthorized":         helper.ErrUnauthorized,
		"helper.ErrMatchesNoRule":        helper.ErrMatchesNoRule,
		"helper.ErrTooManyRequests":      helper.ErrTooManyRequests,
	}
	for name, ctor := range constructors {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			first := ctor().WithReason("first request secret").WithDetail("jwt_claims", "first")
			second := ctor()
			require.NotSame(t, first, second)
			assert.Empty(t, second.ReasonField, "reason leaked across instances")
			assert.Empty(t, second.DetailsField, "details leaked across instances")
		})
	}
}
