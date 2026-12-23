// SPDX-License-Identifier: MIT

package tpm2

import (
	"encoding/hex"
	"testing"
)

func TestDeriveSessionKeyForBoundEmptyAuthValue(t *testing.T) {
	nonceTPM := make([]byte, 32)
	nonceCaller := make([]byte, 32)
	for i := range nonceTPM {
		nonceTPM[i] = byte(i)
		nonceCaller[i] = byte(i + 32)
	}

	if got := deriveSessionKey(AlgSHA256, nil, nil, nonceTPM, nonceCaller, false); got != nil {
		t.Fatalf("unbound unsalted session key = %x, want nil", got)
	}

	got := hex.EncodeToString(
		deriveSessionKey(AlgSHA256, nil, nil, nonceTPM, nonceCaller, true))
	const want = "44e330a769f7b73c7c895449986bb8f4b322b7a8722a0da0830331a23896ac55"
	if got != want {
		t.Fatalf("bound empty-auth session key = %s, want %s", got, want)
	}
}
