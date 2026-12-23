// SPDX-License-Identifier: MIT

package tpm2

import (
	"encoding/hex"
	"testing"
)

func TestPCRSelectionDigestUsesDRTMPowerOnValues(t *testing.T) {
	tpm := &TPM{pcr: newPCRState()}
	selection := []pcrSelection{{
		hash:      AlgSHA256,
		selectMap: fullPCRBitmap(),
	}}

	got := hex.EncodeToString(tpm.pcrSelectionDigest(AlgSHA256, selection))
	const want = "019de64c9318655e422c3d03831169896e31f02a1d74e4d8fef575bf4e0d75fa"
	if got != want {
		t.Fatalf("SHA-256 PCR selection digest = %s, want %s", got, want)
	}
}
