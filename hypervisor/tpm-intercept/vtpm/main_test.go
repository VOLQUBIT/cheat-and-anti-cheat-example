// Copyright VOLQUBIT Inc.
// For educational use only. Do not misuse.
// VOLQUBIT Inc. assumes no responsibility for any damages arising from the use of this code.

package main

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/deploymenttheory/go-sdk-vtpm2/tpm2"
)

func tpmFrame(tag uint16, code uint32, body []byte) []byte {
	out := make([]byte, 0, 10+len(body))
	out = append(out, byte(tag>>8), byte(tag))
	out = binary.BigEndian.AppendUint32(out, uint32(10+len(body)))
	out = binary.BigEndian.AppendUint32(out, code)
	return append(out, body...)
}

func responseCode(response []byte) uint32 {
	if len(response) < tpmHeaderSize {
		return 0xffffffff
	}
	return binary.BigEndian.Uint32(response[6:10])
}

func startAuthSessionCommand(sessionType byte) []byte {
	body := make([]byte, 0, 49)
	body = binary.BigEndian.AppendUint32(body, 0x40000007)
	body = binary.BigEndian.AppendUint32(body, 0x40000001)
	body = append(body, 0, 32)
	body = append(body, make([]byte, 32)...)
	body = append(body, 0, 0)
	body = append(body, sessionType)
	body = append(body, 0, 0x10)
	body = append(body, 0, 0x0b)
	return tpmFrame(0x8001, 0x00000176, body)
}

func policyAuthValueCommand(session uint32) []byte {
	body := binary.BigEndian.AppendUint32(nil, session)
	return tpmFrame(0x8001, 0x0000016b, body)
}

func flushContextCommand(handle uint32) []byte {
	body := binary.BigEndian.AppendUint32(nil, handle)
	return tpmFrame(0x8001, 0x00000165, body)
}

func getCapabilityCommand(capability, property, count uint32) []byte {
	body := make([]byte, 0, 12)
	body = binary.BigEndian.AppendUint32(body, capability)
	body = binary.BigEndian.AppendUint32(body, property)
	body = binary.BigEndian.AppendUint32(body, count)
	return tpmFrame(0x8001, 0x0000017a, body)
}

func newStartedTestServer(t *testing.T) *server {
	t.Helper()
	s, err := newServer("", &logger{})
	if err != nil {
		t.Fatalf("newServer: %v", err)
	}
	response := s.executeTPM(tpmFrame(0x8001, 0x00000144, []byte{0, 0}))
	if responseCode(response) != 0 {
		t.Fatalf("Startup rc = 0x%08x", responseCode(response))
	}
	return s
}

func TestStartAuthSessionHandlesMatchRealTPM(t *testing.T) {
	cases := []struct {
		name        string
		sessionType byte
		wantHandle  uint32
		wantPolicy  bool
	}{
		{"hmac", 0, 0x02000000, false},
		{"policy", 1, 0x03000000, true},
		{"trial", 3, 0x03000000, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := newStartedTestServer(t)
			response := s.executeTPM(startAuthSessionCommand(tc.sessionType))
			if responseCode(response) != 0 {
				t.Fatalf("StartAuthSession rc = 0x%08x", responseCode(response))
			}
			handle := binary.BigEndian.Uint32(response[10:14])
			if handle != tc.wantHandle {
				t.Fatalf("session handle = 0x%08x, want 0x%08x", handle, tc.wantHandle)
			}

			policyResponse := s.executeTPM(policyAuthValueCommand(handle))
			if tc.wantPolicy {
				if responseCode(policyResponse) != 0 {
					t.Fatalf("PolicyAuthValue rc = 0x%08x", responseCode(policyResponse))
				}
			} else if responseCode(policyResponse) == 0 {
				t.Fatal("PolicyAuthValue unexpectedly accepted an HMAC session")
			}

			flushResponse := s.executeTPM(flushContextCommand(handle))
			if responseCode(flushResponse) != 0 {
				t.Fatalf("FlushContext rc = 0x%08x", responseCode(flushResponse))
			}
		})
	}
}

func TestCommandCapabilityAdvertisesResponseHandles(t *testing.T) {
	s := newStartedTestServer(t)
	for _, tc := range []struct {
		code        uint32
		wantHandles uint32
		wantRHandle bool
	}{
		{0x00000176, 2, true},
		{0x00000131, 1, true},
		{0x00000157, 1, true},
		{0x00000167, 0, true},
		{0x0000016b, 1, false},
		{0x00000165, 0, false},
	} {
		response := s.executeTPM(getCapabilityCommand(2, tc.code, 1))
		if responseCode(response) != 0 || len(response) < 23 {
			t.Fatalf("GetCapability(0x%08x) rc = 0x%08x", tc.code, responseCode(response))
		}
		info := binary.BigEndian.Uint32(response[19:23])
		if got := (info >> 25) & 7; got != tc.wantHandles {
			t.Errorf("command 0x%08x cHandles = %d, want %d", tc.code, got, tc.wantHandles)
		}
		if got := (info>>28)&1 == 1; got != tc.wantRHandle {
			t.Errorf("command 0x%08x rHandle = %v, want %v", tc.code, got, tc.wantRHandle)
		}
	}
}

func TestHandleCapabilitySeparatesSessionTypes(t *testing.T) {
	s := newStartedTestServer(t)
	hmacResponse := s.executeTPM(startAuthSessionCommand(0))
	policyResponse := s.executeTPM(startAuthSessionCommand(1))
	if responseCode(hmacResponse) != 0 || responseCode(policyResponse) != 0 {
		t.Fatalf("StartAuthSession failed: hmac=0x%08x policy=0x%08x",
			responseCode(hmacResponse), responseCode(policyResponse))
	}

	for _, tc := range []struct {
		property   uint32
		wantHandle uint32
	}{
		{0x02000000, binary.BigEndian.Uint32(hmacResponse[10:14])},
		{0x03000000, binary.BigEndian.Uint32(policyResponse[10:14])},
	} {
		response := s.executeTPM(getCapabilityCommand(1, tc.property, 32))
		if responseCode(response) != 0 || len(response) < 23 {
			t.Fatalf("GetCapability handles 0x%08x rc = 0x%08x",
				tc.property, responseCode(response))
		}
		count := binary.BigEndian.Uint32(response[15:19])
		if count != 1 {
			t.Fatalf("handle count for 0x%08x = %d, want 1", tc.property, count)
		}
		if got := binary.BigEndian.Uint32(response[19:23]); got != tc.wantHandle {
			t.Fatalf("handle for 0x%08x = 0x%08x, want 0x%08x",
				tc.property, got, tc.wantHandle)
		}
	}
}

func TestPowerOnPCRValuesMatchPCClientProfile(t *testing.T) {
	s := newStartedTestServer(t)
	snapshot := s.tpm.Snapshot()

	for _, tc := range []struct {
		alg  uint16
		size int
	}{
		{tpm2.AlgSHA1, 20},
		{tpm2.AlgSHA256, 32},
	} {
		bank := snapshot.PCRBanks[tc.alg]
		if len(bank) != 24 {
			t.Fatalf("algorithm 0x%04x has %d PCRs, want 24", tc.alg, len(bank))
		}
		for index, digest := range bank {
			want := byte(0)
			if index >= 17 && index <= 22 {
				want = 0xFF
			}
			if len(digest) != tc.size {
				t.Fatalf("PCR %d algorithm 0x%04x has %d bytes, want %d",
					index, tc.alg, len(digest), tc.size)
			}
			if !bytes.Equal(digest, bytes.Repeat([]byte{want}, tc.size)) {
				t.Fatalf("PCR %d algorithm 0x%04x = %x, want all 0x%02x",
					index, tc.alg, digest, want)
			}
		}
	}
}
