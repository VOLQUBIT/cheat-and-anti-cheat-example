// SPDX-License-Identifier: MIT

package tpm2

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func testTPMFrame(tag uint16, code uint32, body []byte) []byte {
	frame := make([]byte, 0, headerLen+len(body))
	frame = append(frame, byte(tag>>8), byte(tag))
	frame = binary.BigEndian.AppendUint32(frame, uint32(headerLen+len(body)))
	frame = binary.BigEndian.AppendUint32(frame, code)
	return append(frame, body...)
}

func testStartBoundHMACSession(
	t *testing.T, tpm *TPM, bind uint32, nonceCaller []byte) (uint32, []byte) {
	t.Helper()
	var body writer
	body.u32(RHNull)
	body.u32(bind)
	body.tpm2b(nonceCaller)
	body.tpm2b(nil)
	body.u8(seHMAC)
	body.u16(AlgNull)
	body.u16(AlgSHA256)

	response := tpm.Execute(testTPMFrame(TPMSTNoSessions, CCStartAuthSession, body.bytes()))
	if len(response) < headerLen+6 || binary.BigEndian.Uint32(response[6:10]) != RCSuccess {
		t.Fatalf("StartAuthSession failed: %x", response)
	}
	handle := binary.BigEndian.Uint32(response[10:14])
	nonceSize := int(binary.BigEndian.Uint16(response[14:16]))
	if len(response) < 16+nonceSize {
		t.Fatalf("StartAuthSession response is truncated")
	}
	return handle, append([]byte(nil), response[16:16+nonceSize]...)
}

func testHierarchyChangeAuthCommand(
	handle uint32, nonceCaller, mac, params []byte) []byte {
	var session writer
	session.u32(handle)
	session.tpm2b(nonceCaller)
	session.u8(0)
	session.tpm2b(mac)

	var body writer
	body.u32(RHOwner)
	body.u32(uint32(len(session.bytes())))
	body.raw(session.bytes())
	body.raw(params)
	return testTPMFrame(TPMSTSessions, CCHierarchyChangeAuth, body.bytes())
}

func TestHierarchyChangeAuthAcceptsWindowsReplacementAuthHMAC(t *testing.T) {
	tpm := New()
	startup := tpm.Execute(testTPMFrame(TPMSTNoSessions, CCStartup, []byte{0, 0}))
	if binary.BigEndian.Uint32(startup[6:10]) != RCSuccess {
		t.Fatalf("Startup failed: %x", startup)
	}

	oldAuth := []byte("old-auth")
	newAuth := []byte("windows-replacement-auth")
	tpm.h.owner.authValue = append([]byte(nil), oldAuth...)

	startNonce := bytes.Repeat([]byte{0x11}, 32)
	sessionHandle, nonceTPM := testStartBoundHMACSession(
		t, tpm, RHOwner, startNonce)

	var paramsWriter writer
	paramsWriter.tpm2b(newAuth)
	params := paramsWriter.bytes()
	cp := cpHash(AlgSHA256, CCHierarchyChangeAuth,
		[][]byte{permanentName(RHOwner)}, params)
	commandNonce := bytes.Repeat([]byte{0x22}, 32)
	sessionKey := deriveSessionKey(
		AlgSHA256, newAuth, nil, nonceTPM, startNonce, true)
	mac := commandAuthHMAC(
		AlgSHA256, sessionKey, cp, commandNonce, nonceTPM, nil, 0)

	response := tpm.Execute(testHierarchyChangeAuthCommand(
		sessionHandle, commandNonce, mac, params))
	if binary.BigEndian.Uint32(response[6:10]) != RCSuccess {
		t.Fatalf("HierarchyChangeAuth compatibility path failed: %x", response)
	}
	if !bytes.Equal(tpm.h.owner.authValue, newAuth) {
		t.Fatalf("owner auth = %q, want %q", tpm.h.owner.authValue, newAuth)
	}
}

func TestHierarchyChangeAuthRejectsUnrelatedAuthHMAC(t *testing.T) {
	tpm := New()
	tpm.Execute(testTPMFrame(TPMSTNoSessions, CCStartup, []byte{0, 0}))
	tpm.h.owner.authValue = []byte("old-auth")

	startNonce := bytes.Repeat([]byte{0x33}, 32)
	sessionHandle, nonceTPM := testStartBoundHMACSession(
		t, tpm, RHOwner, startNonce)
	newAuth := []byte("replacement")
	var paramsWriter writer
	paramsWriter.tpm2b(newAuth)
	params := paramsWriter.bytes()
	cp := cpHash(AlgSHA256, CCHierarchyChangeAuth,
		[][]byte{permanentName(RHOwner)}, params)
	commandNonce := bytes.Repeat([]byte{0x44}, 32)
	sessionKey := deriveSessionKey(
		AlgSHA256, []byte("wrong-auth"), nil, nonceTPM, startNonce, true)
	mac := commandAuthHMAC(
		AlgSHA256, sessionKey, cp, commandNonce, nonceTPM, nil, 0)

	response := tpm.Execute(testHierarchyChangeAuthCommand(
		sessionHandle, commandNonce, mac, params))
	if binary.BigEndian.Uint32(response[6:10]) == RCSuccess {
		t.Fatalf("HierarchyChangeAuth unexpectedly succeeded: %x", response)
	}
	if !bytes.Equal(tpm.h.owner.authValue, []byte("old-auth")) {
		t.Fatalf("owner auth changed after rejected command")
	}
}
