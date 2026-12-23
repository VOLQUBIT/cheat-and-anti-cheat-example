// SPDX-License-Identifier: MIT

package tpm2

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"io"
)

const (
	hostEKHandle uint32 = 0x81010001
)

// windowsAIKPolicyOR is the branch list Windows uses for the machine AIK
// ActivateCredential policy. The resulting PolicyOR digest is the AIK
// authPolicy 9dffcbf3...22ae.
var windowsAIKPolicyOR = func() [][]byte {
	values := []string{
		"8fcd2169ab92694e0c633f1ab772842b8241bbc20288981fc7ac1eddc1fddb0e",
		"e529f5d6112872954e8ed6605117b757e237c6e19513a949fee1f204c458023a",
		"af2ca569699c436a21006f1cb8a2756c98bc1c765a3559c5fe1c3f5e7228a7e7",
		"c413a847b11112b1cbddd4eca4daaa15a1852c1c3bba57461d257605f3d5af53",
		"",
		"048e9a3ace08583f79f344ff785bbea9f07ac7fa3325b3d49a21dd5194c65850",
	}
	out := make([][]byte, len(values))
	for i, value := range values {
		decoded, err := hex.DecodeString(value)
		if err != nil {
			panic(err)
		}
		out[i] = decoded
	}
	return out
}()

func (t *TPM) hostCommand(tag uint16, code uint32, body []byte) ([]byte, []byte) {
	frame := make([]byte, 0, 10+len(body))
	frame = append(frame, byte(tag>>8), byte(tag))
	frame = binary.BigEndian.AppendUint32(frame, uint32(10+len(body)))
	frame = binary.BigEndian.AppendUint32(frame, code)
	frame = append(frame, body...)
	response, err := t.hostTPMSubmit(frame)
	if err != nil || len(response) < 10 {
		return nil, errorResponse(RCFailure)
	}
	if rc := binary.BigEndian.Uint32(response[6:10]); rc != RCSuccess {
		return response, errorResponse(rc)
	}
	return response, nil
}

func (t *TPM) hostStartPolicySession() (uint32, []byte, []byte) {
	nonceCaller := make([]byte, hashSize(AlgSHA256))
	if _, err := io.ReadFull(t.rand, nonceCaller); err != nil {
		return 0, nil, errorResponse(RCFailure)
	}
	var body writer
	body.u32(RHNull)
	body.u32(RHNull)
	body.tpm2b(nonceCaller)
	body.tpm2b(nil)
	body.u8(sePolicy)
	body.u16(AlgNull)
	body.u16(AlgSHA256)
	response, errResp := t.hostCommand(TPMSTNoSessions, CCStartAuthSession, body.bytes())
	if errResp != nil {
		return 0, nil, errResp
	}
	if len(response) < 16 {
		return 0, nil, errorResponse(RCInsufficient)
	}
	handle := binary.BigEndian.Uint32(response[10:14])
	size := int(binary.BigEndian.Uint16(response[14:16]))
	if len(response) < 16+size {
		return 0, nil, errorResponse(RCInsufficient)
	}
	return handle, append([]byte(nil), response[16:16+size]...), nil
}

func (t *TPM) hostPolicyCommand(code uint32, body []byte) []byte {
	_, errResp := t.hostCommand(TPMSTNoSessions, code, body)
	return errResp
}

func (t *TPM) hostPolicyCommandCode(session uint32, code uint32) []byte {
	var body writer
	body.u32(session)
	body.u32(code)
	return t.hostPolicyCommand(CCPolicyCommandCode, body.bytes())
}

func (t *TPM) hostPolicyAuthValue(session uint32) []byte {
	var body writer
	body.u32(session)
	return t.hostPolicyCommand(CCPolicyAuthValue, body.bytes())
}

func (t *TPM) hostPolicyOR(session uint32, digests [][]byte) []byte {
	var body writer
	body.u32(session)
	body.u32(uint32(len(digests)))
	for _, digest := range digests {
		body.tpm2b(digest)
	}
	return t.hostPolicyCommand(CCPolicyOR, body.bytes())
}

func (t *TPM) hostPolicySecret(session uint32, nonceTPM []byte) []byte {
	var body writer
	body.u32(RHEndorsement)
	body.u32(session)
	var auth writer
	auth.u32(RHPW)
	auth.u16(0)
	auth.u8(0)
	auth.u16(0)
	body.u32(uint32(len(auth.bytes())))
	body.raw(auth.bytes())
	body.tpm2b(nonceTPM)
	body.u16(0) // cpHashA
	body.u16(0) // policyRef
	body.u32(0) // expiration
	_, errResp := t.hostCommand(TPMSTSessions, CCPolicySecret, body.bytes())
	return errResp
}

func (t *TPM) hostPolicyDigest(session uint32) ([]byte, []byte) {
	var body writer
	body.u32(session)
	response, errResp := t.hostCommand(TPMSTNoSessions, CCPolicyGetDigest, body.bytes())
	if errResp != nil {
		return nil, errResp
	}
	if len(response) < 12 {
		return nil, errorResponse(RCInsufficient)
	}
	size := int(binary.BigEndian.Uint16(response[10:12]))
	if len(response) < 12+size {
		return nil, errorResponse(RCInsufficient)
	}
	return append([]byte(nil), response[12:12+size]...), nil
}

func (t *TPM) hostLoadExternal(public2B []byte) (uint32, []byte) {
	var body writer
	body.tpm2b(nil)
	body.raw(public2B)
	body.u32(RHNull)
	response, errResp := t.hostCommand(TPMSTNoSessions, CCLoadExternal, body.bytes())
	if errResp != nil {
		return 0, errResp
	}
	if len(response) < 14 {
		return 0, errorResponse(RCInsufficient)
	}
	return binary.BigEndian.Uint32(response[10:14]), nil
}

func hostPasswordAuth() []byte {
	var auth writer
	auth.u32(RHPW)
	auth.u16(0)
	auth.u8(0)
	auth.u16(0)
	return auth.bytes()
}

func (t *TPM) hostImport(
	parentHandle uint32, public2B, duplicate, secret []byte) ([]byte, []byte) {
	var body writer
	body.u32(parentHandle)
	auth := hostPasswordAuth()
	body.u32(uint32(len(auth)))
	body.raw(auth)
	body.tpm2b(nil) // encryptionKey
	body.raw(public2B)
	body.tpm2b(duplicate)
	body.tpm2b(secret)
	body.u16(AlgNull) // symmetricAlg
	response, errResp := t.hostCommand(TPMSTSessions, CCImport, body.bytes())
	if errResp != nil {
		return nil, errResp
	}
	if len(response) < 16 || response[0] != 0x80 || response[1] != 0x02 {
		return nil, errorResponse(RCIntegrity)
	}
	parameterSize := int(binary.BigEndian.Uint32(response[10:14]))
	if parameterSize < 2 || len(response) < 14+parameterSize {
		return nil, errorResponse(RCInsufficient)
	}
	size := int(binary.BigEndian.Uint16(response[14:16]))
	if len(response) < 16+size || size > parameterSize-2 {
		return nil, errorResponse(RCInsufficient)
	}
	return append([]byte(nil), response[16:16+size]...), nil
}

func (t *TPM) hostLoad(parentHandle uint32, private, public2B []byte) (uint32, []byte) {
	var body writer
	body.u32(parentHandle)
	auth := hostPasswordAuth()
	body.u32(uint32(len(auth)))
	body.raw(auth)
	body.tpm2b(private)
	body.raw(public2B)
	response, errResp := t.hostCommand(TPMSTSessions, CCLoad, body.bytes())
	if errResp != nil {
		return 0, errResp
	}
	if len(response) < 14 || response[0] != 0x80 || response[1] != 0x02 {
		return 0, errorResponse(RCIntegrity)
	}
	return binary.BigEndian.Uint32(response[10:14]), nil
}

func (t *TPM) hostFlush(handle uint32) {
	var body writer
	body.u32(handle)
	_, _ = t.hostCommand(TPMSTNoSessions, CCFlushContext, body.bytes())
}

func (t *TPM) hostNonce() ([]byte, []byte) {
	nonce := make([]byte, hashSize(AlgSHA256))
	if _, err := io.ReadFull(t.rand, nonce); err != nil {
		return nil, errorResponse(RCFailure)
	}
	return nonce, nil
}

// activateCredentialViaHost delegates only the EK-backed credential recovery
// to the host TPM. The AIK public area is loaded as a public-only external
// object, so the host TPM verifies the guest AIK Name without receiving the
// guest AIK private key. ActivateCredential does not use the AIK private key;
// it only needs the AIK Name and a satisfied authorization policy.
func (t *TPM) activateCredentialViaHost(
	activeObj *object, key *object, credentialBlob, secret []byte) ([]byte, []byte) {
	if key.public.Type != AlgRSA || key.public.Sym.Alg == AlgNull {
		return nil, errorResponse(withParam(RCValue, 2))
	}
	var publicWriter writer
	activeObj.public.marshal2B(&publicWriter)

	aikHandle, errResp := t.hostLoadExternal(publicWriter.bytes())
	if errResp != nil {
		return nil, errResp
	}
	defer t.hostFlush(aikHandle)

	aikSession, aikNonceTPM, errResp := t.hostStartPolicySession()
	if errResp != nil {
		return nil, errResp
	}
	defer t.hostFlush(aikSession)
	if errResp := t.hostPolicyCommandCode(aikSession, CCActivateCredential); errResp != nil {
		return nil, errResp
	}
	if errResp := t.hostPolicyAuthValue(aikSession); errResp != nil {
		return nil, errResp
	}
	if errResp := t.hostPolicyOR(aikSession, windowsAIKPolicyOR); errResp != nil {
		return nil, errResp
	}
	aikPolicy, errResp := t.hostPolicyDigest(aikSession)
	if errResp != nil {
		return nil, errResp
	}
	if !bytes.Equal(aikPolicy, activeObj.public.AuthPolicy) {
		return nil, errorResponse(RCIntegrity)
	}

	ekSession, ekNonceTPM, errResp := t.hostStartPolicySession()
	if errResp != nil {
		return nil, errResp
	}
	defer t.hostFlush(ekSession)
	if errResp := t.hostPolicySecret(ekSession, ekNonceTPM); errResp != nil {
		return nil, errResp
	}
	ekPolicy, errResp := t.hostPolicyDigest(ekSession)
	if errResp != nil {
		return nil, errResp
	}
	if !bytes.Equal(ekPolicy, key.public.AuthPolicy) {
		return nil, errorResponse(RCIntegrity)
	}

	var params writer
	params.tpm2b(credentialBlob)
	params.tpm2b(secret)
	cp := cpHash(
		AlgSHA256, CCActivateCredential,
		[][]byte{activeObj.name, key.name}, params.bytes())

	nonceA, errResp := t.hostNonce()
	if errResp != nil {
		return nil, errResp
	}
	nonceB, errResp := t.hostNonce()
	if errResp != nil {
		return nil, errResp
	}
	macA := commandAuthHMAC(
		AlgSHA256, activeObj.sensitive.AuthValue, cp, nonceA, aikNonceTPM, nil, 0)

	var authA writer
	authA.u32(aikSession)
	authA.tpm2b(nonceA)
	authA.u8(0)
	authA.tpm2b(macA)
	var authB writer
	authB.u32(ekSession)
	authB.tpm2b(nonceB)
	authB.u8(0)
	authB.tpm2b(nil)
	authBytes := append(authA.bytes(), authB.bytes()...)

	var body writer
	body.u32(aikHandle)
	body.u32(hostEKHandle)
	body.u32(uint32(len(authBytes)))
	body.raw(authBytes)
	body.raw(params.bytes())
	response, errResp := t.hostCommand(TPMSTSessions, CCActivateCredential, body.bytes())
	if errResp != nil {
		return nil, errResp
	}
	if len(response) < 16 || response[0] != 0x80 || response[1] != 0x02 {
		return nil, errorResponse(RCIntegrity)
	}
	parameterSize := int(binary.BigEndian.Uint32(response[10:14]))
	if parameterSize < 2 || len(response) < 14+parameterSize {
		return nil, errorResponse(RCInsufficient)
	}
	size := int(binary.BigEndian.Uint16(response[14:16]))
	if len(response) < 16+size || size > parameterSize-2 {
		return nil, errorResponse(RCInsufficient)
	}
	return append([]byte(nil), response[16:16+size]...), nil
}
