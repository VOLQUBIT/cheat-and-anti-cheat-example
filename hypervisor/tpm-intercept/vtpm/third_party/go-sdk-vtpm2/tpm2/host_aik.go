package tpm2

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
)

const (
	hostCmdCertifyClaim  uint32 = 1
	hostCmdPlatformClaim uint32 = 2
	hostCmdSignRequest   uint32 = 3
	hostCmdPublicKeys    uint32 = 4

	hostRoleNone       uint8 = 0
	hostRoleAIK        uint8 = 1
	hostRoleRequestKey uint8 = 2
)

var hostWindowsAIKPolicy = func() []byte {
	value, err := hex.DecodeString(
		"9dffcbf36c383ae699fb9868dc6dcb89d7153884be2803922c124158bfad22ae")
	if err != nil {
		panic(err)
	}
	return value
}()

type hostAIKDelegation struct {
	aikPublic            public
	aikName              []byte
	aikQualifiedName     []byte
	requestPublic        public
	requestName          []byte
	requestQualifiedName []byte
	certificate          []byte
	pcrs                 [][]byte
	clockInfo            []byte
}

// SetHostTPMCustom installs the optional host-TPM control channel used for
// host AIK claims, request-key signatures, and host public-key discovery.
func (t *TPM) SetHostTPMCustom(fn func(uint32, []byte) ([]byte, error)) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.hostTPMCustom = fn
}

func (t *TPM) hostCustom(command uint32, payload []byte) ([]byte, []byte) {
	if t.hostTPMCustom == nil {
		return nil, errorResponse(RCFailure)
	}
	response, err := t.hostTPMCustom(command, payload)
	if err != nil {
		return nil, errorResponse(RCFailure)
	}
	return response, nil
}

func parseHostPublicBytes(data []byte) (public, bool) {
	if len(data) == 0 {
		return public{}, false
	}
	r := newReader(data)
	var value public
	value.unmarshal(r)
	if r.err != nil || r.remaining() != 0 {
		return public{}, false
	}
	return value, true
}

// EnableHostAIKDelegation fetches the host AIK and request-key public areas,
// the host AIK certificate, the host PCR values, and the host AIK qualified
// signer. The guest vTPM then substitutes host evidence for the matching
// AcDemoMachineAIK and AcDemoTpmAttestationRequestKey operations.
func (t *TPM) EnableHostAIKDelegation() error {
	if t.hostTPMCustom == nil {
		return errors.New("host TPM custom transport is not configured")
	}
	response, err := t.hostTPMCustom(hostCmdPublicKeys, nil)
	if err != nil {
		return err
	}
	r := newReader(response)
	aikPublicBytes := r.tpm2b()
	requestPublicBytes := r.tpm2b()
	certificate := r.tpm2b()
	pcrBytes := r.tpm2b()
	qualifiedSigner := r.tpm2b()
	clockInfo := r.tpm2b()
	requestQualifiedName := r.tpm2b()
	if r.err != nil || r.remaining() != 0 {
		return errors.New("malformed host public-key response")
	}

	aikReader := newReader(aikPublicBytes)
	aikPublic := readPublic2B(aikReader)
	if aikReader.err != nil || aikReader.remaining() != 0 {
		return errors.New("malformed host AIK public area")
	}
	requestPublic, ok := parseHostPublicBytes(requestPublicBytes)
	if !ok {
		return errors.New("malformed host request-key public area")
	}
	if len(pcrBytes) != numPCR*32 || len(qualifiedSigner) == 0 {
		return errors.New("malformed host PCR or qualified signer evidence")
	}
	if len(clockInfo) != 17 {
		return errors.New("malformed host clock information")
	}
	if len(requestQualifiedName) == 0 {
		return errors.New("malformed host request-key qualified name")
	}
	pcrs := make([][]byte, numPCR)
	for i := range pcrs {
		pcrs[i] = append([]byte(nil), pcrBytes[i*32:(i+1)*32]...)
	}
	delegation := &hostAIKDelegation{
		aikPublic:            aikPublic,
		aikName:              aikPublic.name(),
		aikQualifiedName:     append([]byte(nil), qualifiedSigner...),
		requestPublic:        requestPublic,
		requestName:          requestPublic.name(),
		requestQualifiedName: append([]byte(nil), requestQualifiedName...),
		certificate:          append([]byte(nil), certificate...),
		pcrs:                 pcrs,
		clockInfo:            append([]byte(nil), clockInfo...),
	}

	t.mu.Lock()
	t.hostAIK = delegation
	t.applyHostPCRs()
	t.mu.Unlock()
	return nil
}

func (t *TPM) applyHostPCRs() {
	if t.hostAIK == nil || len(t.hostAIK.pcrs) != numPCR {
		return
	}
	bank, ok := t.pcr.banks[AlgSHA256]
	if !ok || len(bank) != numPCR {
		bank = make([][]byte, numPCR)
		t.pcr.banks[AlgSHA256] = bank
	}
	for i := range bank {
		bank[i] = append([]byte(nil), t.hostAIK.pcrs[i]...)
	}
}

func (t *TPM) hostPublicForLoad(inPublic public) (public, uint8, bool) {
	if t.hostAIK == nil {
		return public{}, hostRoleNone, false
	}
	name := inPublic.name()
	if bytes.Equal(name, t.hostAIK.aikName) {
		return t.hostAIK.aikPublic, hostRoleAIK, true
	}
	if bytes.Equal(name, t.hostAIK.requestName) {
		return t.hostAIK.requestPublic, hostRoleRequestKey, true
	}
	// The guest PCPKEY files may still contain the original guest public areas.
	// Match the Windows AIK/request-key templates so those loads are replaced by
	// the host-backed objects without modifying the encrypted private blobs.
	if inPublic.Type == AlgRSA && inPublic.Attrs == 0x00050472 &&
		bytes.Equal(inPublic.AuthPolicy, hostWindowsAIKPolicy) &&
		inPublic.Scheme.Scheme == AlgRSASSA &&
		inPublic.Scheme.HashAlg == AlgSHA1 {
		return t.hostAIK.aikPublic, hostRoleAIK, true
	}
	if inPublic.Type == AlgRSA && inPublic.Attrs == 0x00040472 &&
		bytes.Equal(inPublic.AuthPolicy, hostWindowsAIKPolicy) &&
		inPublic.Scheme.Scheme == AlgNull {
		return t.hostAIK.requestPublic, hostRoleRequestKey, true
	}
	return public{}, hostRoleNone, false
}

func hostPCRSelectionMatches(sels []pcrSelection) bool {
	if len(sels) != 1 || sels[0].hash != AlgSHA256 {
		return false
	}
	selection := sels[0].selectMap
	return len(selection) == pcrSelectMin &&
		selection[0] == 0xFF && selection[1] == 0xFF && selection[2] == 0xFF
}

func (t *TPM) loadHostObject(inPublic public, parent *object) (*object, bool) {
	hostPublic, role, ok := t.hostPublicForLoad(inPublic)
	if !ok {
		return nil, false
	}
	name := hostPublic.name()
	value := &object{
		public: hostPublic,
		sensitive: sensitive{
			Type:      hostPublic.Type,
			AuthValue: []byte{},
		},
		name:      name,
		hierarchy: parent.hierarchy,
		hostRole:  role,
	}
	switch role {
	case hostRoleAIK:
		value.qualifiedName = append([]byte(nil), t.hostAIK.aikQualifiedName...)
	case hostRoleRequestKey:
		value.qualifiedName = append([]byte(nil), t.hostAIK.requestQualifiedName...)
	default:
		value.qualifiedName = qualifiedNameOf(
			hostPublic.NameAlg, parent.qualifiedName, name)
	}
	return value, true
}

func parseAwakClaim(blob []byte) ([]byte, []byte, error) {
	if len(blob) < 24 || string(blob[:4]) != "AWAK" {
		return nil, nil, errors.New("malformed AWAK claim")
	}
	attestOffset := binary.LittleEndian.Uint32(blob[8:12])
	attestSize := binary.LittleEndian.Uint32(blob[12:16])
	signatureSize := binary.LittleEndian.Uint32(blob[16:20])
	if attestOffset != 24 || attestSize == 0 ||
		uint64(attestOffset)+uint64(attestSize)+uint64(signatureSize) > uint64(len(blob)) {
		return nil, nil, errors.New("AWAK claim bounds are invalid")
	}
	certifyInfo := make([]byte, 2+attestSize)
	binary.BigEndian.PutUint16(certifyInfo[:2], uint16(attestSize))
	copy(certifyInfo[2:], blob[attestOffset:attestOffset+attestSize])
	signature := append([]byte(nil),
		blob[attestOffset+attestSize:attestOffset+attestSize+signatureSize]...)
	return certifyInfo, signature, nil
}

func parseAlptClaim(blob []byte) ([]byte, []byte, error) {
	if len(blob) < 24 || string(blob[:4]) != "ALPT" {
		return nil, nil, errors.New("malformed ALPT claim")
	}
	signatureSize := binary.LittleEndian.Uint32(blob[12:16])
	attestSize := binary.LittleEndian.Uint32(blob[16:20])
	if attestSize == 0 ||
		24+uint64(signatureSize)+uint64(attestSize) > uint64(len(blob)) {
		return nil, nil, errors.New("ALPT claim bounds are invalid")
	}
	signature := append([]byte(nil), blob[24:24+signatureSize]...)
	attestOffset := 24 + signatureSize
	quoteInfo := make([]byte, 2+attestSize)
	binary.BigEndian.PutUint16(quoteInfo[:2], uint16(attestSize))
	copy(quoteInfo[2:], blob[attestOffset:attestOffset+attestSize])
	return quoteInfo, signature, nil
}

func (t *TPM) hostCertifyClaim(qualifyingData []byte) ([]byte, []byte, []byte) {
	response, errResp := t.hostCustom(hostCmdCertifyClaim, qualifyingData)
	if errResp != nil {
		return nil, nil, errResp
	}
	certifyInfo, signature, err := parseAwakClaim(response)
	if err != nil {
		return nil, nil, errorResponse(RCIntegrity)
	}
	if len(certifyInfo) > 2 {
		if clockInfo, ok := clockInfoFromAttest(certifyInfo[2:]); ok {
			t.hostAIK.clockInfo = clockInfo
		}
	}
	return certifyInfo, signature, nil
}

func (t *TPM) hostPlatformClaim(qualifyingData []byte) ([]byte, []byte, []byte) {
	response, errResp := t.hostCustom(hostCmdPlatformClaim, qualifyingData)
	if errResp != nil {
		return nil, nil, errResp
	}
	quoteInfo, signature, err := parseAlptClaim(response)
	if err != nil {
		return nil, nil, errorResponse(RCIntegrity)
	}
	if len(quoteInfo) > 2 {
		if clockInfo, ok := clockInfoFromAttest(quoteInfo[2:]); ok {
			t.hostAIK.clockInfo = clockInfo
		}
	}
	return quoteInfo, signature, nil
}

func clockInfoFromAttest(attest []byte) ([]byte, bool) {
	if len(attest) < 8 {
		return nil, false
	}
	offset := 6
	qualifiedSignerSize := int(binary.BigEndian.Uint16(attest[offset:]))
	offset += 2 + qualifiedSignerSize
	if offset+2 > len(attest) {
		return nil, false
	}
	extraDataSize := int(binary.BigEndian.Uint16(attest[offset:]))
	offset += 2 + extraDataSize
	if offset+17 > len(attest) {
		return nil, false
	}
	return append([]byte(nil), attest[offset:offset+17]...), true
}

func (t *TPM) hostSignRequestKey(sigAlg, hashAlg uint16,
	digest []byte) ([]byte, []byte) {
	payload := make([]byte, 6+len(digest))
	binary.BigEndian.PutUint16(payload[0:2], sigAlg)
	binary.BigEndian.PutUint16(payload[2:4], hashAlg)
	binary.BigEndian.PutUint16(payload[4:6], uint16(len(digest)))
	copy(payload[6:], digest)
	signature, errResp := t.hostCustom(hostCmdSignRequest, payload)
	if errResp != nil {
		return nil, errResp
	}
	if len(signature) == 0 {
		return nil, errorResponse(RCIntegrity)
	}
	return signature, nil
}
