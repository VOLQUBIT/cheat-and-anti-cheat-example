// Copyright VOLQUBIT Inc.
// For educational use only. Do not misuse.
// VOLQUBIT Inc. assumes no responsibility for any damages arising from the use of this code.

package main

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/deploymenttheory/go-sdk-vtpm2/state"
	"github.com/deploymenttheory/go-sdk-vtpm2/tpm2"
)

const (
	cmdGetCapability       uint32 = 1
	cmdInit                uint32 = 2
	cmdShutdown            uint32 = 3
	cmdGetTPMEstablished   uint32 = 4
	cmdSetLocality         uint32 = 5
	cmdCancelTPMCmd        uint32 = 9
	cmdStoreVolatile       uint32 = 10
	cmdResetTPMEstablished uint32 = 11
	cmdGetStateBlob        uint32 = 12
	cmdSetStateBlob        uint32 = 13
	cmdStop                uint32 = 14
	cmdGetConfig           uint32 = 15
	cmdSetBufferSize       uint32 = 17
	cmdGetInfo             uint32 = 18

	capInit                uint32 = 1 << 0
	capShutdown            uint32 = 1 << 1
	capGetTPMEstablished   uint32 = 1 << 2
	capSetLocality         uint32 = 1 << 3
	capCancelTPMCmd        uint32 = 1 << 5
	capStoreVolatile       uint32 = 1 << 6
	capResetTPMEstablished uint32 = 1 << 7
	capGetStateBlob        uint32 = 1 << 8
	capSetStateBlob        uint32 = 1 << 9
	capStop                uint32 = 1 << 10
	capGetConfig           uint32 = 1 << 11
	capSetBufferSize       uint32 = 1 << 13
	capGetInfo             uint32 = 1 << 14

	ptmSuccess  uint32 = 0
	ptmBadInput uint32 = 3

	tpmHeaderSize = 10
	maxTPMFrame   = 64 * 1024
	maxStateChunk = 4096
)

const (
	tpmCCEvictControl               uint32 = 0x00000120
	tpmCCHierarchyControl           uint32 = 0x00000121
	tpmCCNVUndefineSpace            uint32 = 0x00000122
	tpmCCChangeEPS                  uint32 = 0x00000124
	tpmCCChangePPS                  uint32 = 0x00000125
	tpmCCClear                      uint32 = 0x00000126
	tpmCCClearControl               uint32 = 0x00000127
	tpmCCHierarchyChangeAuth        uint32 = 0x00000129
	tpmCCNVDefineSpace              uint32 = 0x0000012A
	tpmCCSetPrimaryPolicy           uint32 = 0x0000012E
	tpmCCNVIncrement                uint32 = 0x00000134
	tpmCCNVSetBits                  uint32 = 0x00000135
	tpmCCNVExtend                   uint32 = 0x00000136
	tpmCCNVWrite                    uint32 = 0x00000137
	tpmCCNVWriteLock                uint32 = 0x00000138
	tpmCCDictionaryAttackLockReset  uint32 = 0x00000139
	tpmCCDictionaryAttackParameters uint32 = 0x0000013A
	tpmCCNVChangeAuth               uint32 = 0x0000013B
	tpmCCPCRReset                   uint32 = 0x0000013D
	tpmCCStartup                    uint32 = 0x00000144
	tpmCCShutdown                   uint32 = 0x00000145
	tpmCCNVReadLock                 uint32 = 0x0000014F
	tpmCCPCRAllocate                uint32 = 0x0000012B
	tpmCCPCRExtend                  uint32 = 0x00000182
	tpmCCPCRSetAuthValue            uint32 = 0x00000183
	tpmCCPCRSetAuthPolicy           uint32 = 0x0000012C
	tpmCCPCREvent                   uint32 = 0x0000013C
)

const advertisedCaps = capInit | capShutdown | capGetTPMEstablished |
	capSetLocality | capCancelTPMCmd | capStoreVolatile |
	capResetTPMEstablished | capGetStateBlob | capSetStateBlob |
	capStop | capGetConfig | capSetBufferSize | capGetInfo

const infoJSON = `{"TPMSpecification":{"family":"2.0","level":0,"revision":164},` +
	`"TPMAttributes":{"manufacturer":"id:494E5443","model":"CML",` +
	`"version":"id:01F4000E"}}`

var commandNames = map[uint32]string{
	0x00000120: "EvictControl",
	0x00000129: "HierarchyChangeAuth",
	0x00000131: "CreatePrimary",
	0x00000143: "SelfTest",
	0x00000144: "Startup",
	0x00000147: "ActivateCredential",
	0x00000148: "Certify",
	0x0000014a: "CertifyCreation",
	0x0000014b: "Duplicate",
	0x0000014e: "NV_Read",
	0x00000150: "ObjectChangeAuth",
	0x00000151: "PolicySecret",
	0x00000152: "Rewrap",
	0x00000153: "Create",
	0x00000157: "Load",
	0x00000158: "Quote",
	0x0000015d: "Sign",
	0x0000015e: "Unseal",
	0x00000165: "FlushContext",
	0x00000167: "LoadExternal",
	0x00000168: "MakeCredential",
	0x00000169: "NV_ReadPublic",
	0x00000173: "ReadPublic",
	0x00000176: "StartAuthSession",
	0x00000177: "VerifySignature",
	0x0000017a: "GetCapability",
	0x0000017b: "GetRandom",
	0x0000017d: "Hash",
	0x0000017e: "PCR_Read",
	0x00000181: "ReadClock",
	0x00000182: "PCR_Extend",
	0x00000197: "CertifyX509",
}

var commandHandleCounts = map[uint32]int{
	0x00000120: 2,
	0x00000129: 1,
	0x00000131: 1,
	0x00000147: 2,
	0x00000148: 2,
	0x0000014a: 2,
	0x0000014b: 1,
	0x0000014c: 2,
	0x0000014d: 2,
	0x0000014e: 2,
	0x00000150: 1,
	0x00000151: 1,
	0x00000152: 2,
	0x00000153: 1,
	0x00000154: 1,
	0x00000155: 1,
	0x00000156: 1,
	0x00000157: 1,
	0x00000158: 1,
	0x00000159: 1,
	0x0000015b: 1,
	0x0000015c: 1,
	0x0000015d: 1,
	0x0000015e: 1,
	0x00000160: 1,
	0x00000162: 1,
	0x00000163: 1,
	0x00000164: 1,
	0x00000168: 1,
	0x00000169: 1,
	0x00000173: 1,
	0x00000174: 1,
	0x00000176: 2,
	0x00000177: 1,
	0x0000017f: 0,
	0x00000182: 1,
	0x00000183: 1,
	0x00000185: 1,
	0x00000186: 1,
	0x0000018b: 1,
	0x0000018d: 1,
	0x00000191: 1,
	0x00000192: 1,
	0x00000193: 1,
	0x00000197: 2,
}

type taggedProperty struct {
	id    uint32
	value uint32
}

var fixedTpmProperties = []taggedProperty{
	{0x100, 0x322e3000},
	{0x101, 0},
	{0x102, 138},
	{0x103, 8},
	{0x104, 2018},
	{0x105, 0x494e5443},
	{0x106, 0x496e7465},
	{0x107, 0x6c000000},
	{0x108, 0},
	{0x109, 0},
	{0x10a, 0},
	{0x10b, 0x01f4000e},
	{0x10c, 0},
	{0x10d, 1024},
	{0x10e, 3},
	{0x10f, 7},
	{0x110, 3},
	{0x111, 64},
	{0x112, 24},
	{0x113, 3},
	{0x114, 0xffff},
	{0x116, 0},
	{0x117, 2048},
	{0x118, 0},
	{0x119, 1 << 17},
	{0x11a, 0x000b},
	{0x11b, 0x0006},
	{0x11c, 128},
	{0x11d, 255},
	{0x11e, 4096},
	{0x11f, 4096},
	{0x120, 32},
	{0x121, 2048},
	{0x122, 2048},
	{0x123, 1},
	{0x124, 0},
	{0x125, 105},
	{0x126, 0},
	{0x127, 0},
	{0x128, 0},
	{0x129, 125},
	{0x12a, 125},
	{0x12b, 0},
	{0x12c, 1024},
	{0x12d, 0},
	{0x12e, 1024},
	{0x12f, 0},
	{0x130, 0},
	{0x131, 0},
}

var eccCurves = []uint16{
	0x0002,
	0x0003,
	0x0004,
	0x0005,
}

type logger struct {
	mu   sync.Mutex
	file *os.File
}

func newLogger(path string) (*logger, error) {
	if path == "" {
		return &logger{}, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	return &logger{file: file}, nil
}

func (l *logger) event(record map[string]any) {
	record["time"] = time.Now().UTC().Format(time.RFC3339Nano)
	data, err := json.Marshal(record)
	if err != nil {
		log.Printf("log encode failed: %v", err)
		return
	}
	data = append(data, '\n')
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file != nil {
		_, _ = l.file.Write(data)
	}
}

func (l *logger) close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file != nil {
		_ = l.file.Sync()
		_ = l.file.Close()
		l.file = nil
	}
}

type server struct {
	tpm       *tpm2.TPM
	store     *state.Store
	log       *logger
	stateBuf  []byte
	bufferSz  uint32
	ctrlAddr  net.Addr
	dataAddr  net.Addr
	closeOnce sync.Once
	ctrlLn    net.Listener
	dataLn    net.Listener
}

func newServer(stateDir string, log *logger) (*server, error) {
	tpm := tpm2.New()
	var store *state.Store
	if stateDir != "" {
		var err error
		store, err = state.NewStore(stateDir)
		if err != nil {
			return nil, err
		}
		if _, err := store.LoadInto(tpm); err != nil {
			return nil, fmt.Errorf("load TPM state: %w", err)
		}
	}
	s := &server{
		tpm:      tpm,
		store:    store,
		log:      log,
		bufferSz: 4096,
	}
	s.tpm.Init(false)
	s.clearPlatformAuth()
	s.persist()
	return s, nil
}

func (s *server) persist() {
	if s.store == nil {
		return
	}
	if err := s.store.Save(s.tpm.Snapshot()); err != nil {
		s.log.event(map[string]any{
			"channel": "state",
			"event":   "save-error",
			"error":   err.Error(),
		})
	}
}

func (s *server) clearPlatformAuth() {
	snapshot := s.tpm.Snapshot()
	if snapshot.Hierarchies == nil {
		return
	}
	auth := append([]byte(nil), snapshot.Hierarchies.Platform.AuthValue...)
	if len(auth) == 0 {
		return
	}

	session := make([]byte, 0, 11+len(auth))
	session = append(session, be32(0x40000009)...)
	session = append(session, 0, 0)
	session = append(session, 0)
	session = append(session, byte(len(auth)>>8), byte(len(auth)))
	session = append(session, auth...)

	body := make([]byte, 0, 4+4+len(session)+2)
	body = append(body, be32(0x4000000C)...)
	body = append(body, be32(uint32(len(session)))...)
	body = append(body, session...)
	body = append(body, 0, 0)

	command := make([]byte, 0, 10+len(body))
	command = append(command, 0x80, 0x02)
	command = append(command, be32(uint32(10+len(body)))...)
	command = append(command, be32(tpmCCHierarchyChangeAuth)...)
	command = append(command, body...)

	response := s.tpm.Execute(command)
	responseCode := uint32(0xffffffff)
	if len(response) >= tpmHeaderSize {
		responseCode = binary.BigEndian.Uint32(response[6:10])
	}
	s.log.event(map[string]any{
		"channel":      "vtpm",
		"event":        "platform-auth-reset",
		"authLength":   len(auth),
		"responseCode": fmt.Sprintf("0x%08x", responseCode),
	})
}

func (s *server) resetAfterShutdown() {
	s.tpm.Init(false)
	s.clearPlatformAuth()
	s.persist()
}

func shouldPersistAfterTPM(code uint32) bool {
	switch code {
	case tpmCCEvictControl, tpmCCHierarchyControl, tpmCCNVUndefineSpace,
		tpmCCChangeEPS, tpmCCChangePPS, tpmCCClear, tpmCCClearControl,
		tpmCCHierarchyChangeAuth, tpmCCNVDefineSpace, tpmCCSetPrimaryPolicy,
		tpmCCPCRAllocate, tpmCCPCRSetAuthPolicy, tpmCCPCRReset,
		tpmCCNVIncrement, tpmCCNVSetBits, tpmCCNVExtend, tpmCCNVWrite,
		tpmCCNVWriteLock, tpmCCDictionaryAttackLockReset,
		tpmCCDictionaryAttackParameters, tpmCCNVChangeAuth, tpmCCPCREvent,
		tpmCCStartup, tpmCCShutdown, tpmCCNVReadLock, tpmCCPCRExtend,
		tpmCCPCRSetAuthValue:
		return true
	default:
		return false
	}
}

func be32(value uint32) []byte {
	return binary.BigEndian.AppendUint32(nil, value)
}

func be64(value uint64) []byte {
	return binary.BigEndian.AppendUint64(nil, value)
}

func result(code uint32) []byte {
	return be32(code)
}

func responseResult(status uint32, payload ...[]byte) []byte {
	out := be32(status)
	for _, part := range payload {
		out = append(out, part...)
	}
	return out
}

func writeFull(writer io.Writer, data []byte) error {
	for len(data) > 0 {
		written, err := writer.Write(data)
		if err != nil {
			return err
		}
		if written <= 0 {
			return io.ErrShortWrite
		}
		data = data[written:]
	}
	return nil
}

func readExact(reader io.Reader, size int) ([]byte, error) {
	data := make([]byte, size)
	_, err := io.ReadFull(reader, data)
	return data, err
}

func (s *server) serveControl(conn net.Conn) {
	defer conn.Close()
	for {
		header, err := readExact(conn, 4)
		if err != nil {
			return
		}
		cmd := binary.BigEndian.Uint32(header)
		payloadSize, ok := controlPayloadSize(cmd)
		if !ok {
			_ = writeFull(conn, result(ptmBadInput))
			continue
		}
		payload, err := readExact(conn, payloadSize)
		if err != nil {
			return
		}
		if cmd == cmdSetStateBlob && len(payload) >= 12 {
			length := int(binary.BigEndian.Uint32(payload[8:12]))
			if length > maxTPMFrame {
				_ = writeFull(conn, result(ptmBadInput))
				continue
			}
			extra, err := readExact(conn, length)
			if err != nil {
				return
			}
			payload = append(payload, extra...)
		}
		response := s.handleControl(cmd, payload)
		if err := writeFull(conn, response); err != nil {
			return
		}
	}
}

func controlPayloadSize(cmd uint32) (int, bool) {
	switch cmd {
	case cmdGetCapability, cmdShutdown, cmdGetTPMEstablished,
		cmdCancelTPMCmd, cmdStoreVolatile, cmdStop:
		return 0, true
	case cmdInit, cmdSetBufferSize:
		return 4, true
	case cmdSetLocality, cmdResetTPMEstablished:
		return 1, true
	case cmdGetStateBlob, cmdGetConfig, cmdGetInfo:
		return 16, true
	case cmdSetStateBlob:
		return 12, true
	default:
		return 0, false
	}
}

func (s *server) handleControl(cmd uint32, payload []byte) []byte {
	switch cmd {
	case cmdGetCapability:
		return responseResult(ptmSuccess, be32(advertisedCaps))
	case cmdInit:
		flags := uint32(0)
		if len(payload) >= 4 {
			flags = binary.BigEndian.Uint32(payload[:4])
		}
		s.tpm.Init(flags&1 != 0)
		s.clearPlatformAuth()
		s.persist()
		s.log.event(map[string]any{
			"channel":        "control",
			"command":        "INIT",
			"deleteVolatile": flags&1 != 0,
		})
		return result(ptmSuccess)
	case cmdShutdown, cmdStoreVolatile:
		s.persist()
		return result(ptmSuccess)
	case cmdGetTPMEstablished:
		return responseResult(ptmSuccess, []byte{0})
	case cmdSetLocality:
		locality := byte(0)
		if len(payload) > 0 {
			locality = payload[0]
		}
		s.tpm.SetLocality(locality)
		return result(ptmSuccess)
	case cmdCancelTPMCmd, cmdStop, cmdResetTPMEstablished:
		return result(ptmSuccess)
	case cmdGetConfig:
		return responseResult(ptmSuccess, be64(3))
	case cmdSetBufferSize:
		if len(payload) >= 4 {
			requested := binary.BigEndian.Uint32(payload[:4])
			if requested > 0 {
				if requested < 4096 {
					requested = 4096
				}
				if requested > maxTPMFrame {
					requested = maxTPMFrame
				}
				s.bufferSz = requested
			}
		}
		return responseResult(ptmSuccess, be32(s.bufferSz), be32(4096), be32(maxTPMFrame))
	case cmdGetInfo:
		body := []byte(infoJSON)
		return responseResult(ptmSuccess, be32(uint32(len(body))),
			be32(uint32(len(body))), body)
	case cmdGetStateBlob:
		return s.handleGetStateBlob(payload)
	case cmdSetStateBlob:
		return s.handleSetStateBlob(payload)
	default:
		return result(ptmBadInput)
	}
}

func (s *server) handleGetStateBlob(payload []byte) []byte {
	if len(payload) < 16 {
		return result(ptmBadInput)
	}
	blobType := binary.BigEndian.Uint32(payload[8:12])
	offset := int(binary.BigEndian.Uint32(payload[12:16]))
	var blob []byte
	if blobType == 1 {
		var err error
		blob, err = s.tpm.StateBlob()
		if err != nil {
			return result(ptmBadInput)
		}
	}
	total := uint32(len(blob))
	if offset >= len(blob) {
		return responseResult(ptmSuccess, be32(0), be32(total), be32(0))
	}
	end := offset + maxStateChunk
	if end > len(blob) {
		end = len(blob)
	}
	chunk := blob[offset:end]
	return responseResult(ptmSuccess, be32(0), be32(total),
		be32(uint32(len(chunk))), chunk)
}

func (s *server) handleSetStateBlob(payload []byte) []byte {
	if len(payload) < 12 {
		return result(ptmBadInput)
	}
	blobType := binary.BigEndian.Uint32(payload[4:8])
	length := int(binary.BigEndian.Uint32(payload[8:12]))
	if 12+length > len(payload) {
		return result(ptmBadInput)
	}
	if blobType != 1 {
		return result(ptmSuccess)
	}
	s.stateBuf = append(s.stateBuf, payload[12:12+length]...)
	if length >= maxStateChunk {
		return result(ptmSuccess)
	}
	blob := s.stateBuf
	s.stateBuf = nil
	if len(blob) > 0 {
		if err := s.tpm.LoadStateBlob(blob); err != nil {
			return result(ptmBadInput)
		}
	}
	return result(ptmSuccess)
}

func readTPMFrame(reader io.Reader) ([]byte, error) {
	prefix, err := readExact(reader, 6)
	if err != nil {
		return nil, err
	}
	size := binary.BigEndian.Uint32(prefix[2:6])
	if size < tpmHeaderSize || size > maxTPMFrame {
		return nil, fmt.Errorf("invalid TPM frame size %d", size)
	}
	frame := make([]byte, size)
	copy(frame, prefix)
	_, err = io.ReadFull(reader, frame[6:])
	return frame, err
}

func commandName(code uint32) string {
	if name, ok := commandNames[code]; ok {
		return name
	}
	return fmt.Sprintf("0x%08x", code)
}

func fixedPropertyResponse(property, count uint32) []byte {
	if property < 0x100 {
		property = 0x100
	}
	selected := make([]taggedProperty, 0, len(fixedTpmProperties))
	for _, entry := range fixedTpmProperties {
		if entry.id >= property && entry.id < 0x200 {
			selected = append(selected, entry)
		}
	}
	more := byte(0)
	if uint32(len(selected)) > count {
		selected = selected[:count]
		more = 1
	}
	payload := []byte{more}
	payload = append(payload, be32(6)...)
	payload = append(payload, be32(uint32(len(selected)))...)
	for _, entry := range selected {
		payload = append(payload, be32(entry.id)...)
		payload = append(payload, be32(entry.value)...)
	}
	response := []byte{0x80, 0x01}
	response = append(response, be32(uint32(tpmHeaderSize+len(payload)))...)
	response = append(response, be32(0)...)
	return append(response, payload...)
}

func eccCurveResponse(property, count uint32) []byte {
	selected := make([]uint16, 0, len(eccCurves))
	for _, curve := range eccCurves {
		if uint32(curve) >= property {
			selected = append(selected, curve)
		}
	}
	more := byte(0)
	if uint32(len(selected)) > count {
		selected = selected[:count]
		more = 1
	}
	payload := []byte{more}
	payload = append(payload, be32(8)...)
	payload = append(payload, be32(uint32(len(selected)))...)
	for _, curve := range selected {
		payload = append(payload, byte(curve>>8), byte(curve))
	}
	response := []byte{0x80, 0x01}
	response = append(response, be32(uint32(tpmHeaderSize+len(payload)))...)
	response = append(response, be32(0)...)
	return append(response, payload...)
}

func allZero(data []byte) bool {
	for _, value := range data {
		if value != 0 {
			return false
		}
	}
	return true
}

func normalizeWindowsPasswordAuth(command []byte) []byte {
	if len(command) < 10 ||
		binary.BigEndian.Uint16(command[0:2]) != 0x8002 {
		return command
	}
	code := binary.BigEndian.Uint32(command[6:10])
	handleCount, ok := commandHandleCounts[code]
	if !ok {
		return command
	}
	authSizeOffset := 10 + handleCount*4
	if authSizeOffset+4 > len(command) {
		return command
	}
	authSize := int(binary.BigEndian.Uint32(
		command[authSizeOffset : authSizeOffset+4]))
	authStart := authSizeOffset + 4
	authEnd := authStart + authSize
	if authSize < 0 || authEnd > len(command) {
		return command
	}

	normalized := make([]byte, 0, authSize)
	changed := false
	for offset := authStart; offset < authEnd; {
		sessionStart := offset
		if offset+4 > authEnd {
			return command
		}
		sessionHandle := binary.BigEndian.Uint32(command[offset : offset+4])
		offset += 4
		if offset+2 > authEnd {
			return command
		}
		nonceSize := int(binary.BigEndian.Uint16(command[offset : offset+2]))
		offset += 2
		if offset+nonceSize+1+2 > authEnd {
			return command
		}
		nonceEnd := offset + nonceSize
		hmacSizeOffset := nonceEnd + 1
		hmacSize := int(binary.BigEndian.Uint16(
			command[hmacSizeOffset : hmacSizeOffset+2]))
		hmacStart := hmacSizeOffset + 2
		hmacEnd := hmacStart + hmacSize
		if hmacSize < 0 || hmacEnd > authEnd {
			return command
		}
		hmac := command[hmacStart:hmacEnd]
		if sessionHandle == 0x40000009 && hmacSize > 0 && allZero(hmac) {
			normalized = append(normalized, command[sessionStart:hmacSizeOffset]...)
			normalized = append(normalized, 0, 0)
			changed = true
		} else {
			normalized = append(normalized, command[sessionStart:hmacEnd]...)
		}
		offset = hmacEnd
	}
	if !changed {
		return command
	}

	result := make([]byte, 0, len(command)-(authSize-len(normalized)))
	result = append(result, command[:authSizeOffset]...)
	result = append(result, be32(uint32(len(normalized)))...)
	result = append(result, normalized...)
	result = append(result, command[authEnd:]...)
	binary.BigEndian.PutUint32(result[2:6], uint32(len(result)))
	return result
}

func (s *server) executeTPM(command []byte) []byte {
	command = normalizeWindowsPasswordAuth(command)
	commandCode := uint32(0)
	if len(command) >= tpmHeaderSize {
		commandCode = binary.BigEndian.Uint32(command[6:10])
	}
	if len(command) >= 22 &&
		commandCode == 0x0000017a {
		capability := binary.BigEndian.Uint32(command[10:14])
		property := binary.BigEndian.Uint32(command[14:18])
		count := binary.BigEndian.Uint32(command[18:22])
		if capability == 6 && property < 0x200 {
			return fixedPropertyResponse(property, count)
		}
		if capability == 8 {
			return eccCurveResponse(property, count)
		}
	}
	response := s.tpm.Execute(command)
	if len(response) >= tpmHeaderSize {
		responseCode := binary.BigEndian.Uint32(response[6:10])
		if responseCode&0x80 != 0 && (responseCode&0x3f|0x80) == 0x8b {
			binary.BigEndian.PutUint32(response[6:10], 0x0000008b)
			responseCode = 0x0000008b
		}
	}
	if len(response) >= tpmHeaderSize &&
		binary.BigEndian.Uint32(response[6:10]) == 0 {
		if commandCode == tpmCCShutdown {
			s.resetAfterShutdown()
		} else if shouldPersistAfterTPM(commandCode) {
			s.persist()
		}
	}
	return response
}

func (s *server) logFrame(direction string, frame []byte, ordinal int) {
	if len(frame) < tpmHeaderSize {
		s.log.event(map[string]any{
			"channel":   "data",
			"direction": direction,
			"ordinal":   ordinal,
			"short":     true,
			"frameHex":  hex.EncodeToString(frame),
		})
		return
	}
	tag := binary.BigEndian.Uint16(frame[0:2])
	size := binary.BigEndian.Uint32(frame[2:6])
	code := binary.BigEndian.Uint32(frame[6:10])
	record := map[string]any{
		"channel":    "data",
		"direction":  direction,
		"ordinal":    ordinal,
		"tag":        fmt.Sprintf("0x%04x", tag),
		"size":       size,
		"code":       fmt.Sprintf("0x%08x", code),
		"frameHex":   hex.EncodeToString(frame),
		"payloadHex": hex.EncodeToString(frame[10:]),
	}
	if direction == "guest-to-vtpm" {
		record["command"] = commandName(code)
	} else {
		record["responseCode"] = fmt.Sprintf("0x%08x", code)
	}
	s.log.event(record)
}

func (s *server) serveData(conn net.Conn) {
	defer conn.Close()
	ordinal := 0
	for {
		command, err := readTPMFrame(conn)
		if err != nil {
			if !errors.Is(err, io.EOF) {
				s.log.event(map[string]any{
					"channel": "data",
					"event":   "read-error",
					"error":   err.Error(),
				})
			}
			return
		}
		s.logFrame("guest-to-vtpm", command, ordinal)
		response := s.executeTPM(command)
		s.logFrame("vtpm-to-guest", response, ordinal)
		ordinal++
		if err := writeFull(conn, response); err != nil {
			return
		}
	}
}

func acceptLoop(listener net.Listener, name string, log *logger,
	handler func(net.Conn)) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			log.event(map[string]any{
				"channel": name,
				"event":   "accept-error",
				"error":   err.Error(),
			})
			return
		}
		log.event(map[string]any{
			"channel": name,
			"event":   "accepted",
			"peer":    conn.RemoteAddr().String(),
		})
		go handler(conn)
	}
}

func deriveDataAddress(listenAddress string) (string, error) {
	host, portText, err := net.SplitHostPort(listenAddress)
	if err != nil {
		return "", err
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port >= 65535 {
		return "", fmt.Errorf("invalid control port in %q", listenAddress)
	}
	return net.JoinHostPort(host, strconv.Itoa(port+1)), nil
}

func main() {
	log.SetFlags(log.LstdFlags | log.Lmicroseconds)
	listenAddress := flag.String("listen", "127.0.0.1:2321",
		"control channel listen address; data defaults to port+1")
	dataListenAddress := flag.String("data-listen", "",
		"data channel listen address (default: control port+1)")
	stateDir := flag.String("state-dir", "",
		"directory for persistent TPM state")
	logPath := flag.String("log-file", "",
		"JSONL file for TPM control and data traffic")
	hostTPMBridge := flag.String("host-tpm-bridge", "",
		"optional host TPM bridge address used for ActivateCredential")
	flag.Parse()

	dataAddress := *dataListenAddress
	if dataAddress == "" {
		var err error
		dataAddress, err = deriveDataAddress(*listenAddress)
		if err != nil {
			log.Fatalf("vtpm: %v", err)
		}
	}
	logger, err := newLogger(*logPath)
	if err != nil {
		log.Fatalf("vtpm: open log: %v", err)
	}
	defer logger.close()

	srv, err := newServer(*stateDir, logger)
	if err != nil {
		log.Fatalf("vtpm: state: %v", err)
	}
	if *hostTPMBridge != "" {
		hostClient := newHostTPMClient(*hostTPMBridge)
		srv.tpm.SetHostTPMSubmit(hostClient.submit)
		srv.tpm.SetHostTPMCustom(hostClient.custom)
		if err := srv.tpm.EnableHostAIKDelegation(); err != nil {
			log.Fatalf("vtpm: host AIK delegation: %v", err)
		}
		logger.event(map[string]any{
			"channel": "host-aik",
			"event":   "enabled",
			"bridge":  *hostTPMBridge,
		})
	}
	ctrlListener, err := net.Listen("tcp", *listenAddress)
	if err != nil {
		log.Fatalf("vtpm: listen control %s: %v", *listenAddress, err)
	}
	defer ctrlListener.Close()
	dataListener, err := net.Listen("tcp", dataAddress)
	if err != nil {
		log.Fatalf("vtpm: listen data %s: %v", dataAddress, err)
	}
	defer dataListener.Close()

	srv.ctrlLn = ctrlListener
	srv.dataLn = dataListener
	logger.event(map[string]any{
		"channel":     "server",
		"event":       "listening",
		"control":     ctrlListener.Addr().String(),
		"data":        dataListener.Addr().String(),
		"stateDir":    *stateDir,
		"bufferBytes": srv.bufferSz,
	})
	go acceptLoop(ctrlListener, "control", logger, srv.serveControl)
	go acceptLoop(dataListener, "data", logger, srv.serveData)

	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	<-signals
	srv.persist()
	logger.event(map[string]any{
		"channel": "server",
		"event":   "shutdown",
	})
	_ = ctrlListener.Close()
	_ = dataListener.Close()
}
