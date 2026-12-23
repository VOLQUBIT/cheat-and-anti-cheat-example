// Copyright VOLQUBIT Inc.
// For educational use only. Do not misuse.
// VOLQUBIT Inc. assumes no responsibility for any damages arising from the use of this code.

package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

type hostTPMClient struct {
	address string
	mu      sync.Mutex
	conn    net.Conn
}

const hostCustomMagic uint32 = 0x48545231

func newHostTPMClient(address string) *hostTPMClient {
	return &hostTPMClient{address: address}
}

func (c *hostTPMClient) closeLocked() {
	if c.conn != nil {
		_ = c.conn.Close()
		c.conn = nil
	}
}

func (c *hostTPMClient) ensureConnectedLocked() error {
	if c.conn != nil {
		return nil
	}
	conn, err := net.DialTimeout("tcp", c.address, 3*time.Second)
	if err != nil {
		return fmt.Errorf("connect host TPM bridge %s: %w", c.address, err)
	}
	c.conn = conn
	return nil
}

func (c *hostTPMClient) exchangeLocked(command []byte) ([]byte, error) {
	if len(command) < tpmHeaderSize || len(command) > maxTPMFrame {
		return nil, errors.New("invalid host TPM command size")
	}
	request := make([]byte, 0, 4+len(command))
	request = binary.BigEndian.AppendUint32(request, uint32(len(command)))
	request = append(request, command...)
	if err := writeFull(c.conn, request); err != nil {
		return nil, err
	}
	header := make([]byte, 4)
	if _, err := io.ReadFull(c.conn, header); err != nil {
		return nil, err
	}
	size := binary.BigEndian.Uint32(header)
	if size < tpmHeaderSize || size > maxTPMFrame {
		return nil, fmt.Errorf("invalid host TPM response size %d", size)
	}
	response := make([]byte, size)
	if _, err := io.ReadFull(c.conn, response); err != nil {
		return nil, err
	}
	return response, nil
}

func (c *hostTPMClient) submit(command []byte) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.ensureConnectedLocked(); err != nil {
		return nil, err
	}
	response, err := c.exchangeLocked(command)
	if err != nil {
		c.closeLocked()
		if err := c.ensureConnectedLocked(); err != nil {
			return nil, err
		}
		response, err = c.exchangeLocked(command)
		if err != nil {
			c.closeLocked()
			return nil, err
		}
	}
	return response, nil
}

func (c *hostTPMClient) customLocked(command uint32, payload []byte) ([]byte, error) {
	if len(payload) > maxTPMFrame {
		return nil, errors.New("custom host TPM request too large")
	}
	request := make([]byte, 0, 12+len(payload))
	request = binary.BigEndian.AppendUint32(request, hostCustomMagic)
	request = binary.BigEndian.AppendUint32(request, command)
	request = binary.BigEndian.AppendUint32(request, uint32(len(payload)))
	request = append(request, payload...)
	if err := writeFull(c.conn, request); err != nil {
		return nil, err
	}
	header := make([]byte, 12)
	if _, err := io.ReadFull(c.conn, header); err != nil {
		return nil, err
	}
	if binary.BigEndian.Uint32(header[0:4]) != hostCustomMagic {
		return nil, errors.New("invalid custom host TPM response magic")
	}
	status := binary.BigEndian.Uint32(header[4:8])
	size := binary.BigEndian.Uint32(header[8:12])
	if size > maxTPMFrame {
		return nil, fmt.Errorf("invalid custom host TPM response size %d", size)
	}
	response := make([]byte, size)
	if _, err := io.ReadFull(c.conn, response); err != nil {
		return nil, err
	}
	if status != 0 {
		return nil, fmt.Errorf("custom host TPM request 0x%08x failed: status %d",
			command, status)
	}
	return response, nil
}

func (c *hostTPMClient) custom(command uint32, payload []byte) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.ensureConnectedLocked(); err != nil {
		return nil, err
	}
	response, err := c.customLocked(command, payload)
	if err == nil {
		return response, nil
	}
	c.closeLocked()
	if err := c.ensureConnectedLocked(); err != nil {
		return nil, err
	}
	response, err = c.customLocked(command, payload)
	if err != nil {
		c.closeLocked()
		return nil, err
	}
	return response, nil
}
