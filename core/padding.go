package core

import (
	"crypto/rand"
	"encoding/binary"
	"io"
	"math/big"
	"sync"
)

const (
	DefaultMaxPaddedFrames = 6
	frameHeaderSize        = 3 // [2B payloadLen][1B padLen]
	maxFramePayload        = 16384
	maxPaddingSize         = 255
)

// PaddedConn wraps an io.ReadWriteCloser with early-burst length obfuscation:
// the first MaxPaddedFrames packets are padded with random lengths to defeat
// packet-size / TLS-in-TLS classifiers, then it switches to zero-overhead raw mode.
type PaddedConn struct {
	inner     io.ReadWriteCloser
	maxFrames int

	rmu         sync.Mutex
	readFrames  int
	readPending int
	padPending  int

	wmu           sync.Mutex
	writtenFrames int
}

func NewPaddedConn(inner io.ReadWriteCloser, maxFrames int) *PaddedConn {
	if maxFrames <= 0 {
		maxFrames = DefaultMaxPaddedFrames
	}
	return &PaddedConn{
		inner:     inner,
		maxFrames: maxFrames,
	}
}

func (c *PaddedConn) Read(p []byte) (int, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()

	if c.readFrames >= c.maxFrames && c.readPending == 0 && c.padPending == 0 {
		return c.inner.Read(p)
	}

	for {
		if c.readPending > 0 {
			toRead := len(p)
			if toRead > c.readPending {
				toRead = c.readPending
			}
			n, err := c.inner.Read(p[:toRead])
			c.readPending -= n
			if c.readPending == 0 && c.padPending == 0 {
				c.readFrames++
			}
			return n, err
		}

		if c.padPending > 0 {
			var discard [256]byte
			toDiscard := c.padPending
			if toDiscard > len(discard) {
				toDiscard = len(discard)
			}
			if _, err := io.ReadFull(c.inner, discard[:toDiscard]); err != nil {
				return 0, err
			}
			c.padPending -= toDiscard
			if c.padPending == 0 {
				c.readFrames++
				if c.readFrames >= c.maxFrames {
					return c.inner.Read(p)
				}
			}
			continue
		}

		if c.readFrames >= c.maxFrames {
			return c.inner.Read(p)
		}

		var hdr [frameHeaderSize]byte
		if _, err := io.ReadFull(c.inner, hdr[:]); err != nil {
			return 0, err
		}
		c.readPending = int(binary.BigEndian.Uint16(hdr[:2]))
		c.padPending = int(hdr[2])

		if c.readPending == 0 && c.padPending == 0 {
			c.readFrames++
		}
	}
}

func (c *PaddedConn) Write(p []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()

	if c.writtenFrames >= c.maxFrames {
		return c.inner.Write(p)
	}

	totalWritten := 0
	for len(p) > 0 && c.writtenFrames < c.maxFrames {
		chunk := len(p)
		if chunk > maxFramePayload {
			chunk = maxFramePayload
		}
		padLen := randomPadLen(chunk)
		frame := make([]byte, frameHeaderSize+chunk+padLen)
		binary.BigEndian.PutUint16(frame[:2], uint16(chunk))
		frame[2] = byte(padLen)
		copy(frame[frameHeaderSize:frameHeaderSize+chunk], p[:chunk])
		if padLen > 0 {
			_, _ = rand.Read(frame[frameHeaderSize+chunk:])
		}

		if _, err := c.inner.Write(frame); err != nil {
			return totalWritten, err
		}
		totalWritten += chunk
		p = p[chunk:]
		c.writtenFrames++
	}

	if len(p) > 0 {
		n, err := c.inner.Write(p)
		totalWritten += n
		return totalWritten, err
	}
	return totalWritten, nil
}

func (c *PaddedConn) Close() error {
	return c.inner.Close()
}

func (c *PaddedConn) CloseWrite() error {
	if cw, ok := c.inner.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return c.inner.Close()
}

func randomPadLen(payloadLen int) int {
	maxPad := 64
	if payloadLen < 400 {
		maxPad = maxPaddingSize
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(maxPad)+1))
	if err != nil {
		return 32
	}
	return int(n.Int64())
}
