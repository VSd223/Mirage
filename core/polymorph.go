package core

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"math/big"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/blake2b"
)

const (
	polyHeaderLen = 1  // QUIC 1-RTT Short Header (0x40..0x7f)
	voipHeaderLen = 12 // RTP/SRTP header (V=2, PT=111 Opus, Seq, Timestamp, SSRC)
	polySaltLen   = 8
	polyKeyLen    = blake2b.Size256
	polyMinPSKLen = 4
	polyMaxJitter = 48
)

var ErrPSKTooShort = errors.New("mirage: PSK must be at least 4 bytes")

// PolymorphConn wraps a net.PacketConn with Mirage's polymorphic UDP obfuscation.
// Supports two behavioral personas:
//   - "quic" (default): [1B QUIC 1-RTT mimic][8B salt] + XOR([1B jitterLen][payload][jitter])
//   - "voip":           [12B RTP/SRTP Opus header][8B salt] + XOR([1B jitterLen][payload][jitter])
// Server-side PolymorphConn auto-detects the client's persona per remote address and replies in kind.
type PolymorphConn struct {
	net.PacketConn
	psk     []byte
	persona string // "quic" or "voip"
	bufPool sync.Pool

	rtpSeq  atomic.Uint32
	rtpSSRC uint32

	peerMu      sync.RWMutex
	peerPersona map[string]string

	hopAddrs []net.Addr
	hopIdx   atomic.Uint32
	hopEvery time.Duration
	lastHop  atomic.Int64
}

func NewPolymorphConn(inner net.PacketConn, psk []byte, persona string, hopAddrs []net.Addr, hopEvery time.Duration) (*PolymorphConn, error) {
	if len(psk) < polyMinPSKLen {
		return nil, ErrPSKTooShort
	}
	if persona == "" {
		persona = "quic"
	}
	if hopEvery <= 0 {
		hopEvery = 20 * time.Second
	}
	var ssrcBuf [4]byte
	_, _ = rand.Read(ssrcBuf[:])

	pc := &PolymorphConn{
		PacketConn:  inner,
		psk:         append([]byte(nil), psk...),
		persona:     persona,
		rtpSSRC:     binary.BigEndian.Uint32(ssrcBuf[:]),
		peerPersona: make(map[string]string),
		hopAddrs:    hopAddrs,
		hopEvery:    hopEvery,
		bufPool: sync.Pool{
			New: func() any {
				b := make([]byte, 65536)
				return &b
			},
		},
	}
	pc.lastHop.Store(time.Now().UnixNano())
	return pc, nil
}

func (c *PolymorphConn) deriveKey(salt []byte) [polyKeyLen]byte {
	h, _ := blake2b.New256(nil)
	_, _ = h.Write(c.psk)
	_, _ = h.Write(salt[:polySaltLen])
	var key [polyKeyLen]byte
	copy(key[:], h.Sum(nil))
	return key
}

func (c *PolymorphConn) ReadFrom(p []byte) (int, net.Addr, error) {
	bufPtr := c.bufPool.Get().(*[]byte)
	defer c.bufPool.Put(bufPtr)
	raw := *bufPtr

	for {
		n, addr, err := c.PacketConn.ReadFrom(raw)
		if err != nil {
			return 0, addr, err
		}

		var hdrLen int
		var detectedPersona string
		if n > voipHeaderLen+polySaltLen+1 && raw[0] == 0x80 && raw[1] == 0x6F {
			hdrLen = voipHeaderLen
			detectedPersona = "voip"
		} else if n > polyHeaderLen+polySaltLen+1 && raw[0]&0xC0 == 0x40 {
			hdrLen = polyHeaderLen
			detectedPersona = "quic"
		} else {
			continue
		}

		salt := raw[hdrLen : hdrLen+polySaltLen]
		key := c.deriveKey(salt)
		encStart := hdrLen + polySaltLen
		plainLen := n - encStart
		for i := 0; i < plainLen; i++ {
			raw[encStart+i] ^= key[i%polyKeyLen]
		}
		jitterLen := int(raw[encStart])
		payloadLen := plainLen - 1 - jitterLen
		if payloadLen <= 0 || payloadLen > len(p) {
			continue
		}
		copy(p, raw[encStart+1:encStart+1+payloadLen])

		if addr != nil {
			c.peerMu.Lock()
			c.peerPersona[addr.String()] = detectedPersona
			c.peerMu.Unlock()
		}
		if len(c.hopAddrs) > 0 {
			addr = c.hopAddrs[0]
		}
		return payloadLen, addr, nil
	}
}

func (c *PolymorphConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	jitterLen := 0
	if len(p) <= 1300 {
		if n, err := rand.Int(rand.Reader, big.NewInt(polyMaxJitter+1)); err == nil {
			jitterLen = int(n.Int64())
		}
	}

	usePersona := c.persona
	if addr != nil && len(c.hopAddrs) == 0 {
		c.peerMu.RLock()
		if pName, ok := c.peerPersona[addr.String()]; ok {
			usePersona = pName
		}
		c.peerMu.RUnlock()
	}

	hdrLen := polyHeaderLen
	if usePersona == "voip" {
		hdrLen = voipHeaderLen
	}

	outLen := hdrLen + polySaltLen + 1 + len(p) + jitterLen
	bufPtr := c.bufPool.Get().(*[]byte)
	defer c.bufPool.Put(bufPtr)
	out := (*bufPtr)[:outLen]

	if usePersona == "voip" {
		// Standard 12-byte RTP header: V=2 (0x80), PT=111 Opus (0x6F), Seq, Timestamp, SSRC
		out[0] = 0x80
		out[1] = 0x6F
		seq := uint16(c.rtpSeq.Add(1))
		binary.BigEndian.PutUint16(out[2:4], seq)
		ts := uint32(time.Now().UnixMilli() * 48) // 48kHz Opus audio clock
		binary.BigEndian.PutUint32(out[4:8], ts)
		binary.BigEndian.PutUint32(out[8:12], c.rtpSSRC)
		if _, err := rand.Read(out[hdrLen : hdrLen+polySaltLen]); err != nil {
			return 0, err
		}
	} else {
		var hdrSalt [polyHeaderLen + polySaltLen]byte
		if _, err := rand.Read(hdrSalt[:]); err != nil {
			return 0, err
		}
		out[0] = 0x40 | (hdrSalt[0] & 0x3F)
		copy(out[polyHeaderLen:polyHeaderLen+polySaltLen], hdrSalt[1:])
	}

	encStart := hdrLen + polySaltLen
	out[encStart] = byte(jitterLen)
	copy(out[encStart+1:], p)
	if jitterLen > 0 {
		_, _ = rand.Read(out[encStart+1+len(p):])
	}

	key := c.deriveKey(out[hdrLen:encStart])
	for i := 0; i < 1+len(p)+jitterLen; i++ {
		out[encStart+i] ^= key[i%polyKeyLen]
	}

	targetAddr := addr
	if len(c.hopAddrs) > 1 {
		now := time.Now().UnixNano()
		last := c.lastHop.Load()
		if now-last >= c.hopEvery.Nanoseconds() && c.lastHop.CompareAndSwap(last, now) {
			c.hopIdx.Add(1)
		}
		idx := int(c.hopIdx.Load()) % len(c.hopAddrs)
		targetAddr = c.hopAddrs[idx]
	}

	_, err := c.PacketConn.WriteTo(out, targetAddr)
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

// MultiPacketConn aggregates multiple UDP sockets (ports) into a single net.PacketConn.
type MultiPacketConn struct {
	conns   []net.PacketConn
	recvCh  chan multiPkt
	closeCh chan struct{}
	once    sync.Once

	mu      sync.RWMutex
	lastSrc map[string]net.PacketConn
}

type multiPkt struct {
	data []byte
	addr net.Addr
	err  error
}

func NewMultiPacketConn(conns []net.PacketConn) *MultiPacketConn {
	m := &MultiPacketConn{
		conns:   conns,
		recvCh:  make(chan multiPkt, 256),
		closeCh: make(chan struct{}),
		lastSrc: make(map[string]net.PacketConn),
	}
	for _, c := range conns {
		go m.readLoop(c)
	}
	return m
}

func (m *MultiPacketConn) readLoop(c net.PacketConn) {
	buf := make([]byte, 65536)
	for {
		n, addr, err := c.ReadFrom(buf)
		if err != nil {
			select {
			case <-m.closeCh:
				return
			default:
				continue
			}
		}
		m.mu.Lock()
		m.lastSrc[addr.String()] = c
		m.mu.Unlock()

		cp := make([]byte, n)
		copy(cp, buf[:n])
		select {
		case m.recvCh <- multiPkt{data: cp, addr: addr}:
		case <-m.closeCh:
			return
		}
	}
}

func (m *MultiPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case pkt := <-m.recvCh:
		if pkt.err != nil {
			return 0, pkt.addr, pkt.err
		}
		n := copy(p, pkt.data)
		return n, pkt.addr, nil
	case <-m.closeCh:
		return 0, nil, net.ErrClosed
	}
}

func (m *MultiPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	m.mu.RLock()
	c := m.lastSrc[addr.String()]
	m.mu.RUnlock()
	if c == nil {
		c = m.conns[0]
	}
	return c.WriteTo(p, addr)
}

func (m *MultiPacketConn) Close() error {
	m.once.Do(func() { close(m.closeCh) })
	var errs []error
	for _, c := range m.conns {
		errs = append(errs, c.Close())
	}
	return errors.Join(errs...)
}

func (m *MultiPacketConn) LocalAddr() net.Addr                { return m.conns[0].LocalAddr() }
func (m *MultiPacketConn) SetDeadline(t time.Time) error      { return m.conns[0].SetDeadline(t) }
func (m *MultiPacketConn) SetReadDeadline(t time.Time) error  { return m.conns[0].SetReadDeadline(t) }
func (m *MultiPacketConn) SetWriteDeadline(t time.Time) error { return m.conns[0].SetWriteDeadline(t) }
