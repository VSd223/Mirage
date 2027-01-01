package core

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/ipv4"
)

// DirectDPIConfig configures serverless ByeDPI/Zapret-style local DPI bypass.
// No remote VPS IP or UUID is required; ping equals direct ISP latency.
type DirectDPIConfig struct {
	Enabled      bool     `json:"enabled"`
	Strategies   []string `json:"strategies,omitempty"`    // e.g. ["tlsrec+split", "split", "fake_ttl+tlsrec"]
	SplitPos     int      `json:"split_pos,omitempty"`     // byte offset to split TCP/TLS (default 2, or <=0 = SNI midpoint)
	SplitDelayMs int      `json:"split_delay_ms,omitempty"`// delay between split segments in ms (default 2)
	TLSRecSplit  int      `json:"tlsrec_split,omitempty"`  // TLS record split offset (default 5 or SNI midpoint)
	FakeTTL      int      `json:"fake_ttl,omitempty"`      // TTL for decoy packet (e.g. 3)
	FakeSNI      string   `json:"fake_sni,omitempty"`      // Decoy SNI (e.g. "vk.com")
	ModHTTP      bool     `json:"mod_http,omitempty"`      // Mutate HTTP Host casing (Host -> hOsT)
	BlockQUIC    bool     `json:"block_quic,omitempty"`    // Block UDP/443 so apps fall back to TCP+TLS
}

// DirectDPIDialer applies ByeDPI-style desynchronization strategies directly on outbound TCP connections
// and caches the winning strategy per destination hostname (--auto=torst behavior).
type DirectDPIDialer struct {
	cfg        DirectDPIConfig
	strategies []string
	winCache   sync.Map // host -> strategy string
}

func NewDirectDPIDialer(cfg DirectDPIConfig) *DirectDPIDialer {
	strats := cfg.Strategies
	if len(strats) == 0 {
		strats = []string{"tlsrec+split", "split", "fake_ttl+tlsrec"}
	}
	if cfg.SplitDelayMs <= 0 {
		cfg.SplitDelayMs = 2
	}
	if cfg.FakeTTL <= 0 {
		cfg.FakeTTL = 3
	}
	if cfg.FakeSNI == "" {
		cfg.FakeSNI = "vk.com"
	}
	return &DirectDPIDialer{
		cfg:        cfg,
		strategies: strats,
	}
}

func (d *DirectDPIDialer) Dial(ctx context.Context, host string, port uint16) (net.Conn, error) {
	target := net.JoinHostPort(host, strconv.Itoa(int(port)))
	raw, err := (&net.Dialer{Timeout: 8 * time.Second}).DialContext(ctx, "tcp", target)
	if err != nil {
		return nil, err
	}
	if tc, ok := raw.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}

	strat := d.strategies[0]
	if v, ok := d.winCache.Load(host); ok {
		strat = v.(string)
	}

	return d.wrap(raw, host, strat), nil
}

// RotateStrategy advances to the next strategy for host when the current one fails.
func (d *DirectDPIDialer) RotateStrategy(host, failed string) {
	if len(d.strategies) <= 1 {
		return
	}
	for i, s := range d.strategies {
		if s == failed {
			next := d.strategies[(i+1)%len(d.strategies)]
			d.winCache.Store(host, next)
			return
		}
	}
}

type dpiWrapConn struct {
	net.Conn
	dialer   *DirectDPIDialer
	host     string
	strategy string
	didFirst bool
	didRead  bool
}

func (d *DirectDPIDialer) wrap(raw net.Conn, host, strat string) net.Conn {
	return &dpiWrapConn{
		Conn:     raw,
		dialer:   d,
		host:     host,
		strategy: strat,
	}
}

func (c *dpiWrapConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 && !c.didRead {
		c.didRead = true
		c.dialer.winCache.Store(c.host, c.strategy)
	}
	if err != nil && !c.didRead && !errors.Is(err, io.EOF) {
		c.dialer.RotateStrategy(c.host, c.strategy)
	}
	return n, err
}

func (c *dpiWrapConn) Write(p []byte) (int, error) {
	if c.didFirst || len(p) < 16 {
		c.didFirst = true
		return c.Conn.Write(p)
	}
	c.didFirst = true

	// Plain HTTP modification (host_case)
	if c.dialer.cfg.ModHTTP && p[0] != 0x16 {
		p = mutateHTTPHeaderCase(p)
	}

	// Optional Fake-TTL decoy packet before real ClientHello
	if strings.Contains(c.strategy, "fake_ttl") && p[0] == 0x16 {
		sendFakeTTLPacket(c.Conn, c.dialer.cfg.FakeTTL, c.dialer.cfg.FakeSNI)
	}

	// Optional TLS Record fragmentation (tlsrec)
	out := p
	if strings.Contains(c.strategy, "tlsrec") && p[0] == 0x16 {
		splitAt := findSNIMidpoint(p)
		if c.dialer.cfg.TLSRecSplit > 0 {
			splitAt = c.dialer.cfg.TLSRecSplit
		}
		out = splitTLSRecord(p, splitAt)
	}

	// Optional TCP Segment split (split)
	if strings.Contains(c.strategy, "split") && len(out) > 10 {
		pos := c.dialer.cfg.SplitPos
		if pos <= 0 || pos >= len(out) {
			pos = findSplitOffset(out)
		}
		if pos > 0 && pos < len(out) {
			if _, err := c.Conn.Write(out[:pos]); err != nil {
				return 0, err
			}
			time.Sleep(time.Duration(c.dialer.cfg.SplitDelayMs) * time.Millisecond)
			if _, err := c.Conn.Write(out[pos:]); err != nil {
				return 0, err
			}
			return len(p), nil
		}
	}

	if _, err := c.Conn.Write(out); err != nil {
		return 0, err
	}
	return len(p), nil
}

// splitTLSRecord breaks a single TLS Handshake record into 2 valid TLS Handshake records
// right across the SNI / ClientHello body, defeating single-record DPI parsers.
func splitTLSRecord(rec []byte, splitPayloadAt int) []byte {
	if len(rec) < 10 || rec[0] != 0x16 {
		return rec
	}
	recLen := int(binary.BigEndian.Uint16(rec[3:5]))
	if 5+recLen > len(rec) || recLen < 12 {
		return rec
	}
	payload := rec[5 : 5+recLen]
	if splitPayloadAt <= 4 || splitPayloadAt >= len(payload)-4 {
		splitPayloadAt = len(payload) / 2
	}

	var out bytes.Buffer
	out.Grow(len(rec) + 5)

	// Record 1
	out.WriteByte(0x16)
	out.Write(rec[1:3])
	var l1 [2]byte
	binary.BigEndian.PutUint16(l1[:], uint16(splitPayloadAt))
	out.Write(l1[:])
	out.Write(payload[:splitPayloadAt])

	// Record 2
	out.WriteByte(0x16)
	out.Write(rec[1:3])
	var l2 [2]byte
	binary.BigEndian.PutUint16(l2[:], uint16(len(payload)-splitPayloadAt))
	out.Write(l2[:])
	out.Write(payload[splitPayloadAt:])

	if 5+recLen < len(rec) {
		out.Write(rec[5+recLen:])
	}
	return out.Bytes()
}

// findSNIMidpoint locates a safe split offset inside the TLS ClientHello payload.
func findSNIMidpoint(rec []byte) int {
	if len(rec) < 50 {
		return len(rec) / 2
	}
	// Heuristic: SNI extension is usually in the second half of ClientHello payload
	return (len(rec) - 5) / 2
}

func findSplitOffset(buf []byte) int {
	// If tlsrec produced 2 records, split TCP right inside the first record's payload
	if len(buf) > 20 && buf[0] == 0x16 {
		r1 := int(binary.BigEndian.Uint16(buf[3:5]))
		if 5+r1 < len(buf) {
			return 5 + r1/2
		}
	}
	return 2
}

// mutateHTTPHeaderCase changes "Host:" to "hOsT:" to bypass case-sensitive HTTP DPI.
func mutateHTTPHeaderCase(p []byte) []byte {
	idx := bytes.Index(p, []byte("\r\nHost:"))
	if idx < 0 {
		return p
	}
	cp := append([]byte(nil), p...)
	copy(cp[idx+2:idx+6], "hOsT")
	return cp
}

// sendFakeTTLPacket sends a low-TTL decoy TLS ClientHello that expires before reaching the target server,
// desynchronizing inline DPI state machines.
func sendFakeTTLPacket(conn net.Conn, ttl int, fakeSNI string) {
	pc := ipv4.NewConn(conn)
	origTTL, err := pc.TTL()
	if err != nil || origTTL <= 0 {
		origTTL = 64
	}
	if err := pc.SetTTL(ttl); err != nil {
		return
	}
	defer func() { _ = pc.SetTTL(origTTL) }()

	decoy := buildMinimalClientHello(fakeSNI)
	_, _ = conn.Write(decoy)
	time.Sleep(1 * time.Millisecond)
}

func buildMinimalClientHello(sni string) []byte {
	sniBytes := []byte(sni)
	extLen := 9 + len(sniBytes)
	hsBodyLen := 2 + 32 + 1 + 2 + 2 + 1 + 1 + 2 + extLen
	totalLen := 5 + 4 + hsBodyLen

	buf := make([]byte, totalLen)
	buf[0] = 0x16
	buf[1] = 0x03
	buf[2] = 0x01
	binary.BigEndian.PutUint16(buf[3:5], uint16(4+hsBodyLen))

	buf[5] = 0x01
	buf[6] = byte(hsBodyLen >> 16)
	buf[7] = byte(hsBodyLen >> 8)
	buf[8] = byte(hsBodyLen)

	pos := 9
	buf[pos] = 0x03
	buf[pos+1] = 0x03
	pos += 2 + 32 // random zeros
	buf[pos] = 0  // sidLen
	pos++
	binary.BigEndian.PutUint16(buf[pos:pos+2], 2)
	buf[pos+2] = 0x13
	buf[pos+3] = 0x01
	pos += 4
	buf[pos] = 1
	buf[pos+1] = 0
	pos += 2

	binary.BigEndian.PutUint16(buf[pos:pos+2], uint16(extLen))
	pos += 2
	binary.BigEndian.PutUint16(buf[pos:pos+2], 0x0000) // server_name
	binary.BigEndian.PutUint16(buf[pos+2:pos+4], uint16(5+len(sniBytes)))
	binary.BigEndian.PutUint16(buf[pos+4:pos+6], uint16(3+len(sniBytes)))
	buf[pos+6] = 0x00
	binary.BigEndian.PutUint16(buf[pos+7:pos+9], uint16(len(sniBytes)))
	copy(buf[pos+9:], sniBytes)
	return buf
}
