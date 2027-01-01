package core

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"
)

// ByeDPIStrategy defines a hostless local DPI desynchronization strategy.
type ByeDPIStrategy string

const (
	StratDirect    ByeDPIStrategy = "direct"
	StratTLSRec1   ByeDPIStrategy = "tlsrec1"    // Split TLS ClientHello record at byte 1 (--tlsrec 1)
	StratTLSRecSNI ByeDPIStrategy = "tlsrec_sni" // Split TLS ClientHello record inside SNI (--tlsrec 1+s)
	StratSplit2    ByeDPIStrategy = "split2"     // Split first TCP write at byte 2 with TCP_NODELAY (--split 2)
	StratSplitSNI  ByeDPIStrategy = "split_sni"  // Split first TCP write inside SNI (--split 1+s)
	StratCombo     ByeDPIStrategy = "combo"      // TLSRecSNI + Split2
	StratAuto      ByeDPIStrategy = "auto"       // Auto-cycle strategies & cache winner per host
)

var AllByeDPIStrategies = []ByeDPIStrategy{
	StratCombo,
	StratTLSRecSNI,
	StratSplitSNI,
	StratTLSRec1,
	StratSplit2,
}

type DirectConfig struct {
	ListenAddr string         `json:"listen_addr"`
	Strategy   ByeDPIStrategy `json:"strategy"`
	SplitDelay int            `json:"split_delay_ms,omitempty"` // default 2ms
}

// DirectProxy runs a server-free (hostless) local SOCKS5 + HTTP CONNECT proxy
// that applies ByeDPI-style TLS record & TCP segment desync directly to connections.
type DirectProxy struct {
	cfg      DirectConfig
	listener net.Listener

	mu         sync.RWMutex
	hostWinner map[string]ByeDPIStrategy
}

func NewDirectProxy(cfg DirectConfig) (*DirectProxy, error) {
	if cfg.Strategy == "" {
		cfg.Strategy = StratAuto
	}
	if cfg.SplitDelay <= 0 {
		cfg.SplitDelay = 2
	}
	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return nil, err
	}
	return &DirectProxy{
		cfg:        cfg,
		listener:   ln,
		hostWinner: make(map[string]ByeDPIStrategy),
	}, nil
}

func (d *DirectProxy) Addr() net.Addr {
	return d.listener.Addr()
}

func (d *DirectProxy) Serve(ctx context.Context) error {
	log.Printf("[MirageByeDPI] Hostless DPI Bypass listening on %s (strategy=%s)",
		d.listener.Addr(), d.cfg.Strategy)

	go func() {
		<-ctx.Done()
		_ = d.Close()
	}()

	for {
		conn, err := d.listener.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			continue
		}
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
		}
		go d.handleConn(ctx, conn)
	}
}

func (d *DirectProxy) Close() error {
	return d.listener.Close()
}

func (d *DirectProxy) getWinner(host string) ByeDPIStrategy {
	d.mu.RLock()
	s := d.hostWinner[host]
	d.mu.RUnlock()
	return s
}

func (d *DirectProxy) setWinner(host string, s ByeDPIStrategy) {
	d.mu.Lock()
	d.hostWinner[host] = s
	d.mu.Unlock()
}

func (d *DirectProxy) handleConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()

	br := bufio.NewReader(conn)
	first, err := br.Peek(1)
	if err != nil {
		return
	}

	var host string
	var port uint16
	var respondOK func() error

	if first[0] == 0x05 {
		host, port, respondOK, err = handleSOCKS5Handshake(br, conn)
		if err != nil {
			return
		}
	} else {
		var req *http.Request
		req, err = http.ReadRequest(br)
		if err != nil {
			return
		}
		if req.Method != http.MethodConnect {
			_, _ = conn.Write([]byte("HTTP/1.1 405 Method Not Allowed\r\n\r\n"))
			return
		}
		var portStr string
		host, portStr, err = net.SplitHostPort(req.Host)
		if err != nil {
			host = req.Host
			portStr = "443"
		}
		p, err := strconv.Atoi(portStr)
		if err != nil {
			return
		}
		port = uint16(p)
		respondOK = func() error {
			_, err := conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
			return err
		}
	}

	targetAddr := net.JoinHostPort(host, strconv.Itoa(int(port)))

	if d.cfg.Strategy != StratAuto {
		remote, err := dialWithStrategy(ctx, targetAddr, d.cfg.Strategy, d.cfg.SplitDelay)
		if err != nil {
			return
		}
		defer remote.Close()
		if err := respondOK(); err != nil {
			return
		}
		if br.Buffered() > 0 {
			buf := make([]byte, br.Buffered())
			_, _ = io.ReadFull(br, buf)
			_, _ = remote.Write(buf)
		}
		Relay(conn, remote)
		return
	}

	// Auto mode: tell browser 200 OK, read the ClientHello, then test strategies until one succeeds!
	if err := respondOK(); err != nil {
		return
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	helloBuf := make([]byte, 16384)
	n, err := br.Read(helloBuf)
	_ = conn.SetReadDeadline(time.Time{})
	if err != nil || n == 0 {
		return
	}
	initialPayload := helloBuf[:n]

	order := make([]ByeDPIStrategy, 0, len(AllByeDPIStrategies))
	if w := d.getWinner(host); w != "" {
		order = append(order, w)
	}
	for _, s := range AllByeDPIStrategies {
		if len(order) == 0 || s != order[0] {
			order = append(order, s)
		}
	}

	for _, strat := range order {
		remote, firstResp, ok := tryDesyncHandshake(ctx, targetAddr, initialPayload, strat, d.cfg.SplitDelay)
		if ok {
			d.setWinner(host, strat)
			if len(firstResp) > 0 {
				if _, wErr := conn.Write(firstResp); wErr != nil {
					_ = remote.Close()
					return
				}
			}
			Relay(conn, remote)
			return
		}
	}
}

func dialWithStrategy(ctx context.Context, addr string, strat ByeDPIStrategy, delayMs int) (net.Conn, error) {
	raw, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	if tc, ok := raw.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	return &desyncConn{
		Conn:    raw,
		strat:   strat,
		delayMs: delayMs,
	}, nil
}

// tryDesyncHandshake sends initialPayload using strat and waits up to 2.5s for a valid ServerHello/response.
func tryDesyncHandshake(ctx context.Context, addr string, initialPayload []byte, strat ByeDPIStrategy, delayMs int) (net.Conn, []byte, bool) {
	c, err := dialWithStrategy(ctx, addr, strat, delayMs)
	if err != nil {
		return nil, nil, false
	}
	if _, err := c.Write(initialPayload); err != nil {
		_ = c.Close()
		return nil, nil, false
	}
	_ = c.SetReadDeadline(time.Now().Add(2500 * time.Millisecond))
	resp := make([]byte, 16384)
	n, err := c.Read(resp)
	_ = c.SetReadDeadline(time.Time{})
	if err != nil || n == 0 {
		_ = c.Close()
		return nil, nil, false
	}
	return c, resp[:n], true
}

type desyncConn struct {
	net.Conn
	strat   ByeDPIStrategy
	delayMs int
	done    bool
}

func (c *desyncConn) Write(p []byte) (int, error) {
	if c.done || c.strat == StratDirect || len(p) < 12 {
		c.done = true
		return c.Conn.Write(p)
	}
	c.done = true

	// Check if this is a TLS Handshake record (0x16 0x03 0x01/0x03)
	isTLS := p[0] == 0x16 && p[1] == 0x03 && len(p) >= 48
	if !isTLS {
		return c.Conn.Write(p)
	}

	sniOffset := findSNIOffset(p)
	delay := time.Duration(c.delayMs) * time.Millisecond

	switch c.strat {
	case StratTLSRec1:
		records := splitTLSRecord(p, 1)
		if _, err := writeChunked(c.Conn, records, 0); err != nil {
			return 0, err
		}
		return len(p), nil
	case StratTLSRecSNI:
		splitAt := 1
		if sniOffset > 5 {
			splitAt = sniOffset - 5 // offset relative to TLS record payload
		}
		records := splitTLSRecord(p, splitAt)
		if _, err := writeChunked(c.Conn, records, 0); err != nil {
			return 0, err
		}
		return len(p), nil
	case StratSplit2:
		if _, err := c.Conn.Write(p[:2]); err != nil {
			return 0, err
		}
		time.Sleep(delay)
		n, err := c.Conn.Write(p[2:])
		return 2 + n, err
	case StratSplitSNI:
		at := len(p) / 2
		if sniOffset > 2 && sniOffset < len(p)-2 {
			at = sniOffset
		}
		if _, err := c.Conn.Write(p[:at]); err != nil {
			return 0, err
		}
		time.Sleep(delay)
		n, err := c.Conn.Write(p[at:])
		return at + n, err
	case StratCombo:
		splitAt := 1
		if sniOffset > 5 {
			splitAt = sniOffset - 5
		}
		records := splitTLSRecord(p, splitAt)
		if _, err := writeChunked(c.Conn, records, delay); err != nil {
			return 0, err
		}
		return len(p), nil
	default:
		return c.Conn.Write(p)
	}
}

func writeChunked(w io.Writer, chunks [][]byte, delay time.Duration) (int, error) {
	total := 0
	for i, ch := range chunks {
		if i > 0 && delay > 0 {
			time.Sleep(delay)
		}
		n, err := w.Write(ch)
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

// splitTLSRecord splits a single TLS Handshake record into two valid TLS records at payloadOffset.
func splitTLSRecord(rec []byte, payloadOffset int) [][]byte {
	if len(rec) < 6 || rec[0] != 0x16 {
		return [][]byte{rec}
	}
	recLen := int(binary.BigEndian.Uint16(rec[3:5]))
	if 5+recLen > len(rec) || payloadOffset <= 0 || payloadOffset >= recLen {
		return [][]byte{rec}
	}
	payload := rec[5 : 5+recLen]
	p1 := payload[:payloadOffset]
	p2 := payload[payloadOffset:]

	r1 := make([]byte, 5+len(p1))
	r1[0] = rec[0]
	r1[1] = rec[1]
	r1[2] = rec[2]
	binary.BigEndian.PutUint16(r1[3:5], uint16(len(p1)))
	copy(r1[5:], p1)

	r2 := make([]byte, 5+len(p2))
	r2[0] = rec[0]
	r2[1] = rec[1]
	r2[2] = rec[2]
	binary.BigEndian.PutUint16(r2[3:5], uint16(len(p2)))
	copy(r2[5:], p2)

	if 5+recLen < len(rec) {
		return [][]byte{r1, r2, rec[5+recLen:]}
	}
	return [][]byte{r1, r2}
}

// findSNIOffset locates the middle of the SNI hostname inside a TLS ClientHello record.
func findSNIOffset(rec []byte) int {
	// Look for extension 0x00 0x00 followed by length and host_name list (type 0x00)
	if len(rec) < 50 {
		return -1
	}
	hs := rec[5:]
	if hs[0] != 0x01 || len(hs) < 39 {
		return -1
	}
	pos := 39 + int(hs[38])
	if pos+2 > len(hs) {
		return -1
	}
	pos += 2 + int(binary.BigEndian.Uint16(hs[pos:pos+2]))
	if pos+1 > len(hs) {
		return -1
	}
	pos += 1 + int(hs[pos])
	if pos+2 > len(hs) {
		return -1
	}
	extEnd := pos + 2 + int(binary.BigEndian.Uint16(hs[pos:pos+2]))
	pos += 2
	for pos+4 <= extEnd && pos+4 <= len(hs) {
		extType := binary.BigEndian.Uint16(hs[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(hs[pos+2 : pos+4]))
		pos += 4
		if extType == 0x0000 && extLen > 5 && pos+extLen <= len(hs) {
			// Skip 2B list len + 1B name type + 2B name len
			nameLen := int(binary.BigEndian.Uint16(hs[pos+3 : pos+5]))
			return 5 + pos + 5 + nameLen/2
		}
		pos += extLen
	}
	return bytes.IndexByte(rec, '.')
}

func FormatStrategyList() string {
	return fmt.Sprintf("%s, %s, %s, %s, %s, %s",
		StratAuto, StratCombo, StratTLSRecSNI, StratSplitSNI, StratTLSRec1, StratSplit2)
}
