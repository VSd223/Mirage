package core

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"time"
)

const (
	ProtoVersion byte = 0x01

	CmdTCP byte = 0x01
	CmdUDP byte = 0x02

	AddrIPv4   byte = 0x01
	AddrDomain byte = 0x02
	AddrIPv6   byte = 0x03

	FlagPadding byte = 0x01
)

var (
	ErrInvalidVersion = errors.New("mirage: invalid protocol version")
	ErrInvalidCommand = errors.New("mirage: invalid command")
	ErrInvalidAddr    = errors.New("mirage: invalid address type")
)

// Request represents a MirageWire stream destination header.
// Layout: [1B Version][16B UUID][1B Cmd][1B Flags][1B AddrType][Addr][2B Port]
type Request struct {
	Version byte
	UUID    [16]byte
	Command byte
	Flags   byte
	Host    string
	Port    uint16
}

func (r *Request) TargetAddr() string {
	return net.JoinHostPort(r.Host, strconv.Itoa(int(r.Port)))
}

func (r *Request) Encode() ([]byte, error) {
	var addrBytes []byte
	var addrType byte

	if ip := net.ParseIP(r.Host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			addrType = AddrIPv4
			addrBytes = ip4
		} else {
			addrType = AddrIPv6
			addrBytes = ip.To16()
		}
	} else {
		if len(r.Host) == 0 || len(r.Host) > 255 {
			return nil, fmt.Errorf("%w: domain length %d", ErrInvalidAddr, len(r.Host))
		}
		addrType = AddrDomain
		addrBytes = make([]byte, 1+len(r.Host))
		addrBytes[0] = byte(len(r.Host))
		copy(addrBytes[1:], r.Host)
	}

	buf := make([]byte, 20+len(addrBytes)+2)
	buf[0] = ProtoVersion
	copy(buf[1:17], r.UUID[:])
	buf[17] = r.Command
	buf[18] = r.Flags
	buf[19] = addrType
	copy(buf[20:20+len(addrBytes)], addrBytes)
	binary.BigEndian.PutUint16(buf[20+len(addrBytes):], r.Port)
	return buf, nil
}

func DecodeRequest(r io.Reader) (*Request, error) {
	var hdr [20]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	if hdr[0] != ProtoVersion {
		return nil, fmt.Errorf("%w: %d", ErrInvalidVersion, hdr[0])
	}
	req := &Request{
		Version: hdr[0],
		Command: hdr[17],
		Flags:   hdr[18],
	}
	copy(req.UUID[:], hdr[1:17])

	if req.Command != CmdTCP && req.Command != CmdUDP {
		return nil, fmt.Errorf("%w: %d", ErrInvalidCommand, req.Command)
	}

	addrType := hdr[19]
	switch addrType {
	case AddrIPv4:
		var ip [4]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return nil, err
		}
		req.Host = net.IP(ip[:]).String()
	case AddrIPv6:
		var ip [16]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return nil, err
		}
		req.Host = net.IP(ip[:]).String()
	case AddrDomain:
		var lenBuf [1]byte
		if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
			return nil, err
		}
		dom := make([]byte, int(lenBuf[0]))
		if _, err := io.ReadFull(r, dom); err != nil {
			return nil, err
		}
		req.Host = string(dom)
	default:
		return nil, fmt.Errorf("%w: %d", ErrInvalidAddr, addrType)
	}

	var portBuf [2]byte
	if _, err := io.ReadFull(r, portBuf[:]); err != nil {
		return nil, err
	}
	req.Port = binary.BigEndian.Uint16(portBuf[:])
	return req, nil
}

// ReplayGuard prevents active replay attacks by tracking recently seen ClientRandoms
// within a sliding TTL window.
type ReplayGuard struct {
	mu      sync.Mutex
	seen    map[[32]byte]int64
	ttlSec  int64
	lastGC  int64
}

func NewReplayGuard(ttl time.Duration) *ReplayGuard {
	return &ReplayGuard{
		seen:   make(map[[32]byte]int64, 1024),
		ttlSec: int64(ttl.Seconds()),
		lastGC: time.Now().Unix(),
	}
}

// CheckAndMark returns true if token has NOT been seen within TTL, and records it.
func (g *ReplayGuard) CheckAndMark(token []byte) bool {
	if len(token) < 32 {
		return false
	}
	var key [32]byte
	copy(key[:], token[:32])

	now := time.Now().Unix()
	g.mu.Lock()
	defer g.mu.Unlock()

	if now-g.lastGC > 30 {
		for k, exp := range g.seen {
			if exp < now {
				delete(g.seen, k)
			}
		}
		g.lastGC = now
	}

	if exp, exists := g.seen[key]; exists && exp >= now {
		return false
	}
	g.seen[key] = now + g.ttlSec
	return true
}

var relayPool = sync.Pool{
	New: func() any {
		b := make([]byte, 64*1024)
		return &b
	},
}

// Relay copies data bidirectionally between a and b using pooled 64KB buffers.
func Relay(a, b io.ReadWriteCloser) {
	var wg sync.WaitGroup
	wg.Add(2)

	copyDir := func(dst io.WriteCloser, src io.Reader) {
		defer wg.Done()
		bufPtr := relayPool.Get().(*[]byte)
		defer relayPool.Put(bufPtr)
		_, _ = io.CopyBuffer(dst, src, *bufPtr)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = dst.Close()
		}
	}

	go copyDir(a, b)
	go copyDir(b, a)
	wg.Wait()
}
