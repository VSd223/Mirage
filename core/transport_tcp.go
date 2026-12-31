package core

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/hashicorp/yamux"
	utls "github.com/refraction-networking/utls"
)

type TCPServerConfig struct {
	ListenAddr  string
	PrivateKey  []byte
	ShortIDs    map[[8]byte]struct{}
	Dest        string
	ServerNames []string
	Padding     bool
}

type TCPServer struct {
	cfg         TCPServerConfig
	privKey     *ecdh.PrivateKey
	tlsCert     tls.Certificate
	replayGuard *ReplayGuard
	listener    net.Listener
	handler     StreamHandler
}

func NewTCPServer(cfg TCPServerConfig, handler StreamHandler) (*TCPServer, error) {
	if len(cfg.PrivateKey) != 32 {
		return nil, fmt.Errorf("mirage tcp: private key must be 32 bytes")
	}
	privKey, err := ecdh.X25519().NewPrivateKey(cfg.PrivateKey)
	if err != nil {
		return nil, err
	}
	if cfg.Dest == "" {
		cfg.Dest = "www.microsoft.com:443"
	}

	// Clone real certificate metadata (Subject, Issuer, SANs, Validity) from mirror_dest
	// so even certificate fields match the target site (3x-ui / REALITY style).
	tlsCert, err := buildClonedOrEphemeralCert(cfg.Dest, cfg.ServerNames)
	if err != nil {
		return nil, err
	}

	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return nil, err
	}
	return &TCPServer{
		cfg:         cfg,
		privKey:     privKey,
		tlsCert:     tlsCert,
		replayGuard: NewReplayGuard(3 * time.Minute),
		listener:    ln,
		handler:     handler,
	}, nil
}

func buildClonedOrEphemeralCert(dest string, serverNames []string) (tls.Certificate, error) {
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		NotBefore:    time.Now().Add(-24 * time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     serverNames,
	}

	// Best-effort fetch of real target site's cert metadata (3s timeout)
	if dest != "" && !strings.HasPrefix(dest, "127.0.0.1:") {
		d := &net.Dialer{Timeout: 3 * time.Second}
		if conn, dErr := tls.DialWithDialer(d, "tcp", dest, &tls.Config{InsecureSkipVerify: true}); dErr == nil {
			state := conn.ConnectionState()
			if len(state.PeerCertificates) > 0 {
				realCert := state.PeerCertificates[0]
				tmpl.Subject = realCert.Subject
				tmpl.Issuer = realCert.Issuer
				tmpl.NotBefore = realCert.NotBefore
				tmpl.NotAfter = realCert.NotAfter
				if len(realCert.DNSNames) > 0 {
					tmpl.DNSNames = realCert.DNSNames
				}
			}
			_ = conn.Close()
		}
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &ecKey.PublicKey, ecKey)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  ecKey,
	}, nil
}

func (s *TCPServer) Addr() net.Addr {
	return s.listener.Addr()
}

func (s *TCPServer) Serve(ctx context.Context) error {
	for {
		rawConn, err := s.listener.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			continue
		}
		if tc, ok := rawConn.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
		}
		go s.handleConn(ctx, rawConn)
	}
}

type prefixConn struct {
	net.Conn
	prefix []byte
	off    int
}

func (p *prefixConn) Read(b []byte) (int, error) {
	if p.off < len(p.prefix) {
		n := copy(b, p.prefix[p.off:])
		p.off += n
		return n, nil
	}
	return p.Conn.Read(b)
}

func (s *TCPServer) handleConn(ctx context.Context, rawConn net.Conn) {
	_ = rawConn.SetReadDeadline(time.Now().Add(10 * time.Second))
	peeked, ok := s.verifyClientHello(rawConn)
	_ = rawConn.SetReadDeadline(time.Time{})

	replay := &prefixConn{Conn: rawConn, prefix: peeked}
	if !ok {
		destConn, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", s.cfg.Dest)
		if err != nil {
			_ = rawConn.Close()
			return
		}
		Relay(replay, destConn)
		return
	}

	tlsCfg := &tls.Config{
		Certificates:           []tls.Certificate{s.tlsCert},
		MinVersion:             tls.VersionTLS13,
		NextProtos:             []string{"h2", "http/1.1"},
		SessionTicketsDisabled: true,
	}
	tConn := tls.Server(replay, tlsCfg)
	if err := tConn.HandshakeContext(ctx); err != nil {
		_ = tConn.Close()
		return
	}
	defer tConn.Close()

	ycfg := yamux.DefaultConfig()
	ycfg.EnableKeepAlive = true
	ycfg.KeepAliveInterval = 20 * time.Second
	session, err := yamux.Server(tConn, ycfg)
	if err != nil {
		return
	}
	defer session.Close()

	for {
		stream, err := session.AcceptStream()
		if err != nil {
			return
		}
		go func(st *yamux.Stream) {
			var rw io.ReadWriteCloser = st
			if s.cfg.Padding {
				rw = NewPaddedConn(st, DefaultMaxPaddedFrames)
			}
			s.handler(ctx, rw)
		}(stream)
	}
}

func (s *TCPServer) verifyClientHello(conn net.Conn) ([]byte, bool) {
	var recHdr [5]byte
	if _, err := io.ReadFull(conn, recHdr[:]); err != nil {
		return nil, false
	}
	if recHdr[0] != 0x16 {
		return recHdr[:], false
	}
	recLen := int(binary.BigEndian.Uint16(recHdr[3:5]))
	if recLen < 42 || recLen > 16384 {
		return recHdr[:], false
	}
	buf := make([]byte, 5+recLen)
	copy(buf[:5], recHdr[:])
	if _, err := io.ReadFull(conn, buf[5:]); err != nil {
		return buf, false
	}

	hs := buf[5:]
	if len(hs) < 39 || hs[0] != 0x01 {
		return buf, false
	}
	random := hs[6:38]
	sidLen := int(hs[38])
	if sidLen != 32 || len(hs) < 39+sidLen+2 {
		return buf, false
	}
	sid := hs[39 : 39+32]

	pos := 39 + sidLen
	csLen := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
	pos += 2 + csLen
	if pos >= len(hs) {
		return buf, false
	}
	compLen := int(hs[pos])
	pos += 1 + compLen
	if pos+2 > len(hs) {
		return buf, false
	}
	extTotalLen := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
	pos += 2
	if pos+extTotalLen > len(hs) {
		return buf, false
	}
	extEnd := pos + extTotalLen

	var peerX25519 []byte
	for pos+4 <= extEnd {
		extType := binary.BigEndian.Uint16(hs[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(hs[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > extEnd {
			break
		}
		if extType == 0x0033 && extLen >= 2 {
			ksLen := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
			ksPos := pos + 2
			ksEnd := ksPos + ksLen
			for ksPos+4 <= ksEnd && ksPos+4 <= pos+extLen {
				group := binary.BigEndian.Uint16(hs[ksPos : ksPos+2])
				kLen := int(binary.BigEndian.Uint16(hs[ksPos+2 : ksPos+4]))
				ksPos += 4
				if ksPos+kLen > ksEnd {
					break
				}
				if group == 29 && kLen == 32 {
					peerX25519 = hs[ksPos : ksPos+32]
					break
				}
				ksPos += kLen
			}
		}
		pos += extLen
	}
	if len(peerX25519) != 32 {
		return buf, false
	}

	peerPub, err := ecdh.X25519().NewPublicKey(peerX25519)
	if err != nil {
		return buf, false
	}
	shared, err := s.privKey.ECDH(peerPub)
	if err != nil {
		return buf, false
	}
	authKey, err := hkdf.Key(sha256.New, shared, random[:20], "MIRAGE_TLS_V1", 32)
	if err != nil {
		return buf, false
	}

	var shortID [8]byte
	copy(shortID[:], sid[4:12])
	if _, ok := s.cfg.ShortIDs[shortID]; !ok {
		return buf, false
	}

	mac := hmac.New(sha256.New, authKey)
	mac.Write(random)
	mac.Write(sid[:12])
	if !hmac.Equal(sid[12:32], mac.Sum(nil)[:20]) {
		return buf, false
	}
	if !s.replayGuard.CheckAndMark(random) {
		return buf, false
	}
	return buf, true
}

func (s *TCPServer) Close() error {
	return s.listener.Close()
}

type TCPClientConfig struct {
	ServerAddr  string
	ServerName  string
	PublicKey   []byte
	ShortID     [8]byte
	Fingerprint string // "chrome", "firefox", "safari", "ios", or "random"
	Padding     bool
}

type TCPClient struct {
	cfg     TCPClientConfig
	mu      sync.Mutex
	session *yamux.Session
}

func NewTCPClient(cfg TCPClientConfig) (*TCPClient, error) {
	if len(cfg.PublicKey) != 32 {
		return nil, fmt.Errorf("mirage tcp: public key must be 32 bytes")
	}
	return &TCPClient{cfg: cfg}, nil
}

func (c *TCPClient) OpenStream(ctx context.Context) (io.ReadWriteCloser, error) {
	sess, err := c.getOrDialSession(ctx)
	if err != nil {
		return nil, err
	}
	st, err := sess.OpenStream()
	if err != nil {
		c.invalidateSession(sess)
		sess, err = c.getOrDialSession(ctx)
		if err != nil {
			return nil, err
		}
		st, err = sess.OpenStream()
		if err != nil {
			return nil, err
		}
	}
	if c.cfg.Padding {
		return NewPaddedConn(st, DefaultMaxPaddedFrames), nil
	}
	return st, nil
}

func (c *TCPClient) invalidateSession(old *yamux.Session) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.session == old {
		_ = c.session.Close()
		c.session = nil
	}
}

func (c *TCPClient) getOrDialSession(ctx context.Context) (*yamux.Session, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.session != nil && !c.session.IsClosed() {
		return c.session, nil
	}

	rawConn, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", c.cfg.ServerAddr)
	if err != nil {
		return nil, err
	}
	if tc, ok := rawConn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}

	tConn, err := dialMirageUTLS(ctx, rawConn, c.cfg)
	if err != nil {
		_ = rawConn.Close()
		return nil, err
	}

	ycfg := yamux.DefaultConfig()
	ycfg.EnableKeepAlive = true
	ycfg.KeepAliveInterval = 20 * time.Second
	sess, err := yamux.Client(tConn, ycfg)
	if err != nil {
		_ = tConn.Close()
		return nil, err
	}
	c.session = sess
	return sess, nil
}

func (c *TCPClient) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.session != nil {
		err := c.session.Close()
		c.session = nil
		return err
	}
	return nil
}

func pickFingerprint(name string) utls.ClientHelloID {
	switch name {
	case "chrome106":
		return utls.HelloChrome_106_Shuffle
	case "firefox":
		return utls.HelloFirefox_Auto
	case "safari":
		return utls.HelloSafari_Auto
	case "ios":
		return utls.HelloIOS_Auto
	case "random":
		pool := []utls.ClientHelloID{
			utls.HelloChrome_106_Shuffle,
			utls.HelloFirefox_120,
			utls.HelloSafari_Auto,
			utls.HelloIOS_Auto,
		}
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(pool))))
		if err != nil {
			return utls.HelloChrome_106_Shuffle
		}
		return pool[n.Int64()]
	default:
		return utls.HelloChrome_106_Shuffle
	}
}

// splitHelloConn fragments the very first TLS ClientHello write into 3 micro-segments
// (5B record header + split SNI chunks) with 2ms pacing to evade single-packet DPI SNI matching.
type splitHelloConn struct {
	net.Conn
	didSplit bool
}

func (s *splitHelloConn) Write(p []byte) (int, error) {
	if s.didSplit || len(p) < 64 || p[0] != 0x16 {
		s.didSplit = true
		return s.Conn.Write(p)
	}
	s.didSplit = true
	c1 := 5
	c2 := 5 + (len(p)-5)/3
	if _, err := s.Conn.Write(p[:c1]); err != nil {
		return 0, err
	}
	time.Sleep(2 * time.Millisecond)
	if _, err := s.Conn.Write(p[c1:c2]); err != nil {
		return c1, err
	}
	time.Sleep(2 * time.Millisecond)
	n, err := s.Conn.Write(p[c2:])
	return c2 + n, err
}

func dialMirageUTLS(ctx context.Context, rawConn net.Conn, cfg TCPClientConfig) (net.Conn, error) {
	utlsCfg := &utls.Config{
		DynamicRecordSizingDisabled: true,
		ServerName:                  cfg.ServerName,
		InsecureSkipVerify:          true,
		SessionTicketsDisabled:      true,
	}

	uConn := utls.UClient(rawConn, utlsCfg, pickFingerprint(cfg.Fingerprint))
	if err := uConn.BuildHandshakeState(); err != nil {
		return nil, err
	}

	hello := uConn.HandshakeState.Hello
	pubKey, err := ecdh.X25519().NewPublicKey(cfg.PublicKey)
	if err != nil {
		return nil, err
	}

	ecdhe := uConn.HandshakeState.State13.KeyShareKeys.Ecdhe
	if ecdhe == nil {
		return nil, errors.New("mirage tcp: X25519 key share missing in fingerprint")
	}

	shared, err := ecdhe.ECDH(pubKey)
	if err != nil {
		return nil, err
	}
	authKey, err := hkdf.Key(sha256.New, shared, hello.Random[:20], "MIRAGE_TLS_V1", 32)
	if err != nil {
		return nil, err
	}

	sid := make([]byte, 32)
	binary.BigEndian.PutUint32(sid[:4], uint32(time.Now().Unix()))
	copy(sid[4:12], cfg.ShortID[:])
	mac := hmac.New(sha256.New, authKey)
	mac.Write(hello.Random)
	mac.Write(sid[:12])
	copy(sid[12:32], mac.Sum(nil)[:20])

	hello.SessionId = sid
	copy(hello.Raw[39:71], sid)

	if err := uConn.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	return uConn, nil
}
