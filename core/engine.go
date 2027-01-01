package core

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
)

type ServerConfig struct {
	UUID            string   `json:"uuid"`
	UDPListen       string   `json:"udp_listen"`        // e.g. ":8443"
	UDPExtraListens []string `json:"udp_extra_listens"` // e.g. [":2053", ":2083", ":2087", ":2096"]
	PSK             string   `json:"psk"`               // Polymorph UDP key
	BrutalMbps      uint64   `json:"brutal_mbps"`
	TLSCert    string   `json:"tls_cert"`
	TLSKey     string   `json:"tls_key"`

	TCPListen     string   `json:"tcp_listen"` // e.g. ":443"
	PrivateKey    string   `json:"private_key"`
	ShortIDs      []string `json:"short_ids"`
	MirrorDest    string   `json:"mirror_dest"` // e.g. "www.microsoft.com:443"
	ServerNames   []string `json:"server_names"`

	HTTPListen    string   `json:"http_listen"` // SplitHTTP (GET+POST over HTTP/2+TLS), e.g. ":2083"
	HTTPGetPaths  []string `json:"http_get_paths,omitempty"`
	HTTPPostPaths []string `json:"http_post_paths,omitempty"`
	Padding       bool     `json:"padding"`
}

type Server struct {
	cfg         ServerConfig
	allowedUUID [16]byte
	udpServer   *UDPServer
	tcpServer   *TCPServer
	httpServer  *HTTPServer
}

func NewServer(cfg ServerConfig) (*Server, error) {
	parsedUUID, err := uuid.Parse(cfg.UUID)
	if err != nil {
		return nil, fmt.Errorf("invalid uuid: %w", err)
	}
	s := &Server{
		cfg:         cfg,
		allowedUUID: [16]byte(parsedUUID),
	}

	if cfg.UDPListen != "" {
		tlsCfg, err := loadOrGenerateTLS(cfg.TLSCert, cfg.TLSKey, cfg.MirrorDest, cfg.ServerNames)
		if err != nil {
			return nil, err
		}
		us, err := NewUDPServer(UDPServerConfig{
			ListenAddr:   cfg.UDPListen,
			ExtraListens: cfg.UDPExtraListens,
			TLSConfig:    tlsCfg,
			AuthToken:    cfg.UUID,
			PSK:          cfg.PSK,
			BrutalBps:    cfg.BrutalMbps * 125_000,
			Padding:      cfg.Padding,
		}, s.handleStream)
		if err != nil {
			return nil, err
		}
		s.udpServer = us
	}

	if cfg.TCPListen != "" {
		privBytes, err := hex.DecodeString(cfg.PrivateKey)
		if err != nil || len(privBytes) != 32 {
			return nil, errors.New("private_key must be 64 hex chars (32 bytes)")
		}
		shortIDs := make(map[[8]byte]struct{}, len(cfg.ShortIDs))
		for _, sidHex := range cfg.ShortIDs {
			b, err := hex.DecodeString(sidHex)
			if err != nil || len(b) > 8 {
				return nil, fmt.Errorf("invalid short_id %q", sidHex)
			}
			var sid [8]byte
			copy(sid[:], b)
			shortIDs[sid] = struct{}{}
		}
		if len(shortIDs) == 0 {
			shortIDs[[8]byte{}] = struct{}{}
		}
		ts, err := NewTCPServer(TCPServerConfig{
			ListenAddr:  cfg.TCPListen,
			PrivateKey:  privBytes,
			ShortIDs:    shortIDs,
			Dest:        cfg.MirrorDest,
			ServerNames: cfg.ServerNames,
			Padding:     cfg.Padding,
		}, s.handleStream)
		if err != nil {
			if s.udpServer != nil {
				_ = s.udpServer.Close()
			}
			return nil, err
		}
		s.tcpServer = ts
	}

	if cfg.HTTPListen != "" {
		tlsCfg, err := loadOrGenerateTLS(cfg.TLSCert, cfg.TLSKey, cfg.MirrorDest, cfg.ServerNames)
		if err != nil {
			return nil, err
		}
		hs, err := NewHTTPServer(HTTPServerConfig{
			ListenAddr: cfg.HTTPListen,
			TLSConfig:  tlsCfg,
			AuthSecret: s.allowedUUID[:],
			GetPaths:   cfg.HTTPGetPaths,
			PostPaths:  cfg.HTTPPostPaths,
			Padding:    cfg.Padding,
		}, s.handleStream)
		if err != nil {
			_ = s.Close()
			return nil, err
		}
		s.httpServer = hs
	}

	if s.udpServer == nil && s.tcpServer == nil && s.httpServer == nil {
		return nil, errors.New("at least one of udp_listen, tcp_listen, or http_listen must be set")
	}
	return s, nil
}

func (s *Server) HTTPAddr() net.Addr {
	if s.httpServer == nil {
		return nil
	}
	return s.httpServer.Addr()
}

func (s *Server) UDPAddr() net.Addr {
	if s.udpServer == nil {
		return nil
	}
	return s.udpServer.Addr()
}

func (s *Server) TCPAddr() net.Addr {
	if s.tcpServer == nil {
		return nil
	}
	return s.tcpServer.Addr()
}

func (s *Server) Serve(ctx context.Context) error {
	var wg sync.WaitGroup
	errCh := make(chan error, 2)

	if s.udpServer != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			log.Printf("[MirageServer] Phantom-UDP listening on %s (polymorph=%v, brutal=%dMbps)",
				s.udpServer.Addr(), s.cfg.PSK != "", s.cfg.BrutalMbps)
			if err := s.udpServer.Serve(ctx); err != nil {
				errCh <- err
			}
		}()
	}

	if s.tcpServer != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			log.Printf("[MirageServer] Mirror-TLS listening on %s (mirror=%s, replay_guard=on)",
				s.tcpServer.Addr(), s.cfg.MirrorDest)
			if err := s.tcpServer.Serve(ctx); err != nil {
				errCh <- err
			}
		}()
	}

	if s.httpServer != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			log.Printf("[MirageServer] SplitHTTP (GET/POST H2) listening on %s", s.httpServer.Addr())
			if err := s.httpServer.Serve(ctx); err != nil {
				errCh <- err
			}
		}()
	}

	<-ctx.Done()
	_ = s.Close()
	wg.Wait()
	close(errCh)
	for err := range errCh {
		if err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) Close() error {
	var errs []error
	if s.udpServer != nil {
		errs = append(errs, s.udpServer.Close())
	}
	if s.tcpServer != nil {
		errs = append(errs, s.tcpServer.Close())
	}
	if s.httpServer != nil {
		errs = append(errs, s.httpServer.Close())
	}
	return errors.Join(errs...)
}

func (s *Server) handleStream(ctx context.Context, stream io.ReadWriteCloser) {
	defer stream.Close()

	req, err := DecodeRequest(stream)
	if err != nil || req.UUID != s.allowedUUID {
		return
	}

	network := "tcp"
	if req.Command == CmdUDP {
		network = "udp"
	}

	targetConn, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, network, req.TargetAddr())
	if err != nil {
		return
	}
	defer targetConn.Close()
	if tc, ok := targetConn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}

	Relay(stream, targetConn)
}

type ClientConfig struct {
	Name          string `json:"name,omitempty"`
	TransportMode string `json:"transport_mode,omitempty"` // "auto", "udp", "http", "tcp"
	ListenAddr    string `json:"listen_addr"`              // e.g. "127.0.0.1:10808"
	UUID          string `json:"uuid"`

	UDPServerAddr string   `json:"udp_server_addr"`
	HopAddrs      []string `json:"hop_addrs,omitempty"`
	HopSeconds    int      `json:"hop_seconds,omitempty"`
	SNI           string   `json:"sni"`
	PSK           string   `json:"psk"`
	UDPPersona    string   `json:"udp_persona,omitempty"` // "quic" or "voip"
	BrutalMbps    uint64   `json:"brutal_mbps"`
	UDPInsecure   bool     `json:"udp_insecure"`

	TCPServerAddr string `json:"tcp_server_addr"`
	PublicKey     string `json:"public_key"`
	ShortID       string `json:"short_id"`
	Fingerprint   string `json:"fingerprint"` // "chrome", "firefox", "safari", "ios", "random"

	HTTPServerAddr  string     `json:"http_server_addr"`
	HTTPServerAddrs []string   `json:"http_server_addrs,omitempty"` // #38: IPv4 + IPv6 racing
	HTTPSNI         string     `json:"http_sni,omitempty"`
	HTTPHost        string     `json:"http_host,omitempty"`
	HTTPGetPaths    []string   `json:"http_get_paths,omitempty"`
	HTTPPostPaths   []string   `json:"http_post_paths,omitempty"`
	HTTPRoutes      []SNIRoute `json:"http_routes,omitempty"`    // #1, #2, #3, #12
	HTTPPreWarm     int        `json:"http_pre_warm,omitempty"`  // #26
	HTTPRotateEvery uint64     `json:"http_rotate_every,omitempty"`
	HTTPInsecure    bool       `json:"http_insecure"`

	RaceDelayMs    int               `json:"race_delay_ms,omitempty"`  // Happy Eyeballs race delay (default 150ms)
	PaddingFrames  int               `json:"padding_frames,omitempty"` // Padded frames count (default 6)
	Padding        bool              `json:"padding"`
	PaddingBytes   string            `json:"padding_bytes,omitempty"`    // e.g. "100-1000"
	Security       string            `json:"security,omitempty"`         // "reality", "tls", "none"
	ALPN           []string          `json:"alpn,omitempty"`             // e.g. ["h2", "http/1.1"]
	TLSMinVersion  string            `json:"tls_min_version,omitempty"`  // "1.2" or "1.3"
	TLSMaxVersion  string            `json:"tls_max_version,omitempty"`  // "1.2" or "1.3"
	Headers        map[string]string `json:"headers,omitempty"`          // Custom HTTP headers
	UDPIdleTimeout int               `json:"udp_idle_timeout,omitempty"` // UDP idle timeout in seconds
	UDPMask        string            `json:"udp_mask,omitempty"`         // "polymorph", "quic", "voip"
	DirectDPI      *DirectDPIConfig  `json:"direct_dpi,omitempty"`       // Serverless ByeDPI mode (no VPS IP needed)
}

type Client struct {
	cfg           ClientConfig
	userUUID      [16]byte
	listener      net.Listener
	udpClient     *UDPClient
	tcpClient     *TCPClient
	httpClient    *HTTPClient
	directDPI     *DirectDPIDialer
	bytesUp       atomic.Int64
	bytesDown     atomic.Int64
	activeConns   atomic.Int64
	lastTransport atomic.Value
}

// Stats returns live traffic and transport statistics for the client.
func (c *Client) Stats() (bytesUp, bytesDown, activeConns int64, lastTransport string) {
	t, _ := c.lastTransport.Load().(string)
	return c.bytesUp.Load(), c.bytesDown.Load(), c.activeConns.Load(), t
}

func NewClient(cfg ClientConfig) (*Client, error) {
	c := &Client{
		cfg: cfg,
	}
	if cfg.UUID != "" {
		parsedUUID, err := uuid.Parse(cfg.UUID)
		if err != nil {
			return nil, fmt.Errorf("invalid uuid: %w", err)
		}
		c.userUUID = [16]byte(parsedUUID)
	}
	if cfg.DirectDPI != nil && cfg.DirectDPI.Enabled {
		c.directDPI = NewDirectDPIDialer(*cfg.DirectDPI)
	}

	if cfg.UDPServerAddr != "" {
		hopEvery := time.Duration(cfg.HopSeconds) * time.Second
		c.udpClient = NewUDPClient(UDPClientConfig{
			ServerAddr:         cfg.UDPServerAddr,
			HopAddrs:           cfg.HopAddrs,
			HopInterval:        hopEvery,
			ServerName:         cfg.SNI,
			InsecureSkipVerify: cfg.UDPInsecure,
			AuthToken:          cfg.UUID,
			PSK:                cfg.PSK,
			Persona:            cfg.UDPPersona,
			BrutalBps:          cfg.BrutalMbps * 125_000,
			Padding:            cfg.Padding,
		})
	}

	if cfg.TCPServerAddr != "" {
		pubBytes, err := hex.DecodeString(cfg.PublicKey)
		if err != nil || len(pubBytes) != 32 {
			return nil, errors.New("public_key must be 64 hex chars (32 bytes)")
		}
		var sid [8]byte
		if cfg.ShortID != "" {
			b, err := hex.DecodeString(cfg.ShortID)
			if err != nil || len(b) > 8 {
				return nil, errors.New("invalid short_id")
			}
			copy(sid[:], b)
		}
		tc, err := NewTCPClient(TCPClientConfig{
			ServerAddr:  cfg.TCPServerAddr,
			ServerName:  cfg.SNI,
			PublicKey:   pubBytes,
			ShortID:     sid,
			Fingerprint: cfg.Fingerprint,
			Padding:     cfg.Padding,
		})
		if err != nil {
			return nil, err
		}
		c.tcpClient = tc
	}

	if cfg.HTTPServerAddr != "" || len(cfg.HTTPServerAddrs) > 0 {
		c.httpClient = NewHTTPClient(HTTPClientConfig{
			ServerAddr:  cfg.HTTPServerAddr,
			ServerAddrs: cfg.HTTPServerAddrs,
			ServerName:  cfg.HTTPSNI,
			HTTPHost:    cfg.HTTPHost,
			GetPaths:    cfg.HTTPGetPaths,
			PostPaths:   cfg.HTTPPostPaths,
			Routes:      cfg.HTTPRoutes,
			PreWarmPool:   cfg.HTTPPreWarm,
			RotateEvery:   cfg.HTTPRotateEvery,
			AuthSecret:    c.userUUID[:],
			Fingerprint:   cfg.Fingerprint,
			Insecure:      cfg.HTTPInsecure,
			PaddingFrames: cfg.PaddingFrames,
			Padding:       cfg.Padding,
		})
	}

	if c.udpClient == nil && c.tcpClient == nil && c.httpClient == nil && c.directDPI == nil {
		return nil, errors.New("at least one transport or direct_dpi must be configured")
	}

	hasRemote := c.udpClient != nil || c.tcpClient != nil || c.httpClient != nil
	if hasRemote && cfg.UUID == "" {
		return nil, errors.New("uuid is required when using remote server transports")
	}

	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return nil, err
	}
	c.listener = ln
	return c, nil
}

func (c *Client) Addr() net.Addr {
	return c.listener.Addr()
}

func (c *Client) Serve(ctx context.Context) error {
	if c.directDPI != nil && c.udpClient == nil && c.tcpClient == nil && c.httpClient == nil {
		log.Printf("[MirageClient] ByeDPI Direct Mode listening on %s (no VPS, strategies=%v)",
			c.listener.Addr(), c.directDPI.strategies)
	} else {
		log.Printf("[MirageClient] SOCKS5/HTTP proxy listening on %s (fp=%s, padding=%v, happy_eyeballs=300ms)",
			c.listener.Addr(), c.cfg.Fingerprint, c.cfg.Padding)
	}

	if c.httpClient != nil {
		c.httpClient.StartBackground(ctx)
	}

	go func() {
		<-ctx.Done()
		_ = c.Close()
	}()

	for {
		conn, err := c.listener.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			continue
		}
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
		}
		go c.handleLocalConn(ctx, conn)
	}
}

func (c *Client) Close() error {
	var errs []error
	if c.listener != nil {
		errs = append(errs, c.listener.Close())
	}
	if c.udpClient != nil {
		errs = append(errs, c.udpClient.Close())
	}
	if c.tcpClient != nil {
		errs = append(errs, c.tcpClient.Close())
	}
	if c.httpClient != nil {
		errs = append(errs, c.httpClient.Close())
	}
	return errors.Join(errs...)
}

// openStreamFast uses Happy Eyeballs racing (or explicit TransportMode): tries Phantom-UDP first, and if it
// doesn't establish within 300ms, races the fallback (SplitHTTP or Mirror-TLS) in parallel.
func (c *Client) openStreamFast(ctx context.Context) (io.ReadWriteCloser, error) {
	switch strings.ToLower(strings.TrimSpace(c.cfg.TransportMode)) {
	case "udp", "phantom-udp":
		if c.udpClient == nil {
			return nil, errors.New("udp transport is not configured")
		}
		st, err := c.udpClient.OpenStream(ctx)
		if err == nil {
			c.lastTransport.Store("Phantom-UDP")
		}
		return st, err
	case "http", "splithttp":
		if c.httpClient == nil {
			return nil, errors.New("http transport is not configured")
		}
		st, err := c.httpClient.OpenStream(ctx)
		if err == nil {
			c.lastTransport.Store("SplitHTTP")
		}
		return st, err
	case "tcp", "mirror-tls":
		if c.tcpClient == nil {
			return nil, errors.New("tcp transport is not configured")
		}
		st, err := c.tcpClient.OpenStream(ctx)
		if err == nil {
			c.lastTransport.Store("Mirror-TLS")
		}
		return st, err
	}

	fallbackOpen := func(fCtx context.Context) (io.ReadWriteCloser, string, error) {
		if c.httpClient != nil {
			st, err := c.httpClient.OpenStream(fCtx)
			return st, "SplitHTTP", err
		}
		if c.tcpClient != nil {
			st, err := c.tcpClient.OpenStream(fCtx)
			return st, "Mirror-TLS", err
		}
		return nil, "", errors.New("no fallback transport")
	}

	if c.udpClient != nil && c.tcpClient == nil && c.httpClient == nil {
		st, err := c.udpClient.OpenStream(ctx)
		if err == nil {
			c.lastTransport.Store("Phantom-UDP")
		}
		return st, err
	}
	if c.udpClient == nil {
		st, name, err := fallbackOpen(ctx)
		if err == nil {
			c.lastTransport.Store(name)
		}
		return st, err
	}

	type result struct {
		st   io.ReadWriteCloser
		name string
		err  error
	}
	resCh := make(chan result, 2)
	raceCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	go func() {
		st, err := c.udpClient.OpenStream(raceCtx)
		resCh <- result{st, "Phantom-UDP", err}
	}()

	raceMs := c.cfg.RaceDelayMs
	if raceMs <= 0 {
		raceMs = 150
	}
	timer := time.NewTimer(time.Duration(raceMs) * time.Millisecond)
	defer timer.Stop()

	fbStarted := false
	startFallback := func() {
		if fbStarted {
			return
		}
		fbStarted = true
		go func() {
			st, name, err := fallbackOpen(raceCtx)
			resCh <- result{st, name, err}
		}()
	}

	var firstErr error
	pending := 1
	for {
		select {
		case res := <-resCh:
			pending--
			if res.err == nil {
				c.lastTransport.Store(res.name)
				return res.st, nil
			}
			firstErr = res.err
			if !fbStarted {
				pending++
				startFallback()
				continue
			}
			if pending == 0 {
				return nil, firstErr
			}
		case <-timer.C:
			if !fbStarted {
				pending++
				startFallback()
			}
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

type countingConn struct {
	net.Conn
	up   *atomic.Int64
	down *atomic.Int64
}

func (cc *countingConn) Read(p []byte) (int, error) {
	n, err := cc.Conn.Read(p)
	if n > 0 {
		cc.up.Add(int64(n))
	}
	return n, err
}

func (cc *countingConn) Write(p []byte) (int, error) {
	n, err := cc.Conn.Write(p)
	if n > 0 {
		cc.down.Add(int64(n))
	}
	return n, err
}

func (c *Client) handleLocalConn(ctx context.Context, conn net.Conn) {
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

	// Serverless ByeDPI Direct Mode (no remote VPS)
	if c.directDPI != nil && c.udpClient == nil && c.tcpClient == nil && c.httpClient == nil {
		c.lastTransport.Store("byedpi-direct")
		c.activeConns.Add(1)
		defer c.activeConns.Add(-1)
		targetConn, err := c.directDPI.Dial(ctx, host, port)
		if err != nil {
			log.Printf("[MirageClient] direct dial %s:%d failed: %v", host, port, err)
			return
		}
		defer targetConn.Close()
		if err := respondOK(); err != nil {
			return
		}
		if br.Buffered() > 0 {
			buf := make([]byte, br.Buffered())
			if _, err := io.ReadFull(br, buf); err != nil {
				return
			}
			if _, err := targetConn.Write(buf); err != nil {
				return
			}
		}
		Relay(conn, targetConn)
		return
	}

	stream, err := c.openStreamFast(ctx)
	if err != nil {
		log.Printf("[MirageClient] openStream failed: %v", err)
		return
	}
	defer stream.Close()

	var flags byte
	if c.cfg.Padding {
		flags |= FlagPadding
	}
	wireReq := &Request{
		Version: ProtoVersion,
		UUID:    c.userUUID,
		Command: CmdTCP,
		Flags:   flags,
		Host:    host,
		Port:    port,
	}
	hdrBytes, err := wireReq.Encode()
	if err != nil {
		return
	}
	if _, err := stream.Write(hdrBytes); err != nil {
		return
	}
	if err := respondOK(); err != nil {
		return
	}

	if br.Buffered() > 0 {
		buf := make([]byte, br.Buffered())
		if _, err := io.ReadFull(br, buf); err != nil {
			return
		}
		if _, err := stream.Write(buf); err != nil {
			return
		}
	}

	c.activeConns.Add(1)
	defer c.activeConns.Add(-1)
	Relay(&countingConn{Conn: conn, up: &c.bytesUp, down: &c.bytesDown}, stream)
}

func handleSOCKS5Handshake(r *bufio.Reader, w io.Writer) (string, uint16, func() error, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return "", 0, nil, err
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(r, methods); err != nil {
		return "", 0, nil, err
	}
	if _, err := w.Write([]byte{0x05, 0x00}); err != nil {
		return "", 0, nil, err
	}

	var reqHdr [4]byte
	if _, err := io.ReadFull(r, reqHdr[:]); err != nil {
		return "", 0, nil, err
	}
	if reqHdr[1] != 0x01 {
		_, _ = w.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return "", 0, nil, errors.New("socks5: only CONNECT supported")
	}

	var host string
	switch reqHdr[3] {
	case 0x01:
		var ip [4]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", 0, nil, err
		}
		host = net.IP(ip[:]).String()
	case 0x03:
		var lenBuf [1]byte
		if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
			return "", 0, nil, err
		}
		dom := make([]byte, int(lenBuf[0]))
		if _, err := io.ReadFull(r, dom); err != nil {
			return "", 0, nil, err
		}
		host = string(dom)
	case 0x04:
		var ip [16]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", 0, nil, err
		}
		host = net.IP(ip[:]).String()
	default:
		return "", 0, nil, fmt.Errorf("socks5: unsupported atyp %d", reqHdr[3])
	}

	var portBuf [2]byte
	if _, err := io.ReadFull(r, portBuf[:]); err != nil {
		return "", 0, nil, err
	}
	port := binary.BigEndian.Uint16(portBuf[:])

	respondOK := func() error {
		_, err := w.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return err
	}
	return strings.TrimSpace(host), port, respondOK, nil
}

// EncodeShareLink encodes a ClientConfig into a portable mirage:// link.
func EncodeShareLink(cfg ClientConfig) (string, error) {
	b, err := json.Marshal(cfg)
	if err != nil {
		return "", err
	}
	return "mirage://" + base64.RawURLEncoding.EncodeToString(b), nil
}

// DecodeShareLink decodes a mirage:// link back into a ClientConfig.
func DecodeShareLink(link string) (*ClientConfig, error) {
	if !strings.HasPrefix(link, "mirage://") {
		return nil, errors.New("invalid mirage:// link")
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(link, "mirage://"))
	if err != nil {
		return nil, err
	}
	var cfg ClientConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func loadOrGenerateTLS(certFile, keyFile, mirrorDest string, serverNames []string) (*tls.Config, error) {
	if certFile != "" && keyFile != "" {
		cert, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return nil, err
		}
		return &tls.Config{Certificates: []tls.Certificate{cert}}, nil
	}

	cert, err := buildClonedOrEphemeralCert(mirrorDest, serverNames)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
	}, nil
}
