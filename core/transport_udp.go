package core

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
	"github.com/apernet/quic-go/quicvarint"
)

const (
	mirageFrameType http3.FrameType = 0x501
	mirageAuthPath                  = "/cdn-cgi/trace"
	mirageAuthHdr                   = "X-Mirage-Token"
)

type StreamHandler func(ctx context.Context, stream io.ReadWriteCloser)

type qStreamWrapper struct {
	*quic.Stream
}

func (q *qStreamWrapper) Close() error {
	q.CancelRead(0)
	return q.Stream.Close()
}

func (q *qStreamWrapper) CloseWrite() error {
	return q.Stream.Close()
}

type UDPServerConfig struct {
	ListenAddr   string
	ExtraListens []string // Additional UDP ports for server-side Port Hopping
	TLSConfig    *tls.Config
	AuthToken    string
	PSK          string
	BrutalBps    uint64
	Padding      bool
}

type UDPServer struct {
	cfg      UDPServerConfig
	pktConn  net.PacketConn
	tr       *quic.Transport
	listener *quic.EarlyListener
	handler  StreamHandler
}

func NewUDPServer(cfg UDPServerConfig, handler StreamHandler) (*UDPServer, error) {
	if cfg.TLSConfig == nil {
		return nil, errors.New("mirage udp: TLSConfig is required")
	}
	addrs := append([]string{cfg.ListenAddr}, cfg.ExtraListens...)
	var rawConns []net.PacketConn
	for _, a := range addrs {
		if a == "" {
			continue
		}
		udpAddr, err := net.ResolveUDPAddr("udp", a)
		if err != nil {
			for _, c := range rawConns {
				_ = c.Close()
			}
			return nil, err
		}
		rc, err := net.ListenUDP("udp", udpAddr)
		if err != nil {
			for _, c := range rawConns {
				_ = c.Close()
			}
			return nil, err
		}
		rawConns = append(rawConns, rc)
	}
	var pktConn net.PacketConn
	if len(rawConns) == 1 {
		pktConn = rawConns[0]
	} else {
		pktConn = NewMultiPacketConn(rawConns)
	}
	if cfg.PSK != "" {
		var err error
		pktConn, err = NewPolymorphConn(pktConn, []byte(cfg.PSK), "quic", nil, 0)
		if err != nil {
			_ = pktConn.Close()
			return nil, err
		}
	}

	tr := &quic.Transport{Conn: pktConn}
	qcfg := &quic.Config{
		MaxIdleTimeout:                 60 * time.Second,
		KeepAlivePeriod:                15 * time.Second,
		InitialStreamReceiveWindow:     8 * 1024 * 1024,
		MaxStreamReceiveWindow:         16 * 1024 * 1024,
		InitialConnectionReceiveWindow: 16 * 1024 * 1024,
		MaxConnectionReceiveWindow:     32 * 1024 * 1024,
		MaxIncomingStreams:             2048,
	}

	tlsCfg := cfg.TLSConfig.Clone()
	tlsCfg.NextProtos = []string{http3.NextProtoH3}

	ln, err := tr.ListenEarly(tlsCfg, qcfg)
	if err != nil {
		_ = tr.Close()
		_ = pktConn.Close()
		return nil, err
	}

	return &UDPServer{
		cfg:      cfg,
		pktConn:  pktConn,
		tr:       tr,
		listener: ln,
		handler:  handler,
	}, nil
}

func (s *UDPServer) Addr() net.Addr {
	return s.listener.Addr()
}

func (s *UDPServer) Serve(ctx context.Context) error {
	for {
		conn, err := s.listener.Accept(ctx)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, quic.ErrServerClosed) {
				return nil
			}
			continue
		}
		if s.cfg.BrutalBps > 0 {
			conn.SetCongestionControl(NewBrutalSender(s.cfg.BrutalBps))
		}
		go s.handleConn(ctx, conn)
	}
}

func (s *UDPServer) handleConn(ctx context.Context, conn *quic.Conn) {
	h := &h3Masquerade{
		cfg:     s.cfg,
		handler: s.handler,
		ctx:     ctx,
	}
	h3s := http3.Server{
		Handler:          h,
		StreamDispatcher: h.streamDispatcher,
	}
	_ = h3s.ServeQUICConn(conn)
	_ = conn.CloseWithError(0, "")
}

func (s *UDPServer) Close() error {
	return errors.Join(s.listener.Close(), s.pktConn.Close(), s.tr.Close())
}

type h3Masquerade struct {
	cfg     UDPServerConfig
	handler StreamHandler
	ctx     context.Context

	mu            sync.Mutex
	authenticated bool
}

func (h *h3Masquerade) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost && r.URL.Path == mirageAuthPath {
		if r.Header.Get(mirageAuthHdr) == h.cfg.AuthToken {
			h.mu.Lock()
			h.authenticated = true
			h.mu.Unlock()
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("fl=29f1\nh=cdn\nts=1\n"))
			return
		}
	}
	w.Header().Set("Server", "cloudflare")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusNotFound)
	_, _ = w.Write([]byte("<html><head><title>404 Not Found</title></head><body><center><h1>404 Not Found</h1></center><hr><center>cloudflare</center></body></html>"))
}

func (h *h3Masquerade) streamDispatcher(ft http3.FrameType, stream *quic.Stream, err error) (bool, error) {
	if err != nil {
		return false, nil
	}
	h.mu.Lock()
	auth := h.authenticated
	h.mu.Unlock()
	if !auth || ft != mirageFrameType {
		return false, nil
	}
	if _, err := quicvarint.Read(quicvarint.NewReader(stream)); err != nil {
		return false, err
	}
	var rw io.ReadWriteCloser = &qStreamWrapper{Stream: stream}
	if h.cfg.Padding {
		rw = NewPaddedConn(rw, DefaultMaxPaddedFrames)
	}
	go h.handler(h.ctx, rw)
	return true, nil
}

type UDPClientConfig struct {
	ServerAddr         string
	HopAddrs           []string // Optional extra UDP addresses for port hopping
	HopInterval        time.Duration
	ServerName         string
	InsecureSkipVerify bool
	AuthToken          string
	PSK                string
	Persona            string // "quic" (1-RTT mimic) or "voip" (RTP/SRTP Opus call mimic)
	BrutalBps          uint64
	Padding            bool
}

type UDPClient struct {
	cfg     UDPClientConfig
	mu      sync.Mutex
	conn    *quic.Conn
	tr      *quic.Transport
	pktConn net.PacketConn
}

func NewUDPClient(cfg UDPClientConfig) *UDPClient {
	return &UDPClient{cfg: cfg}
}

func (c *UDPClient) OpenStream(ctx context.Context) (io.ReadWriteCloser, error) {
	qc, err := c.getOrDial(ctx)
	if err != nil {
		return nil, err
	}
	stream, err := qc.OpenStreamSync(ctx)
	if err != nil {
		c.invalidate(qc)
		qc, err = c.getOrDial(ctx)
		if err != nil {
			return nil, err
		}
		stream, err = qc.OpenStreamSync(ctx)
		if err != nil {
			return nil, err
		}
	}

	frameBytes := quicvarint.Append(nil, uint64(mirageFrameType))
	if _, err := stream.Write(frameBytes); err != nil {
		stream.CancelWrite(0)
		return nil, err
	}

	var rw io.ReadWriteCloser = &qStreamWrapper{Stream: stream}
	if c.cfg.Padding {
		rw = NewPaddedConn(rw, DefaultMaxPaddedFrames)
	}
	return rw, nil
}

func (c *UDPClient) invalidate(old *quic.Conn) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn == old {
		_ = c.conn.CloseWithError(0, "")
		if c.tr != nil {
			_ = c.tr.Close()
		}
		if c.pktConn != nil {
			_ = c.pktConn.Close()
		}
		c.conn = nil
		c.tr = nil
		c.pktConn = nil
	}
}

func (c *UDPClient) getOrDial(ctx context.Context) (*quic.Conn, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.conn != nil {
		select {
		case <-c.conn.Context().Done():
		default:
			return c.conn, nil
		}
	}

	udpAddr, err := net.ResolveUDPAddr("udp", c.cfg.ServerAddr)
	if err != nil {
		return nil, err
	}
	var hopAddrs []net.Addr
	if len(c.cfg.HopAddrs) > 0 {
		hopAddrs = append(hopAddrs, udpAddr)
		for _, ha := range c.cfg.HopAddrs {
			if resolved, rErr := net.ResolveUDPAddr("udp", ha); rErr == nil {
				hopAddrs = append(hopAddrs, resolved)
			}
		}
	}

	rawConn, err := net.ListenUDP("udp", nil)
	if err != nil {
		return nil, err
	}
	var pktConn net.PacketConn = rawConn
	if c.cfg.PSK != "" {
		pktConn, err = NewPolymorphConn(rawConn, []byte(c.cfg.PSK), c.cfg.Persona, hopAddrs, c.cfg.HopInterval)
		if err != nil {
			_ = rawConn.Close()
			return nil, err
		}
	}

	tr := &quic.Transport{
		Conn:                  pktConn,
		ConnectionIDGenerator: quic.ZeroLengthConnectionIDGenerator{},
	}
	qcfg := &quic.Config{
		MaxIdleTimeout:                 60 * time.Second,
		KeepAlivePeriod:                15 * time.Second,
		InitialStreamReceiveWindow:     8 * 1024 * 1024,
		MaxStreamReceiveWindow:         16 * 1024 * 1024,
		InitialConnectionReceiveWindow: 16 * 1024 * 1024,
		MaxConnectionReceiveWindow:     32 * 1024 * 1024,
		ChromeParrot:                   true,
	}
	tlsCfg := &tls.Config{
		ServerName:         c.cfg.ServerName,
		InsecureSkipVerify: c.cfg.InsecureSkipVerify,
		NextProtos:         []string{http3.NextProtoH3},
	}

	var dialedConn *quic.Conn
	rt := &http3.Transport{
		TLSClientConfig: tlsCfg,
		QUICConfig:      qcfg,
		Dial: func(ctx context.Context, _ string, tCfg *tls.Config, qCfg *quic.Config) (*quic.Conn, error) {
			qc, err := tr.DialEarly(ctx, udpAddr, tCfg, qCfg)
			if err != nil {
				return nil, err
			}
			if c.cfg.BrutalBps > 0 {
				qc.SetCongestionControl(NewBrutalSender(c.cfg.BrutalBps))
			}
			dialedConn = qc
			return qc, nil
		},
	}

	req := &http.Request{
		Method: http.MethodPost,
		URL: &url.URL{
			Scheme: "https",
			Host:   c.cfg.ServerName,
			Path:   mirageAuthPath,
		},
		Header: http.Header{
			mirageAuthHdr: []string{c.cfg.AuthToken},
		},
	}
	resp, err := rt.RoundTrip(req)
	if err != nil {
		if dialedConn != nil {
			_ = dialedConn.CloseWithError(0, "")
		}
		_ = tr.Close()
		_ = pktConn.Close()
		return nil, fmt.Errorf("mirage udp auth failed: %w", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		if dialedConn != nil {
			_ = dialedConn.CloseWithError(0, "")
		}
		_ = tr.Close()
		_ = pktConn.Close()
		return nil, fmt.Errorf("mirage udp auth rejected: %d", resp.StatusCode)
	}

	c.conn = dialedConn
	c.tr = tr
	c.pktConn = pktConn
	return dialedConn, nil
}

func (c *UDPClient) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	var errs []error
	if c.conn != nil {
		errs = append(errs, c.conn.CloseWithError(0, ""))
		c.conn = nil
	}
	if c.pktConn != nil {
		errs = append(errs, c.pktConn.Close())
		c.pktConn = nil
	}
	if c.tr != nil {
		errs = append(errs, c.tr.Close())
		c.tr = nil
	}
	return errors.Join(errs...)
}
