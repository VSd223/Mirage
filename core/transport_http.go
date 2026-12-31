package core

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http2"
)

const (
	httpAuthHdr = "X-Mirage-Session"
	httpPadHdr  = "X-Padding"
)

var (
	defaultGetPaths = []string{
		"/api/v1/tr.json/translate",
		"/api/v1/tr.json/getLangs",
		"/web/tr/chunk",
	}
	defaultPostPaths = []string{
		"/api/v1/tr.json/detect",
		"/api/v1/tr.json/translate",
		"/api/v1/tr.json/submit",
	}
)

type HTTPServerConfig struct {
	ListenAddr string
	TLSConfig  *tls.Config
	AuthSecret []byte
	GetPaths   []string
	PostPaths  []string
	Padding    bool
}

type splitSession struct {
	upR   *io.PipeReader
	upW   *io.PipeWriter
	downR *io.PipeReader
	downW *io.PipeWriter

	startOnce sync.Once
	closeOnce sync.Once
	createdAt time.Time
}

func newSplitSession() *splitSession {
	upR, upW := io.Pipe()
	downR, downW := io.Pipe()
	return &splitSession{
		upR:       upR,
		upW:       upW,
		downR:     downR,
		downW:     downW,
		createdAt: time.Now(),
	}
}

func (s *splitSession) Read(p []byte) (int, error)  { return s.upR.Read(p) }
func (s *splitSession) Write(p []byte) (int, error) { return s.downW.Write(p) }
func (s *splitSession) CloseWrite() error           { return s.downW.Close() }
func (s *splitSession) Close() error {
	s.closeOnce.Do(func() {
		_ = s.upR.Close()
		_ = s.upW.Close()
		_ = s.downR.Close()
		_ = s.downW.Close()
	})
	return nil
}

// HTTPServer implements MIRAGE's SplitHTTP (GET+POST over HTTP/2 + TLS 1.3) with
// Cookie Jar support (#7) and Fake Error Responses (#52) against active probes.
type HTTPServer struct {
	cfg      HTTPServerConfig
	listener net.Listener
	srv      *http.Server
	handler  StreamHandler
	sessions sync.Map
	ctx      context.Context
}

func NewHTTPServer(cfg HTTPServerConfig, handler StreamHandler) (*HTTPServer, error) {
	if cfg.TLSConfig == nil {
		return nil, errors.New("mirage http: TLSConfig is required")
	}
	tlsCfg := cfg.TLSConfig.Clone()
	tlsCfg.NextProtos = []string{"h2", "http/1.1"}
	tlsCfg.MinVersion = tls.VersionTLS12

	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return nil, err
	}

	hs := &HTTPServer{
		cfg:      cfg,
		listener: ln,
		handler:  handler,
	}
	hs.srv = &http.Server{
		Handler:   hs,
		TLSConfig: tlsCfg,
	}
	_ = http2.ConfigureServer(hs.srv, &http2.Server{
		MaxConcurrentStreams: 1024,
	})
	return hs, nil
}

func (s *HTTPServer) Addr() net.Addr {
	return s.listener.Addr()
}

func (s *HTTPServer) Serve(ctx context.Context) error {
	s.ctx = ctx
	tlsLn := tls.NewListener(s.listener, s.srv.TLSConfig)
	err := s.srv.Serve(tlsLn)
	if errors.Is(err, http.ErrServerClosed) || errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}

func (s *HTTPServer) Close() error {
	return s.srv.Close()
}

func (s *HTTPServer) verifyToken(streamID, tokenHex string) bool {
	if len(streamID) < 16 || len(tokenHex) != 64 {
		return false
	}
	got, err := hex.DecodeString(tokenHex)
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, s.cfg.AuthSecret)
	mac.Write([]byte(streamID))
	return hmac.Equal(got, mac.Sum(nil))
}

func (s *HTTPServer) getOrCreateSession(streamID string) *splitSession {
	if v, ok := s.sessions.Load(streamID); ok {
		return v.(*splitSession)
	}
	sess := newSplitSession()
	actual, loaded := s.sessions.LoadOrStore(streamID, sess)
	if loaded {
		_ = sess.Close()
		return actual.(*splitSession)
	}
	sess.startOnce.Do(func() {
		go func() {
			defer s.sessions.Delete(streamID)
			var rw io.ReadWriteCloser = sess
			if s.cfg.Padding {
				rw = NewPaddedConn(sess, DefaultMaxPaddedFrames)
			}
			ctx := s.ctx
			if ctx == nil {
				ctx = context.Background()
			}
			s.handler(ctx, rw)
		}()
	})
	return sess
}

func (s *HTTPServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Cookie Jar Mimicry (#7): issue realistic session cookie if client doesn't have one
	if _, err := r.Cookie("_ym_uid"); err != nil {
		http.SetCookie(w, &http.Cookie{
			Name:     "_ym_uid",
			Value:    randomHexPad(16),
			Path:     "/",
			HttpOnly: true,
			Secure:   true,
			MaxAge:   86400,
		})
	}

	streamID := r.URL.Query().Get("id")
	if streamID == "" || !s.verifyToken(streamID, r.Header.Get(httpAuthHdr)) {
		serveFakeErrorResponse(w, r)
		return
	}

	sess := s.getOrCreateSession(streamID)

	if r.Method == http.MethodPost {
		_, _ = io.Copy(sess.upW, r.Body)
		_ = sess.upW.Close()
		w.Header().Set(httpPadHdr, randomHexPad(32))
		w.WriteHeader(http.StatusNoContent)
		return
	}

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store, no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set(httpPadHdr, randomHexPad(48))
	w.WriteHeader(http.StatusOK)

	flusher, canFlush := w.(http.Flusher)
	if canFlush {
		flusher.Flush()
	}

	buf := make([]byte, 32*1024)
	for {
		n, err := sess.downR.Read(buf)
		if n > 0 {
			if _, wErr := w.Write(buf[:n]); wErr != nil {
				_ = sess.Close()
				return
			}
			if canFlush {
				flusher.Flush()
			}
		}
		if err != nil {
			return
		}
	}
}

// serveFakeErrorResponse (#52) returns realistic Cloudflare/nginx 403/404/502 responses to probes.
func serveFakeErrorResponse(w http.ResponseWriter, r *http.Request) {
	if strings.Contains(r.URL.Path, "/api/") {
		w.Header().Set("Server", "nginx/1.26.2")
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"code":403,"message":"Invalid session token"}`))
		return
	}
	n, _ := rand.Int(rand.Reader, big.NewInt(3))
	switch n.Int64() {
	case 0:
		w.Header().Set("Server", "cloudflare")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("<html><head><title>403 Forbidden</title></head><body><center><h1>403 Forbidden</h1></center><hr><center>cloudflare</center></body></html>"))
	case 1:
		w.Header().Set("Server", "nginx/1.26.2")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte("<html><head><title>502 Bad Gateway</title></head><body><center><h1>502 Bad Gateway</h1></center><hr><center>nginx/1.26.2</center></body></html>"))
	default:
		w.Header().Set("Server", "nginx/1.26.2")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("<html><head><title>404 Not Found</title></head><body><center><h1>404 Not Found</h1></center><hr><center>nginx/1.26.2</center></body></html>"))
	}
}

type HTTPClientConfig struct {
	ServerAddr  string
	ServerAddrs []string // #38: IPv4 + IPv6 endpoints for dual-stack racing
	ServerName  string
	HTTPHost    string
	GetPaths    []string
	PostPaths   []string
	Routes      []SNIRoute // #1, #2, #3, #12
	RotateEvery uint64
	PreWarmPool int // #26: number of pre-warmed HTTP/2 connections
	AuthSecret  []byte
	Fingerprint string
	Insecure    bool
	PaddingFrames int // Custom padded frames count (0 = default 6)
	Padding       bool
}

type HTTPClient struct {
	cfg         HTTPClientConfig
	transport   *http2.Transport
	routes      *RouteManager
	streamCount atomic.Uint64

	cookieMu sync.RWMutex
	cookies  map[string][]*http.Cookie // #7: per-host cookie jar
}

func NewHTTPClient(cfg HTTPClientConfig) *HTTPClient {
	routes := cfg.Routes
	if len(routes) == 0 {
		routes = []SNIRoute{{
			SNI:       cfg.ServerName,
			Host:      cfg.HTTPHost,
			GetPaths:  cfg.GetPaths,
			PostPaths: cfg.PostPaths,
		}}
	}
	addrs := cfg.ServerAddrs
	if len(addrs) == 0 && cfg.ServerAddr != "" {
		addrs = []string{cfg.ServerAddr}
	}

	hc := &HTTPClient{
		cfg:     cfg,
		routes:  NewRouteManager(routes),
		cookies: make(map[string][]*http.Cookie),
	}
	hc.transport = &http2.Transport{
		AllowHTTP: false,
		DialTLSContext: func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
			rawConn, err := dialDualStackRace(ctx, addrs)
			if err != nil {
				return nil, err
			}
			if tc, ok := rawConn.(*net.TCPConn); ok {
				_ = tc.SetNoDelay(true)
			}
			// Extract SNI from authority if route encoded it, else cfg.ServerName
			sni := cfg.ServerName
			if host, _, splitErr := net.SplitHostPort(addr); splitErr == nil && host != "" && net.ParseIP(host) == nil {
				if host != "default.sni" {
					sni = host
				} else {
					sni = ""
				}
			}
			utlsCfg := &utls.Config{
				ServerName:         sni,
				InsecureSkipVerify: cfg.Insecure,
			}
			uConn := utls.UClient(rawConn, utlsCfg, pickFingerprint(cfg.Fingerprint))
			if err := uConn.HandshakeContext(ctx); err != nil {
				_ = rawConn.Close()
				return nil, err
			}
			return uConn, nil
		},
	}
	return hc
}

// StartBackground initializes #3 Dynamic Link Harvester and #26 Pre-Warmed Connection Pool.
func (c *HTTPClient) StartBackground(ctx context.Context) {
	c.routes.StartHarvester(ctx)
	if c.cfg.PreWarmPool > 0 {
		go c.preWarm(ctx, c.cfg.PreWarmPool)
	}
}

func (c *HTTPClient) preWarm(ctx context.Context, count int) {
	for i := 0; i < count; i++ {
		if ctx.Err() != nil {
			return
		}
		route, _ := c.routes.PickRoute()
		sniAuth := route.SNI
		if sniAuth == "" {
			sniAuth = "default.sni"
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodHead,
			fmt.Sprintf("https://%s:443/warmup", sniAuth), nil)
		if err != nil {
			continue
		}
		resp, err := c.transport.RoundTrip(req)
		if err == nil && resp != nil {
			c.saveCookies(route.Host, resp.Cookies())
			_ = resp.Body.Close()
		}
	}
}

// dialDualStackRace (#38) races IPv4 and IPv6 server addresses in parallel (200ms stagger).
func dialDualStackRace(ctx context.Context, addrs []string) (net.Conn, error) {
	if len(addrs) == 1 {
		return (&net.Dialer{Timeout: 8 * time.Second}).DialContext(ctx, "tcp", addrs[0])
	}
	type dialRes struct {
		conn net.Conn
		err  error
	}
	resCh := make(chan dialRes, len(addrs))
	raceCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	for i, a := range addrs {
		go func(idx int, target string) {
			if idx > 0 {
				t := time.NewTimer(time.Duration(idx) * 200 * time.Millisecond)
				defer t.Stop()
				select {
				case <-t.C:
				case <-raceCtx.Done():
					resCh <- dialRes{nil, raceCtx.Err()}
					return
				}
			}
			conn, err := (&net.Dialer{Timeout: 8 * time.Second}).DialContext(raceCtx, "tcp", target)
			resCh <- dialRes{conn, err}
		}(i, a)
	}

	var lastErr error
	for i := 0; i < len(addrs); i++ {
		res := <-resCh
		if res.err == nil && res.conn != nil {
			return res.conn, nil
		}
		lastErr = res.err
	}
	return nil, lastErr
}

func (c *HTTPClient) saveCookies(host string, cookies []*http.Cookie) {
	if host == "" || len(cookies) == 0 {
		return
	}
	c.cookieMu.Lock()
	c.cookies[host] = cookies
	c.cookieMu.Unlock()
}

func (c *HTTPClient) attachCookies(host string, req *http.Request) {
	if host == "" {
		return
	}
	c.cookieMu.RLock()
	cookies := c.cookies[host]
	c.cookieMu.RUnlock()
	for _, ck := range cookies {
		req.AddCookie(ck)
	}
}

func pickRandomPath(paths []string) string {
	if len(paths) == 1 {
		return paths[0]
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(len(paths))))
	if err != nil {
		return paths[0]
	}
	return paths[n.Int64()]
}

func (c *HTTPClient) OpenStream(ctx context.Context) (io.ReadWriteCloser, error) {
	if c.cfg.RotateEvery > 0 {
		n := c.streamCount.Add(1)
		if n%c.cfg.RotateEvery == 0 {
			c.transport.CloseIdleConnections()
		}
	}

	var idBytes [16]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		return nil, err
	}
	streamID := hex.EncodeToString(idBytes[:])
	mac := hmac.New(sha256.New, c.cfg.AuthSecret)
	mac.Write([]byte(streamID))
	token := hex.EncodeToString(mac.Sum(nil))

	route, routeIdx := c.routes.PickRoute()

	reqHost := route.Host
	if reqHost == "" {
		reqHost = c.cfg.ServerAddr
	}
	origin := "https://" + strings.Split(reqHost, ":")[0]

	sniAuthority := route.SNI
	if sniAuthority == "" {
		sniAuthority = "default.sni"
	}

	getPath := pickRandomPath(route.GetPaths)
	postPath := pickRandomPath(route.PostPaths)

	queryStr := route.Query
	if queryStr == "" {
		queryStr = "srv=tr-text&lang=en-ru"
	}
	ua := route.UserAgent
	if ua == "" {
		ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36"
	}

	getURL := fmt.Sprintf("https://%s:443%s?id=%s&%s", sniAuthority, getPath, streamID, queryStr)
	getReq, err := http.NewRequestWithContext(context.WithoutCancel(ctx), http.MethodGet, getURL, nil)
	if err != nil {
		return nil, err
	}
	getReq.Host = reqHost
	getReq.Header.Set("User-Agent", ua)
	getReq.Header.Set("Origin", origin)
	getReq.Header.Set("Referer", origin+"/")
	getReq.Header.Set("Accept-Language", "ru-RU,ru;q=0.9,en-US;q=0.8")
	for k, v := range route.Headers {
		getReq.Header.Set(k, v)
	}
	getReq.Header.Set(httpAuthHdr, token)
	getReq.Header.Set(httpPadHdr, randomHexPad(48))
	c.attachCookies(reqHost, getReq)

	getResp, err := c.transport.RoundTrip(getReq)
	if err != nil {
		c.routes.MarkFail(routeIdx)
		return nil, fmt.Errorf("mirage http GET: %w", err)
	}
	c.saveCookies(reqHost, getResp.Cookies())
	if getResp.StatusCode != http.StatusOK {
		_ = getResp.Body.Close()
		c.routes.MarkFail(routeIdx)
		return nil, fmt.Errorf("mirage http GET rejected: %d", getResp.StatusCode)
	}
	c.routes.MarkOK(routeIdx)

	upR, upW := io.Pipe()
	postURL := fmt.Sprintf("https://%s:443%s?id=%s&%s", sniAuthority, postPath, streamID, queryStr)
	postReq, err := http.NewRequest(http.MethodPost, postURL, upR)
	if err != nil {
		_ = getResp.Body.Close()
		_ = upR.Close()
		_ = upW.Close()
		return nil, err
	}
	postReq.Host = reqHost
	postReq.Header.Set("User-Agent", ua)
	postReq.Header.Set("Origin", origin)
	postReq.Header.Set("Referer", origin+"/")
	postReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for k, v := range route.Headers {
		postReq.Header.Set(k, v)
	}
	postReq.Header.Set(httpAuthHdr, token)
	postReq.Header.Set(httpPadHdr, randomHexPad(32))
	c.attachCookies(reqHost, postReq)

	go func() {
		resp, err := c.transport.RoundTrip(postReq)
		if err == nil && resp != nil {
			c.saveCookies(reqHost, resp.Cookies())
			_ = resp.Body.Close()
		}
		_ = upR.Close()
	}()

	var rw io.ReadWriteCloser = &splitClientStream{
		downBody: getResp.Body,
		upWriter: upW,
	}
	if c.cfg.Padding {
		frames := c.cfg.PaddingFrames
		if frames <= 0 {
			frames = DefaultMaxPaddedFrames
		}
		rw = NewPaddedConn(rw, frames)
	}
	return rw, nil
}

func (c *HTTPClient) Close() error {
	c.transport.CloseIdleConnections()
	return nil
}

type splitClientStream struct {
	downBody io.ReadCloser
	upWriter *io.PipeWriter
}

func (s *splitClientStream) Read(p []byte) (int, error)  { return s.downBody.Read(p) }
func (s *splitClientStream) Write(p []byte) (int, error) { return s.upWriter.Write(p) }
func (s *splitClientStream) CloseWrite() error           { return s.upWriter.Close() }
func (s *splitClientStream) Close() error {
	return errors.Join(s.downBody.Close(), s.upWriter.Close())
}

func randomHexPad(maxBytes int) string {
	b := make([]byte, maxBytes/2+8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
