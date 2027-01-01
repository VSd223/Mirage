package core

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"io"
	"net"
	"testing"
	"time"

	"github.com/google/uuid"
	"golang.org/x/net/proxy"
)

func TestPolymorphJitterRoundTrip(t *testing.T) {
	pc1, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc1.Close()

	pc2, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc2.Close()

	psk := []byte("mirage-polymorph-key-2026")
	p1, err := NewPolymorphConn(pc1, psk, "quic", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	p2, err := NewPolymorphConn(pc2, psk, "quic", nil, 0)
	if err != nil {
		t.Fatal(err)
	}

	payload := bytes.Repeat([]byte("MIRAGE_QUIC_PACKET_"), 60)
	if _, err := p1.WriteTo(payload, pc2.LocalAddr()); err != nil {
		t.Fatal(err)
	}

	buf := make([]byte, 2048)
	n, _, err := p2.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf[:n], payload) {
		t.Fatalf("payload mismatch: got %d bytes, want %d", n, len(payload))
	}
}

func TestReplayGuard(t *testing.T) {
	rg := NewReplayGuard(1 * time.Minute)
	var tok [32]byte
	_, _ = rand.Read(tok[:])

	if !rg.CheckAndMark(tok[:]) {
		t.Fatal("first check should succeed")
	}
	if rg.CheckAndMark(tok[:]) {
		t.Fatal("replay should be rejected")
	}
}

func TestPaddedConnRoundTrip(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	p1 := NewPaddedConn(c1, 4)
	p2 := NewPaddedConn(c2, 4)

	want := bytes.Repeat([]byte("MIRAGE_FAST_STREAM_"), 4096)
	go func() {
		_, _ = p1.Write(want[:128])
		_, _ = p1.Write(want[128:512])
		_, _ = p1.Write(want[512:2048])
		_, _ = p1.Write(want[2048:4096])
		_, _ = p1.Write(want[4096:])
		_ = p1.Close()
	}()

	got, err := io.ReadAll(p2)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("got %d bytes, want %d", len(got), len(want))
	}
}

func TestRouteManagerQuarantineAndSelection(t *testing.T) {
	rm := NewRouteManager([]SNIRoute{
		{SNI: "", Host: "translate.yandex.ru", GetPaths: []string{"/api/v1/tr.json/translate"}},
		{SNI: "", Host: "strm.yandex.ru", GetPaths: []string{"/media/hls/seg_1080p.m4s"}},
	})
	// Quarantine route 0 after 2 failures
	rm.MarkFail(0)
	rm.MarkFail(0)
	for i := 0; i < 10; i++ {
		r, idx := rm.PickRoute()
		if idx != 1 || r.Host != "strm.yandex.ru" {
			t.Fatalf("expected quarantined route 0 to be skipped, got idx=%d host=%s", idx, r.Host)
		}
	}
	// Mark route 0 healthy again
	rm.MarkOK(0)
	seen0 := false
	for i := 0; i < 20; i++ {
		_, idx := rm.PickRoute()
		if idx == 0 {
			seen0 = true
			break
		}
	}
	if !seen0 {
		t.Fatal("expected route 0 to be selectable again after MarkOK")
	}
}

func TestDirectByeDPITLSRecordSplitAndAuto(t *testing.T) {
	cert, err := buildClonedOrEphemeralCert("", []string{"youtube.com"})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	for _, strat := range []ByeDPIStrategy{StratTLSRecSNI, StratCombo, StratAuto} {
		t.Run(string(strat), func(t *testing.T) {
			dp, err := NewDirectProxy(DirectConfig{
				ListenAddr: "127.0.0.1:0",
				Strategy:   strat,
				SplitDelay: 1,
			})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			go func() { _ = dp.Serve(ctx) }()
			defer dp.Close()

			dialer, err := proxy.SOCKS5("tcp", dp.Addr().String(), nil, proxy.Direct)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := dialer.Dial("tcp", ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			tc := tls.Client(raw, &tls.Config{ServerName: "youtube.com", InsecureSkipVerify: true})
			defer tc.Close()
			if err := tc.Handshake(); err != nil {
				t.Fatalf("TLS handshake via %s failed: %v", strat, err)
			}
			msg := []byte("HELLO_BYEDPI_DIRECT")
			if _, err := tc.Write(msg); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, len(msg))
			if _, err := io.ReadFull(tc, buf); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(buf, msg) {
				t.Fatalf("echo mismatch")
			}
		})
	}
}

func startEchoTarget(t *testing.T) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func TestMirageEndToEnd(t *testing.T) {
	echoAddr, stopEcho := startEchoTarget(t)
	defer stopEcho()

	id := uuid.New().String()
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	privHex := hex.EncodeToString(priv.Bytes())
	pubHex := hex.EncodeToString(priv.PublicKey().Bytes())
	sidHex := "1122334455667788"
	psk := "mirage-super-psk-999"

	srv, err := NewServer(ServerConfig{
		UUID:        id,
		UDPListen:   "127.0.0.1:0",
		PSK:         psk,
		BrutalMbps:  200,
		TCPListen:   "127.0.0.1:0",
		PrivateKey:  privHex,
		ShortIDs:    []string{sidHex},
		MirrorDest:  echoAddr,
		ServerNames: []string{"cdn.mirage.local"},
		HTTPListen:  "127.0.0.1:0",
		Padding:     true,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Serve(ctx) }()
	defer srv.Close()

	t.Run("PhantomUDP_Brutal_Polymorph", func(t *testing.T) {
		cli, err := NewClient(ClientConfig{
			ListenAddr:    "127.0.0.1:0",
			UUID:          id,
			UDPServerAddr: srv.UDPAddr().String(),
			SNI:           "cdn.mirage.local",
			PSK:           psk,
			UDPPersona:    "quic",
			BrutalMbps:    200,
			UDPInsecure:   true,
			Padding:       true,
		})
		if err != nil {
			t.Fatal(err)
		}
		go func() { _ = cli.Serve(ctx) }()
		defer cli.Close()
		assertSOCKS5Echo(t, cli.Addr().String(), echoAddr)
	})

	t.Run("VoIP_RTP_Call_Persona", func(t *testing.T) {
		cli, err := NewClient(ClientConfig{
			ListenAddr:    "127.0.0.1:0",
			UUID:          id,
			UDPServerAddr: srv.UDPAddr().String(),
			SNI:           "cdn.mirage.local",
			PSK:           psk,
			UDPPersona:    "voip",
			BrutalMbps:    100,
			UDPInsecure:   true,
			Padding:       true,
		})
		if err != nil {
			t.Fatal(err)
		}
		go func() { _ = cli.Serve(ctx) }()
		defer cli.Close()
		assertSOCKS5Echo(t, cli.Addr().String(), echoAddr)
	})

	t.Run("MirrorTLS_RandomFingerprint", func(t *testing.T) {
		cli, err := NewClient(ClientConfig{
			ListenAddr:    "127.0.0.1:0",
			UUID:          id,
			TCPServerAddr: srv.TCPAddr().String(),
			SNI:           "cdn.mirage.local",
			PublicKey:     pubHex,
			ShortID:       sidHex,
			Fingerprint:   "random",
			Padding:       true,
		})
		if err != nil {
			t.Fatal(err)
		}
		go func() { _ = cli.Serve(ctx) }()
		defer cli.Close()
		assertSOCKS5Echo(t, cli.Addr().String(), echoAddr)
	})

	t.Run("SplitHTTP_GET_POST_H2", func(t *testing.T) {
		cli, err := NewClient(ClientConfig{
			ListenAddr:     "127.0.0.1:0",
			UUID:           id,
			HTTPServerAddr: srv.HTTPAddr().String(),
			SNI:            "cdn.mirage.local",
			Fingerprint:    "chrome",
			HTTPInsecure:   true,
			Padding:        true,
		})
		if err != nil {
			t.Fatal(err)
		}
		go func() { _ = cli.Serve(ctx) }()
		defer cli.Close()
		assertSOCKS5Echo(t, cli.Addr().String(), echoAddr)
	})

	t.Run("HappyEyeballs_300ms_Racing", func(t *testing.T) {
		cli, err := NewClient(ClientConfig{
			ListenAddr:    "127.0.0.1:0",
			UUID:          id,
			UDPServerAddr: "127.0.0.1:1", // simulated blocked UDP
			SNI:           "cdn.mirage.local",
			PSK:           psk,
			UDPInsecure:   true,
			TCPServerAddr: srv.TCPAddr().String(),
			PublicKey:     pubHex,
			ShortID:       sidHex,
			Fingerprint:   "chrome",
			Padding:       true,
		})
		if err != nil {
			t.Fatal(err)
		}
		go func() { _ = cli.Serve(ctx) }()
		defer cli.Close()

		start := time.Now()
		assertSOCKS5Echo(t, cli.Addr().String(), echoAddr)
		elapsed := time.Since(start)
		if elapsed > 2*time.Second {
			t.Fatalf("Happy Eyeballs racing took too long: %v", elapsed)
		}
	})
}

func assertSOCKS5Echo(t *testing.T, socksAddr, targetAddr string) {
	t.Helper()
	dialer, err := proxy.SOCKS5("tcp", socksAddr, nil, proxy.Direct)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := dialer.Dial("tcp", targetAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	payload := bytes.Repeat([]byte("MIRAGE_E2E_DATA_"), 1024)
	go func() { _, _ = conn.Write(payload) }()

	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("echo mismatch")
	}
}
