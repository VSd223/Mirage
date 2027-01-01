// MIRAGE v1 - High-Speed Adaptive Anti-DPI Proxy Core
// Copyright (c) 2026 VSd223 (https://github.com/VSd223/Mirage)
// Licensed under the MIT License. See LICENSE file for details.
package main

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/google/uuid"

	"mirage/core"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	switch os.Args[1] {
	case "server":
		fs := flag.NewFlagSet("server", flag.ExitOnError)
		cfgPath := fs.String("c", "server.json", "Path to server config JSON")
		_ = fs.Parse(os.Args[2:])
		runServer(*cfgPath)
	case "client":
		fs := flag.NewFlagSet("client", flag.ExitOnError)
		cfgPath := fs.String("c", "client.json", "Path to client config JSON")
		_ = fs.Parse(os.Args[2:])
		runClient(*cfgPath)
	case "keygen":
		runKeygen()
	case "init":
		fs := flag.NewFlagSet("init", flag.ExitOnError)
		serverIP := fs.String("ip", "YOUR_SERVER_IP", "Public IP or domain of your VPS")
		mirror := fs.String("mirror", "www.microsoft.com:443", "Mirror target host:port for active probe defense")
		sni := fs.String("sni", "www.microsoft.com", "TLS SNI")
		fp := fs.String("fp", "random", "uTLS fingerprint: chrome106, firefox, safari, ios, random")
		_ = fs.Parse(os.Args[2:])
		runInit(*serverIP, *mirror, *sni, *fp)
	case "panel":
		fs := flag.NewFlagSet("panel", flag.ExitOnError)
		listen := fs.String("listen", "127.0.0.1:20530", "Web constructor listen address")
		_ = fs.Parse(os.Args[2:])
		runPanel(*listen)
	case "import":
		fs := flag.NewFlagSet("import", flag.ExitOnError)
		link := fs.String("link", "", "mirage:// share link")
		out := fs.String("out", "client.custom.json", "Output client config path")
		_ = fs.Parse(os.Args[2:])
		cfg, err := core.DecodeShareLink(*link)
		if err != nil {
			log.Fatalf("import failed: %v", err)
		}
		b, _ := json.MarshalIndent(cfg, "", "  ")
		if err := os.WriteFile(*out, b, 0600); err != nil {
			log.Fatalf("write %s: %v", *out, err)
		}
		fmt.Printf("Imported config to %s\n", *out)
	case "direct":
		fs := flag.NewFlagSet("direct", flag.ExitOnError)
		listen := fs.String("listen", "127.0.0.1:10899", "Local SOCKS5/HTTP proxy address")
		strat := fs.String("strategy", "auto", "ByeDPI strategy: "+core.FormatStrategyList())
		delay := fs.Int("delay", 2, "TCP split delay in ms")
		_ = fs.Parse(os.Args[2:])
		runDirect(*listen, *strat, *delay)
	case "probe":
		fs := flag.NewFlagSet("probe", flag.ExitOnError)
		target := fs.String("target", "youtube.com:443", "Target host:port to test availability & ping")
		_ = fs.Parse(os.Args[2:])
		res := core.ProbeByeDPIStrategies(context.Background(), *target)
		core.PrintProbeReport(*target, res)
	default:
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Println("MIRAGE v1 - High-Speed Adaptive Anti-DPI Protocol (by VSd223)")
	fmt.Println("https://github.com/VSd223/Mirage")
	fmt.Println("Usage:")
	fmt.Println("  mirage keygen               Generate UUID, X25519 keys, ShortID, Polymorph PSK")
	fmt.Println("  mirage init [-ip VPS_IP]    Generate paired server.json and client.json")
	fmt.Println("  mirage panel [-listen addr] Launch 3x-ui-style Web Constructor UI")
	fmt.Println("  mirage direct [-strategy auto] Hostless ByeDPI-style local DPI bypass (no VPS needed)")
	fmt.Println("  mirage probe [-target host:443] Test ByeDPI strategy availability & ping")
	fmt.Println("  mirage import -link mirage://... [-out client.custom.json]")
	fmt.Println("  mirage server -c server.json")
	fmt.Println("  mirage client -c client.json")
}

func runServer(cfgPath string) {
	data, err := os.ReadFile(cfgPath)
	if err != nil {
		log.Fatalf("read config %s: %v", cfgPath, err)
	}
	var cfg core.ServerConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		log.Fatalf("parse config: %v", err)
	}
	srv, err := core.NewServer(cfg)
	if err != nil {
		log.Fatalf("init server: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := srv.Serve(ctx); err != nil {
		log.Fatalf("server error: %v", err)
	}
}

func runClient(cfgPath string) {
	data, err := os.ReadFile(cfgPath)
	if err != nil {
		log.Fatalf("read config %s: %v", cfgPath, err)
	}
	var cfg core.ClientConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		log.Fatalf("parse config: %v", err)
	}
	cli, err := core.NewClient(cfg)
	if err != nil {
		log.Fatalf("init client: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := cli.Serve(ctx); err != nil {
		log.Fatalf("client error: %v", err)
	}
}

func runDirect(listenAddr, strat string, delayMs int) {
	dp, err := core.NewDirectProxy(core.DirectConfig{
		ListenAddr: listenAddr,
		Strategy:   core.ByeDPIStrategy(strat),
		SplitDelay: delayMs,
	})
	if err != nil {
		log.Fatalf("init direct byedpi: %v", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := dp.Serve(ctx); err != nil {
		log.Fatalf("direct error: %v", err)
	}
}

func generateKeys() (id, privHex, pubHex, shortID, psk string) {
	id = uuid.New().String()
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		log.Fatalf("x25519 keygen: %v", err)
	}
	privHex = hex.EncodeToString(priv.Bytes())
	pubHex = hex.EncodeToString(priv.PublicKey().Bytes())

	var sid [8]byte
	_, _ = rand.Read(sid[:])
	shortID = hex.EncodeToString(sid[:])

	var pskBytes [16]byte
	_, _ = rand.Read(pskBytes[:])
	psk = hex.EncodeToString(pskBytes[:])
	return
}

func runKeygen() {
	id, priv, pub, sid, psk := generateKeys()
	fmt.Printf("UUID:          %s\n", id)
	fmt.Printf("PrivateKey:    %s\n", priv)
	fmt.Printf("PublicKey:     %s\n", pub)
	fmt.Printf("ShortID:       %s\n", sid)
	fmt.Printf("Polymorph PSK: %s\n", psk)
}

func runInit(serverIP, mirror, sni, fp string) {
	id, priv, pub, sid, psk := generateKeys()

	srvCfg := core.ServerConfig{
		UUID:        id,
		UDPListen:   ":443",
		PSK:         psk,
		BrutalMbps:  200,
		TCPListen:   ":443",
		PrivateKey:  priv,
		ShortIDs:    []string{sid},
		MirrorDest:  mirror,
		ServerNames: []string{sni},
		Padding:     true,
	}
	cliCfg := core.ClientConfig{
		ListenAddr:    "127.0.0.1:10808",
		UUID:          id,
		UDPServerAddr: serverIP + ":443",
		SNI:           sni,
		PSK:           psk,
		BrutalMbps:    200,
		UDPInsecure:   true,
		TCPServerAddr: serverIP + ":443",
		PublicKey:     pub,
		ShortID:       sid,
		Fingerprint:   fp,
		Padding:       true,
	}

	sBytes, _ := json.MarshalIndent(srvCfg, "", "  ")
	cBytes, _ := json.MarshalIndent(cliCfg, "", "  ")
	if err := os.WriteFile("server.json", sBytes, 0600); err != nil {
		log.Fatalf("write server.json: %v", err)
	}
	if err := os.WriteFile("client.json", cBytes, 0600); err != nil {
		log.Fatalf("write client.json: %v", err)
	}
	fmt.Println("Generated server.json and client.json for MIRAGE v1!")
}
