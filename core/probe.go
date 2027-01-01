package core

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"sort"
	"time"
)

type ProbeResult struct {
	Strategy  ByeDPIStrategy `json:"strategy"`
	Target    string         `json:"target"`
	Success   bool           `json:"success"`
	PingMs    int64          `json:"ping_ms"`
	Error     string         `json:"error,omitempty"`
}

// ProbeByeDPIStrategies tests direct vs all ByeDPI strategies against target (e.g. "youtube.com:443")
// and returns results sorted by availability and lowest TLS handshake ping.
func ProbeByeDPIStrategies(ctx context.Context, target string) []ProbeResult {
	host, _, err := net.SplitHostPort(target)
	if err != nil {
		host = target
		target = net.JoinHostPort(target, "443")
	}

	strategies := append([]ByeDPIStrategy{StratDirect}, AllByeDPIStrategies...)
	results := make([]ProbeResult, 0, len(strategies))

	for _, strat := range strategies {
		start := time.Now()
		res := ProbeResult{
			Strategy: strat,
			Target:   target,
		}

		raw, dErr := dialWithStrategy(ctx, target, strat, 2)
		if dErr != nil {
			res.Error = dErr.Error()
			results = append(results, res)
			continue
		}

		tConn := tls.Client(raw, &tls.Config{
			ServerName:         host,
			InsecureSkipVerify: true,
		})
		_ = tConn.SetDeadline(time.Now().Add(4 * time.Second))
		if hErr := tConn.HandshakeContext(ctx); hErr != nil {
			res.Error = hErr.Error()
		} else {
			res.Success = true
			res.PingMs = time.Since(start).Milliseconds()
		}
		_ = tConn.Close()
		results = append(results, res)
	}

	sort.Slice(results, func(i, j int) bool {
		if results[i].Success != results[j].Success {
			return results[i].Success
		}
		return results[i].PingMs < results[j].PingMs
	})
	return results
}

func PrintProbeReport(target string, results []ProbeResult) {
	fmt.Printf("\n=== MIRAGE ByeDPI Availability & Ping Probe (%s) ===\n", target)
	for _, r := range results {
		if r.Success {
			fmt.Printf("  [OK]   %-12s | Ping: %4d ms\n", r.Strategy, r.PingMs)
		} else {
			fmt.Printf("  [FAIL] %-12s | %s\n", r.Strategy, r.Error)
		}
	}
}
