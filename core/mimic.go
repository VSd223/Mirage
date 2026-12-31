package core

import (
	"context"
	"crypto/rand"
	"io"
	"math/big"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
)

// SNIRoute binds a specific TLS SNI, HTTP Host, custom headers, query params, and GET/POST paths (#1, #2).
type SNIRoute struct {
	SNI        string            `json:"sni"`
	Host       string            `json:"host"`
	GetPaths   []string          `json:"get_paths"`
	PostPaths  []string          `json:"post_paths"`
	Query      string            `json:"query,omitempty"`       // Custom query params, e.g. "srv=tr-text&lang=en-ru"
	UserAgent  string            `json:"user_agent,omitempty"`  // Custom User-Agent override
	Headers    map[string]string `json:"headers,omitempty"`     // Arbitrary extra HTTP headers
	HarvestURL string            `json:"harvest_url,omitempty"` // #3: optional white site URL to harvest real asset paths
}

type routeState struct {
	route          SNIRoute
	failures       int
	unhealthyUntil time.Time
}

// RouteManager manages Multi-SNI rotation (#1), SNI+Path binding (#2),
// Dynamic Link Harvesting (#3), and Auto-SNI Health Probing/Quarantine (#12).
type RouteManager struct {
	mu     sync.RWMutex
	states []*routeState
}

func NewRouteManager(routes []SNIRoute) *RouteManager {
	states := make([]*routeState, 0, len(routes))
	for _, r := range routes {
		if len(r.GetPaths) == 0 {
			r.GetPaths = defaultGetPaths
		}
		if len(r.PostPaths) == 0 {
			r.PostPaths = defaultPostPaths
		}
		states = append(states, &routeState{route: r})
	}
	return &RouteManager{states: states}
}

// PickRoute selects a healthy SNIRoute at random (#1, #2, #12).
// If all routes are currently quarantined, it resets quarantine and picks any route.
func (rm *RouteManager) PickRoute() (SNIRoute, int) {
	rm.mu.RLock()
	now := time.Now()
	var healthy []int
	for i, st := range rm.states {
		if st.unhealthyUntil.IsZero() || now.After(st.unhealthyUntil) {
			healthy = append(healthy, i)
		}
	}
	rm.mu.RUnlock()

	if len(healthy) == 0 {
		rm.mu.Lock()
		for _, st := range rm.states {
			st.failures = 0
			st.unhealthyUntil = time.Time{}
		}
		for i := range rm.states {
			healthy = append(healthy, i)
		}
		rm.mu.Unlock()
	}

	idx := healthy[0]
	if len(healthy) > 1 {
		if n, err := rand.Int(rand.Reader, big.NewInt(int64(len(healthy)))); err == nil {
			idx = healthy[n.Int64()]
		}
	}

	rm.mu.RLock()
	r := rm.states[idx].route
	rm.mu.RUnlock()
	return r, idx
}

func (rm *RouteManager) MarkOK(idx int) {
	rm.mu.Lock()
	defer rm.mu.Unlock()
	if idx >= 0 && idx < len(rm.states) {
		rm.states[idx].failures = 0
		rm.states[idx].unhealthyUntil = time.Time{}
	}
}

// MarkFail increments failure count and quarantines the SNI route for 5 minutes after 2 failures (#12).
func (rm *RouteManager) MarkFail(idx int) {
	rm.mu.Lock()
	defer rm.mu.Unlock()
	if idx >= 0 && idx < len(rm.states) {
		rm.states[idx].failures++
		if rm.states[idx].failures >= 2 {
			rm.states[idx].unhealthyUntil = time.Now().Add(5 * time.Minute)
		}
	}
}

// AllAllowedPaths returns the union of all GET and POST paths across all configured routes.
func (rm *RouteManager) AllAllowedPaths() (getPaths, postPaths []string) {
	rm.mu.RLock()
	defer rm.mu.RUnlock()
	for _, st := range rm.states {
		getPaths = append(getPaths, st.route.GetPaths...)
		postPaths = append(postPaths, st.route.PostPaths...)
	}
	return
}

var assetHrefRe = regexp.MustCompile(`(?:src|href)="(/[a-zA-Z0-9_./-]{6,80}\.(?:js|css|json|png|woff2))"`)

// StartHarvester (#3) fetches real asset paths from white sites in the background
// and appends them as realistic path candidates (non-blocking, safe if offline).
func (rm *RouteManager) StartHarvester(ctx context.Context) {
	rm.mu.RLock()
	targets := make([]struct {
		idx int
		url string
	}, 0)
	for i, st := range rm.states {
		if st.route.HarvestURL != "" {
			targets = append(targets, struct {
				idx int
				url string
			}{i, st.route.HarvestURL})
		}
	}
	rm.mu.RUnlock()

	if len(targets) == 0 {
		return
	}

	go func() {
		client := &http.Client{Timeout: 4 * time.Second}
		for _, t := range targets {
			if ctx.Err() != nil {
				return
			}
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, t.url, nil)
			if err != nil {
				continue
			}
			req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/133.0.0.0")
			resp, err := client.Do(req)
			if err != nil {
				continue
			}
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 128*1024))
			_ = resp.Body.Close()

			matches := assetHrefRe.FindAllSubmatch(body, 6)
			if len(matches) == 0 {
				continue
			}
			rm.mu.Lock()
			if t.idx < len(rm.states) {
				for _, m := range matches {
					p := string(m[1])
					if !strings.Contains(p, "..") {
						rm.states[t.idx].route.GetPaths = append(rm.states[t.idx].route.GetPaths, p)
					}
				}
			}
			rm.mu.Unlock()
		}
	}()
}
