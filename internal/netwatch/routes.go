package netwatch

import (
	"bufio"
	"context"
	"io"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/sator/sator-gate/internal/config"
)

// RouteTarget is an AI endpoint used by SATOR Gate to verify which egress IP
// or country the AI service itself observes.
// When CountryOnly is true, the probe uses a lightweight HEAD request and reads
// the country code from the X-Country HTTP response header (used for Google / Antigravity).
type RouteTarget struct {
	Service     string
	URL         string
	CountryOnly bool
}

// RouteCheck is one AI service route observation.
type RouteCheck struct {
	Service     string `json:"service"`
	IP          string `json:"ip"`
	Country     string `json:"country,omitempty"`
	CountryOnly bool   `json:"countryOnly,omitempty"`
	Error       bool   `json:"error,omitempty"`
}

var (
	targetClaude      = RouteTarget{Service: "Claude", URL: "https://claude.ai/cdn-cgi/trace"}
	targetChatGPT     = RouteTarget{Service: "ChatGPT", URL: "https://chatgpt.com/cdn-cgi/trace"}
	targetCursor      = RouteTarget{Service: "Cursor", URL: "https://downloads.cursor.com/cdn-cgi/trace"}
	targetAntigravity = RouteTarget{Service: "Antigravity", URL: "https://clientservices.googleapis.com/chrome-variations/seed?osname=mac&channel=stable&milestone=130", CountryOnly: true}
	targetPerplexity  = RouteTarget{Service: "Perplexity", URL: "https://www.perplexity.ai/cdn-cgi/trace"}
	targetKimi        = RouteTarget{Service: "Kimi", URL: "https://www.kimi.com/cdn-cgi/trace"}
	targetGrok        = RouteTarget{Service: "Grok", URL: "https://grok.com/cdn-cgi/trace"}
)

var DefaultRouteTargets = []RouteTarget{
	targetClaude,
	targetChatGPT,
	targetPerplexity,
}

// DiagnosticRouteTargets is the verified catalog of AI endpoints used for
// the route map on the Leak check screen (Cloudflare trace + Google X-Country).
var DiagnosticRouteTargets = []RouteTarget{
	targetClaude,
	targetChatGPT,
	targetCursor,
	targetAntigravity,
	targetPerplexity,
	targetKimi,
	targetGrok,
}

// TargetsForApps returns route check endpoints strictly for the enabled AI apps
// (avoiding unnecessary probes to unused services). If no enabled app has a dedicated
// IP trace endpoint, it ensures Claude + ChatGPT are included so IP consensus still works;
// if ids is empty, DefaultRouteTargets is returned.
func TargetsForApps(ids []string) []RouteTarget {
	if len(ids) == 0 {
		return append([]RouteTarget(nil), DefaultRouteTargets...)
	}
	var wantClaude, wantChatGPT, wantCursor, wantAntigravity, wantPerplexity, wantKimi, wantGrok bool
	for _, raw := range ids {
		id := strings.ToLower(strings.TrimSpace(raw))
		switch {
		case id == "claude" || strings.Contains(id, "/claude.app/"):
			wantClaude = true
		case id == "chatgpt" || id == "codex" || strings.Contains(id, "/chatgpt.app/") || strings.Contains(id, "/codex.app/"):
			wantChatGPT = true
		case id == "cursor" || strings.Contains(id, "/cursor.app/"):
			wantCursor = true
		case id == "antigravity" || id == "gemini" || strings.Contains(id, "/antigravity.app/"):
			wantAntigravity = true
		case id == "perplexity" || strings.Contains(id, "/perplexity.app/"):
			wantPerplexity = true
		case id == "kimi" || id == "kimi code" || strings.Contains(id, "/.kimi-code/") || strings.Contains(id, "/kimi code.app/") || strings.Contains(id, "/kimi.app/"):
			wantKimi = true
		case id == "grok" || strings.Contains(id, "/grok.app/"):
			wantGrok = true
		}
	}
	var out []RouteTarget
	hasIPTarget := false
	if wantClaude {
		out = append(out, targetClaude)
		hasIPTarget = true
	}
	if wantChatGPT {
		out = append(out, targetChatGPT)
		hasIPTarget = true
	}
	if wantCursor {
		out = append(out, targetCursor)
		hasIPTarget = true
	}
	if wantPerplexity {
		out = append(out, targetPerplexity)
		hasIPTarget = true
	}
	if wantKimi {
		out = append(out, targetKimi)
		hasIPTarget = true
	}
	if wantGrok {
		out = append(out, targetGrok)
		hasIPTarget = true
	}
	if !hasIPTarget {
		out = append(out, targetClaude, targetChatGPT)
	}
	if wantAntigravity {
		out = append(out, targetAntigravity)
	}
	return out
}

// TargetsForConfig builds the AI route target list from enabled built-in and custom apps.
func TargetsForConfig(apps []string, custom []config.CustomApp) []RouteTarget {
	ids := make([]string, 0, len(apps)+len(custom)*2)
	ids = append(ids, apps...)
	for _, a := range custom {
		ids = append(ids, a.Name)
		ids = append(ids, a.Match...)
	}
	return TargetsForApps(ids)
}

// CountIPTargets returns how many targets report an IPv4/IPv6 address (excluding CountryOnly probes).
func CountIPTargets(targets []RouteTarget) int {
	n := 0
	for _, t := range targets {
		if !t.CountryOnly {
			n++
		}
	}
	return n
}

// CheckRoutes queries each AI trace endpoint concurrently using the current
// system proxy settings and without keep-alive reuse.
func CheckRoutes(ctx context.Context, targets []RouteTarget, timeout time.Duration) []RouteCheck {
	if len(targets) == 0 {
		targets = DefaultRouteTargets
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	c := client(SystemProxy(), timeout, "tcp")
	out := make([]RouteCheck, len(targets))
	var wg sync.WaitGroup
	for i, tgt := range targets {
		wg.Add(1)
		go func(idx int, t RouteTarget) {
			defer wg.Done()
			res := RouteCheck{Service: t.Service, CountryOnly: t.CountryOnly, Error: true}
			method := http.MethodGet
			if t.CountryOnly {
				method = http.MethodHead
			}
			req, err := http.NewRequestWithContext(ctx, method, t.URL, nil)
			if err != nil {
				out[idx] = res
				return
			}
			req.Header.Set("User-Agent", "curl/8.7.1")
			resp, err := c.Do(req)
			if err != nil {
				out[idx] = res
				return
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				out[idx] = res
				return
			}
			if t.CountryOnly {
				cc := parseCountryHeader(resp.Header.Get("X-Country"))
				if cc == "" {
					out[idx] = res
					return
				}
				out[idx] = RouteCheck{Service: t.Service, Country: cc, CountryOnly: true}
				return
			}
			b, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
			if err != nil {
				out[idx] = res
				return
			}
			ip, loc := parseTrace(string(b))
			if ip == "" {
				out[idx] = res
				return
			}
			out[idx] = RouteCheck{Service: t.Service, IP: ip, Country: loc}
		}(i, tgt)
	}
	wg.Wait()
	return out
}

// ConsensusRouteIP summarizes successful AI route checks. It returns the dominant IP,
// its country (if reported), how many AI endpoints agreed on it, and any differing IPs.
func ConsensusRouteIP(routes []RouteCheck) (ip, country string, votes int, others []string) {
	counts := map[string]int{}
	countries := map[string]string{}
	for _, r := range routes {
		if r.Error || r.IP == "" {
			continue
		}
		counts[r.IP]++
		if r.Country != "" && countries[r.IP] == "" {
			countries[r.IP] = r.Country
		}
	}
	for addr, n := range counts {
		if n > votes || (n == votes && addr < ip) {
			ip, votes = addr, n
		}
	}
	if ip == "" {
		return "", "", 0, nil
	}
	country = countries[ip]
	for addr := range counts {
		if addr != ip {
			others = append(others, addr)
		}
	}
	sort.Strings(others)
	return ip, country, votes, others
}

func parseCountryHeader(raw string) string {
	v := strings.ToUpper(strings.TrimSpace(raw))
	if len(v) == 2 && isLetters(v) && v != "XX" && v != "ZZ" && v != "T1" {
		return v
	}
	return ""
}

func parseTrace(body string) (ip, loc string) {
	sc := bufio.NewScanner(strings.NewReader(body))
	for sc.Scan() {
		k, v, ok := strings.Cut(strings.TrimSpace(sc.Text()), "=")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch k {
		case "ip":
			if a, err := netip.ParseAddr(v); err == nil {
				ip = a.String()
			}
		case "loc":
			v = strings.ToUpper(v)
			if len(v) == 2 && isLetters(v) && v != "XX" && v != "T1" {
				loc = v
			}
		}
	}
	return ip, loc
}
