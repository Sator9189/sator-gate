package netwatch

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/sator/sator-gate/internal/config"
)

func TestCheckRoutes(t *testing.T) {
	s1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("fl=123f\nh=claude.ai\nip=64.49.12.139\nloc=US\n"))
	}))
	defer s1.Close()

	s2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("h=chatgpt.com\nip=120.85.10.1\nloc=CN\n"))
	}))
	defer s2.Close()

	s3 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodHead {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("X-Country", "us")
		w.WriteHeader(http.StatusOK)
	}))
	defer s3.Close()

	res := CheckRoutes(context.Background(), []RouteTarget{
		{Service: "Claude", URL: s1.URL},
		{Service: "ChatGPT", URL: s2.URL},
		{Service: "Antigravity", URL: s3.URL, CountryOnly: true},
	}, 2*time.Second)

	if len(res) != 3 {
		t.Fatalf("expected 3 results, got %d", len(res))
	}
	if res[0].Error || res[0].IP != "64.49.12.139" || res[0].Country != "US" {
		t.Fatalf("unexpected Claude route: %+v", res[0])
	}
	if res[1].Error || res[1].IP != "120.85.10.1" || res[1].Country != "CN" {
		t.Fatalf("unexpected ChatGPT route: %+v", res[1])
	}
	if res[2].Error || res[2].IP != "" || res[2].Country != "US" || !res[2].CountryOnly {
		t.Fatalf("unexpected Antigravity route: %+v", res[2])
	}
}

func TestConsensusRouteIP(t *testing.T) {
	ip, cc, votes, others := ConsensusRouteIP([]RouteCheck{
		{Service: "Claude", IP: "64.49.12.139", Country: "US"},
		{Service: "ChatGPT", IP: "64.49.12.139", Country: "US"},
		{Service: "Perplexity", Error: true},
	})
	if ip != "64.49.12.139" || cc != "US" || votes != 2 || len(others) != 0 {
		t.Fatalf("unexpected consensus: ip=%q cc=%q votes=%d others=%v", ip, cc, votes, others)
	}

	ip, _, votes, others = ConsensusRouteIP([]RouteCheck{
		{Service: "Claude", IP: "64.49.12.139", Country: "US"},
		{Service: "ChatGPT", IP: "120.85.1.1", Country: "CN"},
	})
	if votes != 1 || len(others) != 1 {
		t.Fatalf("expected split consensus, got ip=%q votes=%d others=%v", ip, votes, others)
	}
}

func TestTargetsForAppsAndConfig(t *testing.T) {
	// Empty list falls back to all 3 default targets.
	all := TargetsForApps(nil)
	if len(all) != 3 {
		t.Fatalf("expected 3 default targets for empty ids, got %+v", all)
	}

	// Claude + Cursor -> Claude and Cursor routes (dedicated Cloudflare trace for both).
	base := TargetsForApps([]string{"claude", "cursor"})
	if len(base) != 2 || base[0].Service != "Claude" || base[1].Service != "Cursor" {
		t.Fatalf("expected Claude+Cursor targets, got %+v", base)
	}

	// Only Antigravity (country-only) -> adds Claude+ChatGPT for IP consensus plus Antigravity.
	ag := TargetsForApps([]string{"antigravity"})
	if len(ag) != 3 || ag[0].Service != "Claude" || ag[1].Service != "ChatGPT" || ag[2].Service != "Antigravity" || !ag[2].CountryOnly {
		t.Fatalf("expected Claude+ChatGPT+Antigravity targets, got %+v", ag)
	}

	// Non-trace app only (Windsurf) -> fallback to Claude + ChatGPT.
	fb := TargetsForApps([]string{"windsurf"})
	if len(fb) != 2 || fb[0].Service != "Claude" || fb[1].Service != "ChatGPT" {
		t.Fatalf("expected Claude+ChatGPT fallback, got %+v", fb)
	}

	// Claude + Kimi (deduplicated).
	withKimi := TargetsForApps([]string{"claude", "kimi", "kimi"})
	if len(withKimi) != 2 || withKimi[0].Service != "Claude" || withKimi[1].Service != "Kimi" || withKimi[1].URL != "https://www.kimi.com/cdn-cgi/trace" {
		t.Fatalf("expected Claude+Kimi targets, got %+v", withKimi)
	}

	// Claude + Kimi + custom Grok.
	withBoth := TargetsForConfig([]string{"claude", "kimi"}, []config.CustomApp{{Name: "Grok", Match: []string{"/Grok.app/"}}})
	if len(withBoth) != 3 || withBoth[0].Service != "Claude" || withBoth[1].Service != "Kimi" || withBoth[2].Service != "Grok" {
		t.Fatalf("expected Claude, Kimi and Grok targets, got %+v", withBoth)
	}

	// Claude + Antigravity: 2 targets total, but only 1 IP-reporting target (for CLI `allow` quorum).
	ca := TargetsForConfig([]string{"claude", "antigravity"}, nil)
	if len(ca) != 2 || CountIPTargets(ca) != 1 {
		t.Fatalf("expected 2 targets with 1 IP target for claude+antigravity, got len=%d ip=%d (%+v)", len(ca), CountIPTargets(ca), ca)
	}
}

func TestDiagnosticRouteTargets(t *testing.T) {
	if len(DiagnosticRouteTargets) != 7 {
		t.Fatalf("expected 7 verified diagnostic targets, got %d: %+v", len(DiagnosticRouteTargets), DiagnosticRouteTargets)
	}
	want := []string{"Claude", "ChatGPT", "Cursor", "Antigravity", "Perplexity", "Kimi", "Grok"}
	for i, name := range want {
		tgt := DiagnosticRouteTargets[i]
		if tgt.Service != name {
			t.Fatalf("target[%d]: expected %q, got %q", i, name, tgt.Service)
		}
		if tgt.URL == "" || tgt.URL[:8] != "https://" {
			t.Fatalf("target[%d] invalid URL: %q", i, tgt.URL)
		}
		if tgt.CountryOnly {
			if name != "Antigravity" {
				t.Fatalf("unexpected CountryOnly target: %+v", tgt)
			}
		} else if tgt.URL[len(tgt.URL)-14:] != "/cdn-cgi/trace" {
			t.Fatalf("target[%d] invalid trace URL: %q", i, tgt.URL)
		}
	}
}
