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

	res := CheckRoutes(context.Background(), []RouteTarget{
		{Service: "Claude", URL: s1.URL},
		{Service: "ChatGPT", URL: s2.URL},
	}, 2*time.Second)

	if len(res) != 2 {
		t.Fatalf("expected 2 results, got %d", len(res))
	}
	if res[0].Error || res[0].IP != "64.49.12.139" || res[0].Country != "US" {
		t.Fatalf("unexpected Claude route: %+v", res[0])
	}
	if res[1].Error || res[1].IP != "120.85.10.1" || res[1].Country != "CN" {
		t.Fatalf("unexpected ChatGPT route: %+v", res[1])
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

	// Only Claude + Cursor -> only Claude route (no wasted ChatGPT/Perplexity probes).
	base := TargetsForApps([]string{"claude", "cursor"})
	if len(base) != 1 || base[0].Service != "Claude" {
		t.Fatalf("expected only Claude target, got %+v", base)
	}

	// Non-trace apps only (Antigravity + Cursor) -> fallback to Claude + ChatGPT.
	fb := TargetsForApps([]string{"antigravity", "cursor"})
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
}
