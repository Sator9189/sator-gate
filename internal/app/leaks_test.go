package app

import (
	"context"
	"net/url"
	"testing"
	"time"

	"github.com/sator/sator-gate/internal/config"
	"github.com/sator/sator-gate/internal/netwatch"
)

func TestCheckLeaksSplitModeRouteMapAndDNS(t *testing.T) {
	cfg := config.Default()
	cfg.SplitMode = true
	cfg.RouteCheck = false
	cfg.DNSCheck = "off" // Even if background DNS check is off, deep check diagnoses Smart DNS in SplitMode.
	cfg.IPIntelCheck = true
	cfg.Allow.IPs = []string{"64.49.12.139"}

	var gotTargets []netwatch.RouteTarget
	var intelQueriedIP string
	report := checkLeaksWith(context.Background(), cfg, leakDeps{
		systemProxy: func() *url.URL { return nil },
		eachService: func(_ context.Context, services []string, _ time.Duration, v6, direct bool) []netwatch.Answer {
			return []netwatch.Answer{
				{Service: services[0], IP: "95.165.12.44"},
			}
		},
		checkRoutes: func(_ context.Context, targets []netwatch.RouteTarget, _ time.Duration) []netwatch.RouteCheck {
			gotTargets = targets
			out := make([]netwatch.RouteCheck, len(targets))
			for i, tgt := range targets {
				if tgt.Service == "Kimi" {
					out[i] = netwatch.RouteCheck{Service: tgt.Service, Error: true}
					continue
				}
				if tgt.CountryOnly {
					out[i] = netwatch.RouteCheck{Service: tgt.Service, Country: "US", CountryOnly: true}
					continue
				}
				out[i] = netwatch.RouteCheck{Service: tgt.Service, IP: "64.49.12.139", Country: "US"}
			}
			return out
		},
		dnsResolver: func(context.Context) string { return "77.88.8.8" },
		country: func(_ context.Context, ip string, _ time.Duration) string {
			switch ip {
			case "95.165.12.44", "77.88.8.8":
				return "RU"
			default:
				return "US"
			}
		},
		lookupIntel: func(_ context.Context, ip string, _ time.Duration) netwatch.IPIntel {
			intelQueriedIP = ip
			return netwatch.IPIntel{IP: ip, Country: "US", ISP: "Comcast", TrustScore: 98, TrustLevel: "high"}
		},
	})

	if !report.SplitMode || !report.V6Off {
		t.Fatalf("expected SplitMode=true and V6Off=true, got %+v", report)
	}
	if len(gotTargets) != len(netwatch.DiagnosticRouteTargets) {
		t.Fatalf("expected full diagnostic catalog (%d), got %d", len(netwatch.DiagnosticRouteTargets), len(gotTargets))
	}
	if len(report.V4) != 1 || report.V4[0].IP != "95.165.12.44" || report.V4[0].Country != "RU" || report.V4[0].Allowed {
		t.Fatalf("unexpected direct v4 result: %+v", report.V4)
	}
	if len(report.Routes) != 7 {
		t.Fatalf("expected 7 AI routes, got %d", len(report.Routes))
	}
	if report.Routes[0].Service != "AI: Claude" || !report.Routes[0].Allowed || report.Routes[0].IP != "64.49.12.139" {
		t.Fatalf("unexpected Claude route: %+v", report.Routes[0])
	}
	if report.Routes[2].Service != "AI: Cursor" || !report.Routes[2].Allowed || report.Routes[2].IP != "64.49.12.139" {
		t.Fatalf("unexpected Cursor route: %+v", report.Routes[2])
	}
	if report.Routes[3].Service != "AI: Antigravity" || report.Routes[3].Error || !report.Routes[3].CountryOnly || !report.Routes[3].Allowed || !report.Routes[3].UnverifiedIP || report.Routes[3].Country != "US" {
		t.Fatalf("unexpected Antigravity route under IP-only allowlist (expected Allowed=true, UnverifiedIP=true): %+v", report.Routes[3])
	}
	if !report.Routes[5].Error || report.Routes[5].Allowed {
		t.Fatalf("expected Kimi error route, got %+v", report.Routes[5])
	}
	if report.DNS == nil || report.DNS.IP != "77.88.8.8" || report.DNS.Country != "RU" {
		t.Fatalf("expected DNS resolver populated in SplitMode leak check, got %+v", report.DNS)
	}
	if intelQueriedIP != "64.49.12.139" || report.Intel == nil || report.Intel.TrustScore != 98 {
		t.Fatalf("expected intel looked up for AI route IP, got ip=%q intel=%+v", intelQueriedIP, report.Intel)
	}

	// Multi-country allowlist: Claude/ChatGPT exit via US while Antigravity (CountryOnly) exits via NL -> Allowed must be true.
	cfgMulti := config.Default()
	cfgMulti.SplitMode = true
	cfgMulti.IPIntelCheck = false
	cfgMulti.Allow.Countries = []string{"US", "NL"}
	repMulti := checkLeaksWith(context.Background(), cfgMulti, leakDeps{
		systemProxy: func() *url.URL { return nil },
		eachService: func(_ context.Context, services []string, _ time.Duration, _, _ bool) []netwatch.Answer {
			return []netwatch.Answer{{Service: services[0], IP: "95.165.12.44"}}
		},
		checkRoutes: func(_ context.Context, targets []netwatch.RouteTarget, _ time.Duration) []netwatch.RouteCheck {
			out := make([]netwatch.RouteCheck, len(targets))
			for i, tgt := range targets {
				if tgt.CountryOnly {
					out[i] = netwatch.RouteCheck{Service: tgt.Service, Country: "NL", CountryOnly: true}
				} else {
					out[i] = netwatch.RouteCheck{Service: tgt.Service, IP: "64.49.12.139", Country: "US"}
				}
			}
			return out
		},
		dnsResolver: func(context.Context) string { return "77.88.8.8" },
		country:     func(_ context.Context, _ string, _ time.Duration) string { return "RU" },
		lookupIntel: func(_ context.Context, _ string, _ time.Duration) netwatch.IPIntel { return netwatch.IPIntel{} },
	})
	if repMulti.Routes[3].Service != "AI: Antigravity" || repMulti.Routes[3].Country != "NL" || !repMulti.Routes[3].Allowed || repMulti.Routes[3].UnverifiedIP {
		t.Fatalf("expected Antigravity NL explicitly allowed (UnverifiedIP=false) under multi-country allowlist, got %+v", repMulti.Routes[3])
	}

	// Home/geo-blocked country leak on Antigravity -> Allowed=false, UnverifiedIP=false.
	repLeak := checkLeaksWith(context.Background(), cfgMulti, leakDeps{
		systemProxy: func() *url.URL { return nil },
		eachService: func(_ context.Context, services []string, _ time.Duration, _, _ bool) []netwatch.Answer {
			return []netwatch.Answer{{Service: services[0], IP: "95.165.12.44"}}
		},
		checkRoutes: func(_ context.Context, targets []netwatch.RouteTarget, _ time.Duration) []netwatch.RouteCheck {
			out := make([]netwatch.RouteCheck, len(targets))
			for i, tgt := range targets {
				if tgt.CountryOnly {
					out[i] = netwatch.RouteCheck{Service: tgt.Service, Country: "RU", CountryOnly: true}
				} else {
					out[i] = netwatch.RouteCheck{Service: tgt.Service, IP: "64.49.12.139", Country: "US"}
				}
			}
			return out
		},
		dnsResolver: func(context.Context) string { return "77.88.8.8" },
		country:     func(_ context.Context, _ string, _ time.Duration) string { return "RU" },
		lookupIntel: func(_ context.Context, _ string, _ time.Duration) netwatch.IPIntel { return netwatch.IPIntel{} },
	})
	if repLeak.Routes[3].Allowed || repLeak.Routes[3].UnverifiedIP {
		t.Fatalf("expected Antigravity RU leak to be Allowed=false, UnverifiedIP=false, got %+v", repLeak.Routes[3])
	}

	// Regular VPN mode with system proxy (SplitMode=false) and IP-only allowlist:
	// when direct egress and Antigravity both report FR (non-geoblocked foreign country),
	// CheckLeaks must match Guard and treat Antigravity as Allowed=true, UnverifiedIP=true (no false red leak).
	cfgRegProxy := config.Default()
	cfgRegProxy.SplitMode = false
	cfgRegProxy.IPIntelCheck = false
	cfgRegProxy.Allow = config.Allow{IPs: []string{"64.49.12.139"}}
	proxyU, _ := url.Parse("http://127.0.0.1:7890")
	repReg := checkLeaksWith(context.Background(), cfgRegProxy, leakDeps{
		systemProxy: func() *url.URL { return proxyU },
		eachService: func(_ context.Context, services []string, _ time.Duration, _, direct bool) []netwatch.Answer {
			if direct {
				return []netwatch.Answer{{Service: services[0], IP: "51.158.10.20"}} // FR direct
			}
			return []netwatch.Answer{{Service: services[0], IP: "64.49.12.139"}} // US via proxy
		},
		checkRoutes: func(_ context.Context, targets []netwatch.RouteTarget, _ time.Duration) []netwatch.RouteCheck {
			out := make([]netwatch.RouteCheck, len(targets))
			for i, tgt := range targets {
				if tgt.CountryOnly {
					out[i] = netwatch.RouteCheck{Service: tgt.Service, Country: "FR", CountryOnly: true}
				} else {
					out[i] = netwatch.RouteCheck{Service: tgt.Service, IP: "64.49.12.139", Country: "US"}
				}
			}
			return out
		},
		dnsResolver: func(context.Context) string { return "64.49.12.1" },
		country: func(_ context.Context, ip string, _ time.Duration) string {
			if ip == "51.158.10.20" {
				return "FR"
			}
			return "US"
		},
		lookupIntel: func(_ context.Context, _ string, _ time.Duration) netwatch.IPIntel { return netwatch.IPIntel{} },
	})
	if !repReg.Routes[3].Allowed || !repReg.Routes[3].UnverifiedIP {
		t.Fatalf("expected regular VPN mode CheckLeaks to match Guard on FR CountryOnly (Allowed=true, UnverifiedIP=true), got %+v", repReg.Routes[3])
	}

	// Codex 1.4a & 1.4b: Per-app app_rules with distinct IPs (Claude -> A, Codex -> B, Antigravity -> exact IP C)
	// and an EMPTY shared Allow list: CheckLeaks must evaluate Claude against A, ChatGPT against B,
	// and reflect unverified IP on Antigravity instead of comparing everything against empty cfg.Allow.
	cfgPerApp := config.Default()
	cfgPerApp.SplitMode = true
	cfgPerApp.IPIntelCheck = false
	cfgPerApp.Apps = []string{"claude", "codex", "antigravity"}
	cfgPerApp.Allow = config.Allow{}
	cfgPerApp.AppRules = map[string]config.Allow{
		"claude":      {IPs: []string{"64.137.54.87"}},
		"codex":       {IPs: []string{"64.49.12.139"}},
		"antigravity": {IPs: []string{"185.10.10.10"}},
	}
	repPerApp := checkLeaksWith(context.Background(), cfgPerApp, leakDeps{
		systemProxy: func() *url.URL { return nil },
		eachService: func(_ context.Context, services []string, _ time.Duration, _, _ bool) []netwatch.Answer {
			return []netwatch.Answer{{Service: services[0], IP: "95.165.12.44"}}
		},
		checkRoutes: func(_ context.Context, targets []netwatch.RouteTarget, _ time.Duration) []netwatch.RouteCheck {
			out := make([]netwatch.RouteCheck, len(targets))
			for i, tgt := range targets {
				switch tgt.Service {
				case "Claude":
					out[i] = netwatch.RouteCheck{Service: "Claude", IP: "64.137.54.87", Country: "NL"}
				case "ChatGPT":
					out[i] = netwatch.RouteCheck{Service: "ChatGPT", IP: "64.49.12.139", Country: "US"}
				case "Antigravity":
					out[i] = netwatch.RouteCheck{Service: "Antigravity", Country: "DE", CountryOnly: true}
				default:
					out[i] = netwatch.RouteCheck{Service: tgt.Service, IP: "64.137.54.87", Country: "NL"}
				}
			}
			return out
		},
		dnsResolver: func(context.Context) string { return "77.88.8.8" },
		country:     func(_ context.Context, _ string, _ time.Duration) string { return "RU" },
		lookupIntel: func(_ context.Context, _ string, _ time.Duration) netwatch.IPIntel { return netwatch.IPIntel{} },
	})
	if !repPerApp.Routes[0].Allowed || repPerApp.Routes[0].UnverifiedIP {
		t.Fatalf("expected Claude allowed via app_rules[claude], got %+v", repPerApp.Routes[0])
	}
	if !repPerApp.Routes[1].Allowed || repPerApp.Routes[1].UnverifiedIP {
		t.Fatalf("expected ChatGPT allowed via app_rules[codex], got %+v", repPerApp.Routes[1])
	}
	if !repPerApp.Routes[3].Allowed || !repPerApp.Routes[3].UnverifiedIP {
		t.Fatalf("expected Antigravity under exact-IP app_rule to have UnverifiedIP=true, got %+v", repPerApp.Routes[3])
	}
}
