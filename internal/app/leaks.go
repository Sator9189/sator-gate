package app

import (
	"context"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/sator/sator-gate/internal/config"
	"github.com/sator/sator-gate/internal/netwatch"
)

// LeakReport is a one-off deep check from the panel: every IP service on its
// own, AI service routes, IPv6, the DNS resolver, and (when a system proxy is
// set) the address of programs that don't use it. The panel turns it into verdicts.
type LeakReport struct {
	At        time.Time         `json:"at"`
	SplitMode bool              `json:"splitMode,omitempty"`
	Proxy     string            `json:"proxy"` // host:port of the system proxy, "" if none
	V4        []LeakIP          `json:"v4"`
	Routes    []LeakIP          `json:"routes,omitempty"`
	Direct    []LeakIP          `json:"direct"` // without the proxy; empty when there is none
	V6        []LeakIP          `json:"v6"`
	V6Off     bool              `json:"v6off"` // IPv6 checking is switched off in the settings
	DNS       *LeakIP           `json:"dns"`
	Intel     *netwatch.IPIntel `json:"intel,omitempty"`
}

// LeakIP is one address with its country and whether the shared rules allow it.
// For CountryOnly probes (e.g. Google X-Country for Antigravity), UnverifiedIP is
// true when the country is foreign and non-leaking, yet not covered by an explicit
// country rule (for instance, under an IP-only allowlist where the exact egress IP is hidden).
type LeakIP struct {
	Service      string `json:"service,omitempty"`
	IP           string `json:"ip"`
	Country      string `json:"country"`
	CountryOnly  bool   `json:"countryOnly,omitempty"`
	UnverifiedIP bool   `json:"unverifiedIp,omitempty"`
	Allowed      bool   `json:"allowed"`
	Error        bool   `json:"error,omitempty"`
}

func isGeoBlockedAILeakCountry(cc string) bool {
	switch strings.ToUpper(strings.TrimSpace(cc)) {
	case "RU", "BY", "CN", "HK", "IR", "KP", "SY", "CU":
		return true
	}
	return false
}

type leakDeps struct {
	systemProxy func() *url.URL
	eachService func(ctx context.Context, services []string, timeout time.Duration, v6, direct bool) []netwatch.Answer
	checkRoutes func(ctx context.Context, targets []netwatch.RouteTarget, timeout time.Duration) []netwatch.RouteCheck
	dnsResolver func(ctx context.Context) string
	country     func(ctx context.Context, ip string, timeout time.Duration) string
	lookupIntel func(ctx context.Context, ip string, timeout time.Duration) netwatch.IPIntel
}

// CheckLeaks runs the whole check; it takes a few seconds.
func CheckLeaks(ctx context.Context, cfg *config.Config) LeakReport {
	geo := netwatch.NewGeo()
	intel := netwatch.NewIntel()
	return checkLeaksWith(ctx, cfg, leakDeps{
		systemProxy: netwatch.SystemProxy,
		eachService: netwatch.EachService,
		checkRoutes: netwatch.CheckRoutes,
		dnsResolver: netwatch.DNSResolver,
		country:     geo.Country,
		lookupIntel: intel.Lookup,
	})
}

func checkLeaksWith(ctx context.Context, cfg *config.Config, d leakDeps) LeakReport {
	const timeout = 8 * time.Second
	r := LeakReport{At: time.Now(), SplitMode: cfg.SplitMode}
	if p := d.systemProxy(); p != nil {
		r.Proxy = hostOf(p)
	}
	mark := func(as []netwatch.Answer) []LeakIP {
		out := make([]LeakIP, 0, len(as))
		for _, a := range as {
			l := LeakIP{Service: a.Service, IP: a.IP, Error: a.Error}
			if !a.Error {
				l.Country = d.country(ctx, a.IP, timeout)
				l.Allowed = cfg.Allow.Matches(a.IP, l.Country)
			}
			out = append(out, l)
		}
		return out
	}

	var wg sync.WaitGroup

	wg.Add(1)
	go func() {
		defer wg.Done()
		r.V4 = mark(d.eachService(ctx, cfg.IPServices, timeout, false, false))
	}()

	// Always probe the verified AI catalog for the "Direct vs AI Routes" map.
	wg.Add(1)
	go func() {
		defer wg.Done()
		rts := d.checkRoutes(ctx, netwatch.DiagnosticRouteTargets, timeout)
		routes := make([]LeakIP, 0, len(rts))
		for _, rt := range rts {
			hasVal := rt.IP != "" || (rt.CountryOnly && rt.Country != "")
			l := LeakIP{
				Service:     "AI: " + rt.Service,
				IP:          rt.IP,
				Country:     rt.Country,
				CountryOnly: rt.CountryOnly,
				Error:       rt.Error || !hasVal,
			}
			if !l.Error {
				if l.Country == "" && l.IP != "" {
					l.Country = d.country(ctx, l.IP, timeout)
				}
				if l.IP != "" {
					l.Allowed = cfg.Allow.Matches(l.IP, l.Country)
				} else {
					l.Allowed = cfg.Allow.MatchesCountry(l.Country)
				}
			}
			routes = append(routes, l)
		}
		r.Routes = routes
	}()

	if r.Proxy != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// Two services are enough to see where the proxy-less traffic goes.
			r.Direct = mark(d.eachService(ctx, cfg.IPServices[:min(2, len(cfg.IPServices))], timeout, false, true))
		}()
	}

	if cfg.CheckIPv6 && !cfg.SplitMode {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r.V6 = mark(d.eachService(ctx, cfg.IPv6Services, timeout, true, false))
		}()
	} else {
		r.V6Off = true
	}

	// Probe DNS resolver even in SplitMode during deep check to diagnose browser DoH bypassing Smart DNS.
	if cfg.DNSCheck != "off" || cfg.SplitMode {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if ip := d.dnsResolver(ctx); ip != "" {
				c := d.country(ctx, ip, timeout)
				r.DNS = &LeakIP{IP: ip, Country: c}
			}
		}()
	}

	wg.Wait()

	// Hybrid evaluation for CountryOnly AI routes (Google / Antigravity X-Country):
	// - Explicitly allowed country rule -> Allowed=true, UnverifiedIP=false (green).
	// - Matches unallowed home/direct country or geo-blocked AI country -> Allowed=false (red leak).
	// - Foreign non-leaking country without an explicit country rule (e.g. IP-only allowlist
	//   or diverging NL vs DE geo-IP database) -> Allowed=true, UnverifiedIP=true (honest amber badge).
	homeCC := ""
	directPool := r.V4
	if r.Proxy != "" && len(r.Direct) > 0 {
		for _, dAns := range r.Direct {
			if !dAns.Error && dAns.Country != "" {
				directPool = r.Direct
				break
			}
		}
	}
	if cfg.SplitMode || r.Proxy != "" {
		for _, a := range directPool {
			if !a.Error && a.Country != "" {
				homeCC = a.Country
				break
			}
		}
	}
	for i := range r.Routes {
		rt := &r.Routes[i]
		if rt.Error || !rt.CountryOnly || rt.Country == "" {
			continue
		}
		if cfg.Allow.MatchesCountry(rt.Country) {
			rt.Allowed = true
			rt.UnverifiedIP = false
			continue
		}
		if (homeCC != "" && strings.EqualFold(rt.Country, homeCC)) || isGeoBlockedAILeakCountry(rt.Country) {
			rt.Allowed = false
			rt.UnverifiedIP = false
			continue
		}
		rt.Allowed = true
		rt.UnverifiedIP = true
	}

	if cfg.IPIntelCheck {
		exitIP := ""
		if cfg.SplitMode {
			for _, rt := range r.Routes {
				if !rt.Error && rt.IP != "" {
					exitIP = rt.IP
					break
				}
			}
		}
		if exitIP == "" {
			for _, a := range r.V4 {
				if !a.Error && a.IP != "" {
					exitIP = a.IP
					break
				}
			}
		}
		if exitIP != "" {
			in := d.lookupIntel(ctx, exitIP, timeout)
			if in.IP != "" {
				r.Intel = &in
			}
		}
	}
	return r
}

func hostOf(u *url.URL) string { return u.Host }
