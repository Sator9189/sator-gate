// Package guard is SATOR Gate's core: it decides when the protected apps may run.
//
//	Starting ──first check──▶ OK ◀───────── allowed IP ──────────┐
//	                           │                                 │
//	         network changed / IP not allowed / offline          │
//	                           ▼                                 │
//	                        Suspect (apps frozen) ── grace ──▶ Blocked (apps closed)
//
// Suspect freezes the apps instead of killing them: if the right IP comes back
// within the grace period they continue as if nothing happened.
//
// Apps with their own rules (app_rules) form separate groups, each with its own
// state: Claude can be frozen while Cursor, allowed in more countries, runs on.
//
// Guard does no I/O of its own beyond Deps and is driven by Step and HandleProbe,
// so tests can run it on a fake clock.
package guard

import (
	"errors"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sator/sator-gate/internal/config"
	"github.com/sator/sator-gate/internal/netwatch"
	"github.com/sator/sator-gate/internal/procs"
)

var errConfigReadOnly = errors.New("config.yaml is read-only after a parse error; fix or restore it first")

type Status int

const (
	Starting Status = iota // the first IP check hasn't finished
	OK                     // apps may run
	Suspect                // apps frozen, waiting for an allowed IP
	Blocked                // apps closed until an allowed IP is back
)

// worse orders statuses for the overall state shown in the menu.
func worse(a, b Status) bool {
	rank := map[Status]int{OK: 0, Starting: 1, Suspect: 2, Blocked: 3}
	return rank[a] > rank[b]
}

type Reason int

const (
	NoReason     Reason = iota
	NetChanged          // routine re-check after a network change
	IPNotAllowed        // the public IPv4 is not on the allow-list
	Offline             // no internet
	IPv6Leak            // IPv4 is fine, but there is a public IPv6 that isn't allowed
	Unconfirmed         // services disagree about the IP, or too few answered
	DNSLeak             // DNS lookups go out somewhere else than the VPN (dns_check: block)
	RouteBypass         // route_check: route to an AI service bypasses the allowed VPN
	IntelRisk           // ip_intel_mode: block when IP is datacenter/sanctioned or timezone mismatches
	DirectLeak          // system proxy or PAC is active while direct egress bypasses the allowed VPN
)

const (
	// FastCheck is the re-check interval while something is wrong.
	FastCheck = 2 * time.Second
	// probeStuck guards against a check that never reports back.
	probeStuck = 30 * time.Second
	historyLen = 50
)

// Forever pauses until SATOR Gate restarts.
const Forever = time.Duration(1<<63 - 1)

type RouteResult struct {
	Service     string `json:"service"`
	IP          string `json:"ip"`
	Country     string `json:"country,omitempty"`
	CountryOnly bool   `json:"countryOnly,omitempty"`
	Error       bool   `json:"error,omitempty"`
}

// IntelInfo summarizes anti-ban IP reputation and timezone alignment for the active egress IP.
type IntelInfo struct {
	ISP           string  `json:"isp,omitempty"`
	ASN           string  `json:"asn,omitempty"`
	Source        string  `json:"source,omitempty"`
	Hosting       bool    `json:"hosting,omitempty"`
	NetworkType   string  `json:"networkType,omitempty"`
	IsVPN         bool    `json:"isVpn,omitempty"`
	IsProxy       bool    `json:"isProxy,omitempty"`
	IsTor         bool    `json:"isTor,omitempty"`
	IsAbuser      bool    `json:"isAbuser,omitempty"`
	AbuseScore    float64 `json:"abuseScore,omitempty"`
	TrustScore    int     `json:"trustScore,omitempty"`
	TrustLevel    string  `json:"trustLevel,omitempty"`
	Risk          string  `json:"risk,omitempty"`       // low, medium, high, unknown
	RiskReason    string  `json:"riskReason,omitempty"` // sanctioned, datacenter, tor, proxy, abuser, vpn, tz_mismatch, lookup_failed
	IPTimezone    string  `json:"ipTimezone,omitempty"`
	LocalTimezone string  `json:"localTimezone,omitempty"`
	TZMismatch    bool    `json:"tzMismatch,omitempty"`
	TZDiffHours   int     `json:"tzDiffHours,omitempty"`
}

type ProbeResult struct {
	Gen                     uint64 // probe generation; stale results from previous networks/configs are dropped
	IP, Country             string
	DirectIP, DirectCountry string // populated in split_mode or when an OS system proxy / PAC is active
	Tunnel                  bool   // VPN interface detected during this probe
	Proxy                   string // active OS system proxy URL, if any
	PAC                     string // active OS PAC URL (or "inline"/"wpad"), if any
	Votes                   int    // how many IP services (or AI routes in split_mode) agreed on IP
	Others                  []string
	IP6, Country6           string   // public IPv6, empty if there is none
	IP6Others               []string // differing IPv6 addresses when IPv6 services disagree
	IP6Failed               bool     // IPv6 check ran and all IPv6 probes failed
	DNS, DNSCountry         string   // public address of the DNS resolver in use
	Routes                  []RouteResult
	Intel                   IntelInfo
	NetID                   string // identifies the local network (the router's MAC)
	Err                     error
}

type Deps struct {
	Fingerprint func() string
	// StartProbe begins an IP check in the background; its result must come back through HandleProbe with Gen.
	StartProbe        func(gen uint64, c *config.Config)
	CancelProbe       func()
	Procs             procs.Controller
	SaveConfig        func(*config.Config) error
	ConfigReadOnly    bool
	Self              int
	InitialOwnedStops map[int]int64 // PID -> Start from state.json so crash recovery only wakes owned stops
	AwaitOnboarding   func() bool   // when true, first-run auto-allow waits for user confirmation in the first-run window
}

type closingProc struct {
	proc  procs.Proc
	since time.Time
}

// group is a set of apps sharing one allow-list, with its own state.
type group struct {
	key           string // "" for the shared rules, else the app_rules key
	needsDirect   bool   // true when at least one target in this group can ignore the OS system proxy
	directApps    map[string]bool
	tgts          []procs.Target
	status        Status
	reason        Reason
	directOnly    bool // only apps that may bypass a static proxy are subject to enforcement
	awaitingProbe bool // provisional freeze after a pause
	since         time.Time
	frozen        map[int]procs.Proc
	closing       map[int]closingProc
	running       []procs.Proc
	enforceErr    string
	failedApps    map[string]string
	notifiedKO    bool // "can't start" already said during this block
}

func newGroup(key string, st Status) *group {
	return &group{
		key:        key,
		status:     st,
		frozen:     map[int]procs.Proc{},
		closing:    map[int]closingProc{},
		failedApps: map[string]string{},
	}
}

func (gr *group) names() []string {
	var n []string
	for _, t := range gr.tgts {
		n = append(n, t.Name)
	}
	return n
}

type Guard struct {
	mu     sync.Mutex
	d      Deps
	cfg    *config.Config
	groups []*group

	ip, country             string
	directIP, directCountry string
	knownDirectIP           string
	knownDirectCC           string
	proxy, pac              string
	tunnel                  bool
	lastDirectIP            string
	prevDirectIP            string
	directIPChanged         bool
	ip6, cc6                string
	ip6Others               []string
	ip6Failed               bool
	votes                   int
	others                  []string
	dns, dnsCC              string
	routes                  []RouteResult
	intel                   IntelInfo
	enforceErr              string
	pendingResume           map[int]procs.Proc
	ownedStops              map[int]int64 // PID -> Start for processes frozen by SATOR Gate
	netID                   string
	offline                 bool
	known                   bool // at least one check finished
	lastFP                  string
	nextCheck               time.Time
	probing                 bool
	probeGen                uint64
	probeStarted            time.Time
	transientMisses         int
	pausedUntil             time.Time
	recovered               bool
	lastStep                time.Time
	dnsWarned               string
	intelWarned             string
	pacWarned               string
	directWarned            string
	onboardingWaiting       bool

	counters Counters
	history  []Event
	listener func(Snapshot, []Event)
	pending  []Event
	lastKey  string
}

// Counters are totals since SATOR Gate started, for the statistics.
type Counters struct {
	Freezes, Saves, Blocks, Killed int
	FrozenSeconds                  float64
}

func New(cfg *config.Config, d Deps) *Guard {
	owned := make(map[int]int64, len(d.InitialOwnedStops))
	for pid, start := range d.InitialOwnedStops {
		owned[pid] = start
	}
	g := &Guard{d: d, pendingResume: map[int]procs.Proc{}, ownedStops: owned}
	if d.ConfigReadOnly && cfg != nil {
		cfg = cfg.Clone()
		cfg.Allow = config.Allow{}
		cfg.AppRules = map[string]config.Allow{}
		cfg.TrustedNetworks = nil
		cfg.BlockWhenOffline = true
		cfg.NeverClose = true
		cfg.FreezeOnNetworkChange = true
		cfg.AllowInitialized = true
	}
	g.setConfig(cfg)
	return g
}

// SetAwaitOnboarding wires the GUI first-run onboarding check before Run starts.
func (g *Guard) SetAwaitOnboarding(fn func() bool) {
	g.mu.Lock()
	g.d.AwaitOnboarding = fn
	g.onboardingWaiting = g.waitingOnboarding()
	g.mu.Unlock()
}

func (g *Guard) waitingOnboarding() bool {
	return !g.cfg.AllowInitialized && g.cfg.Allow.IsEmpty() && len(g.cfg.AppRules) == 0 &&
		!g.d.ConfigReadOnly && g.d.AwaitOnboarding != nil && g.d.AwaitOnboarding()
}

func (g *Guard) refreshOnboarding(now time.Time) {
	waiting := g.waitingOnboarding()
	if g.onboardingWaiting && !waiting {
		for _, gr := range g.groups {
			if gr.status == Suspect {
				gr.since = now
			}
		}
	}
	g.onboardingWaiting = waiting
}

// OnChange is called after every change with the new state and the events since the last call.
func (g *Guard) OnChange(f func(Snapshot, []Event)) {
	g.mu.Lock()
	g.listener = f
	g.mu.Unlock()
}

// setConfig applies a config and regroups the apps, keeping each group's state.
// It returns apps it un-froze because their rule went away and their new group is fine.
func (g *Guard) setConfig(c *config.Config) []procs.Proc {
	g.cfg = c.Clone()
	all := procs.Targets(g.cfg)
	byKey := map[string][]procs.Target{}
	order := []string{""}
	for _, t := range all {
		key := ""
		if _, ok := g.cfg.AppRules[t.ID]; ok {
			key = t.ID
		}
		if _, seen := byKey[key]; !seen && key != "" {
			order = append(order, key)
		}
		byKey[key] = append(byKey[key], t)
	}
	old := map[string]*group{}
	for _, gr := range g.groups {
		old[gr.key] = gr
	}
	// A new group starts where the shared group is: reevaluateAll fixes it right
	// after, except while offline, and then the shared group's state is the right one.
	base := old[""]
	var groups []*group
	for _, key := range order {
		gr, ok := old[key]
		if !ok {
			gr = newGroup(key, Starting)
			if base != nil {
				gr.status, gr.reason, gr.since = base.status, base.reason, base.since
				gr.directOnly, gr.awaitingProbe = base.directOnly, base.awaitingProbe
			}
		}
		delete(old, key)
		gr.tgts = byKey[key]
		gr.needsDirect = false
		gr.directApps = map[string]bool{}
		for _, t := range gr.tgts {
			if t.UsesDirect {
				gr.needsDirect = true
				gr.directApps[t.ID] = true
			}
		}
		groups = append(groups, gr)
	}
	g.groups = groups
	// Apps of a group that's gone move to the group that owns them now, so the
	// next evaluation resumes them with the usual notice; anything left is resumed.
	var resumed []procs.Proc
	for _, gone := range old {
		for pid, p := range gone.frozen {
			if to := g.ownerOf(p); to != nil && to.status != OK {
				to.frozen[pid] = p
			} else {
				if err := g.d.Procs.Resume(p); err != nil {
					g.pendingResume[pid] = p
					g.enforceErr = "resume " + p.Name + ": " + err.Error()
				} else {
					delete(g.ownedStops, pid)
					if gone.reason != NetChanged {
						resumed = append(resumed, p)
					}
				}
			}
		}
	}
	return resumed
}

// paused compares wall-clock timestamps (stripping Go's monotonic reading, which
// freezes while macOS sleeps and would stretch a 15m pause across overnight sleep).
func (g *Guard) paused(now time.Time) bool {
	return !g.pausedUntil.IsZero() && now.Round(0).Before(g.pausedUntil)
}

func (g *Guard) allowFor(gr *group) config.Allow {
	if gr.key == "" {
		return g.cfg.Allow
	}
	return g.cfg.AppRules[gr.key]
}

func hasGeoBlockedRoute(routes []RouteResult) bool {
	for _, rt := range routes {
		if !rt.Error && isGeoBlockedAICountry(rt.Country) {
			return true
		}
	}
	return false
}

// A saved router is an exception only for a confirmed physical exit.
// Suppressing trust falls back to normal rules, including explicit app allowances.
func (g *Guard) trustStatus() (bool, string, string) {
	n, saved := g.cfg.Trusted(g.netID)
	switch {
	case g.netID == "":
		return false, "no_router", ""
	case g.tunnel || g.proxy != "" || g.pac != "" || g.cfg.SplitMode:
		return false, "vpn_active", n.Name
	case isGeoBlockedAICountry(g.country) || isGeoBlockedAICountry(g.cc6) || isGeoBlockedAICountry(g.directCountry) || hasGeoBlockedRoute(g.routes):
		return false, "geo_blocked", n.Name
	case g.offline || g.transientMisses != 0 || !g.currentIPConfirmed() || g.country == "" ||
		g.ip6Failed || len(g.ip6Others) > 0 || (g.ip6 != "" && g.cc6 == ""):
		return false, "unverified_ip", n.Name
	case saved:
		return false, "already_trusted", ""
	}
	return true, "", ""
}

func (g *Guard) trusted() bool {
	_, why, _ := g.trustStatus()
	return why == "already_trusted"
}

func (g *Guard) ownsStop(p procs.Proc) bool {
	start, ok := g.ownedStops[p.PID]
	return ok && start == p.Start
}

func (g *Guard) intelBad() bool {
	return g.intel.Risk == "high" || g.intel.TZMismatch
}

func (g *Guard) maybeWarnIntel(now time.Time) {
	if g.offline || g.ip == "" || g.paused(now) {
		return
	}
	if g.cfg.IPIntelCheck && g.cfg.IPIntelMode == "warn" && !g.trusted() && g.intelBad() {
		if k := g.ip + "|" + g.intel.RiskReason + "|" + strconv.FormatBool(g.intel.TZMismatch); k != g.intelWarned {
			g.intelWarned = k
			g.emit(now, Event{Kind: EvIntelWarn, IP: g.ip, Country: g.country, Intel: g.intel, Notify: true})
		}
	}
}

func (g *Guard) maybeWarnPAC(now time.Time) {
	if g.pac == "" || g.paused(now) || g.trusted() {
		return
	}
	if k := g.netID + "|" + g.pac; k != g.pacWarned {
		g.pacWarned = k
		g.emit(now, Event{
			Kind: EvPACWarn, IP: g.ip, Country: g.country,
			DirectIP: g.directIP, DirectCountry: g.directCountry, PAC: g.pac, Notify: true,
		})
	}
}

// dnsLeak: the resolver is in another country than the VPN exit, and that country isn't allowed either.
func (g *Guard) dnsLeak(a config.Allow) bool {
	return g.dnsCC != "" && g.country != "" && g.dnsCC != g.country && !slices.Contains(a.Countries, g.dnsCC)
}

// isGeoBlockedAICountry reports jurisdictions commonly geo-blocked by major AI providers.
func isGeoBlockedAICountry(cc string) bool {
	switch strings.ToUpper(strings.TrimSpace(cc)) {
	case "RU", "BY", "CN", "HK", "IR", "KP", "SY", "CU":
		return true
	}
	return false
}

// EvalCountryOnlyRoute evaluates a country-only AI probe (Google X-Country for Antigravity)
// identically across the background Guard and the deep Leak check:
//   - Explicitly covered by a country rule in a -> allowed=true, unverifiedIP=false.
//   - Matches an unallowed home/directCountry (populated in SplitMode) or a geo-blocked AI
//     jurisdiction -> allowed=false, unverifiedIP=false (explicit leak / RouteBypass).
//   - Any other foreign country when only exact IPs (or another foreign country) are in a ->
//     allowed=true, unverifiedIP=true (does not freeze apps, shown as amber "IP hidden" on map).
func EvalCountryOnlyRoute(a config.Allow, rtCountry, directCountry string) (allowed, unverifiedIP bool) {
	cc := strings.ToUpper(strings.TrimSpace(rtCountry))
	if cc == "" || a.IsEmpty() {
		return false, false
	}
	if a.MatchesCountry(cc) {
		return true, false
	}
	if (directCountry != "" && strings.EqualFold(cc, directCountry)) || isGeoBlockedAICountry(cc) {
		return false, false
	}
	return true, true
}

func countryOnlyBypass(a config.Allow, rtCountry, directCountry string) bool {
	if strings.TrimSpace(rtCountry) == "" {
		return false
	}
	allowed, _ := EvalCountryOnlyRoute(a, rtCountry, directCountry)
	return !allowed
}

func targetRouteService(t procs.Target) string {
	for _, s := range []string{t.ID, t.Name} {
		if svc := normalizeRouteServiceKey(s); svc != "" {
			return svc
		}
	}
	return ""
}

func normalizeRouteServiceKey(s string) string {
	clean := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(s), "AI:")))
	switch clean {
	case "claude":
		return "claude"
	case "chatgpt", "codex":
		return "chatgpt"
	case "cursor":
		return "cursor"
	case "antigravity", "gemini":
		return "antigravity"
	case "perplexity":
		return "perplexity"
	case "kimi", "kimi code":
		return "kimi"
	case "grok":
		return "grok"
	}
	return ""
}

// EffectiveRulesForRoute resolves the allowlist rule(s) that govern a specific AI route
// service under cfg, honoring per-app app_rules identically across Guard and CheckLeaks.
func EffectiveRulesForRoute(cfg *config.Config, service string) (rules []config.Allow, dedicated bool) {
	if cfg == nil {
		return nil, false
	}
	svc := normalizeRouteServiceKey(service)
	if svc != "" {
		hasOwn := false
		usesShared := false
		for _, t := range procs.Targets(cfg) {
			if targetRouteService(t) != svc {
				continue
			}
			if r, ok := cfg.AppRules[t.ID]; ok {
				rules = append(rules, r)
				hasOwn = true
			} else {
				rules = append(rules, cfg.Allow)
				usesShared = true
			}
		}
		if len(rules) > 0 {
			return rules, hasOwn && !usesShared
		}
		if r, ok := cfg.AppRules[svc]; ok {
			return []config.Allow{r}, true
		}
		if svc == "chatgpt" {
			if r, ok := cfg.AppRules["codex"]; ok {
				return []config.Allow{r}, true
			}
		}
	}
	if !cfg.Allow.IsEmpty() {
		return []config.Allow{cfg.Allow}, false
	}
	// When the shared list is empty because all enabled apps use per-app rules,
	// evaluate unmapped diagnostic routes against the union of enabled app_rules.
	var union config.Allow
	for _, t := range procs.Targets(cfg) {
		if r, ok := cfg.AppRules[t.ID]; ok {
			for _, ip := range r.IPs {
				union.AddIP(ip)
			}
			for _, cc := range r.Countries {
				union.AddCountry(cc)
			}
		}
	}
	if !union.IsEmpty() {
		return []config.Allow{union}, false
	}
	return []config.Allow{cfg.Allow}, false
}

// EvalRouteForConfig evaluates one diagnostic or live AI route against cfg (including per-app app_rules).
func EvalRouteForConfig(cfg *config.Config, service, ip, country, directCountry string, countryOnly bool) (allowed, unverifiedIP bool) {
	rules, _ := EffectiveRulesForRoute(cfg, service)
	if len(rules) == 0 {
		return false, false
	}
	if !countryOnly && ip != "" {
		for _, r := range rules {
			if !r.Matches(ip, country) {
				return false, false
			}
		}
		return true, false
	}
	anyUnverified := false
	for _, r := range rules {
		ok, unv := EvalCountryOnlyRoute(r, country, directCountry)
		if !ok {
			return false, false
		}
		if unv {
			anyUnverified = true
		}
	}
	return true, anyUnverified
}

func groupRouteServices(gr *group) map[string]bool {
	out := map[string]bool{}
	for _, t := range gr.tgts {
		if svc := targetRouteService(t); svc != "" {
			out[svc] = true
		}
	}
	return out
}

func groupIsPureAntigravity(gr *group) bool {
	if len(gr.tgts) == 0 {
		return false
	}
	for _, t := range gr.tgts {
		if targetRouteService(t) != "antigravity" {
			return false
		}
	}
	return true
}

// routesForGroup scopes route results to a specific rule group:
//   - For a per-app group (gr.key != "") whose app maps to a probed AI route present in routes
//     (or when Antigravity is the sole protected app in the group), only that app's own route(s)
//     are returned with dedicated=true.
//   - For the shared group (gr.key == ""), routes exclusively owned by per-app groups (and not
//     shared with any app in the shared group) are excluded so another app's custom exit never
//     triggers a false pause on the shared group.
func (g *Guard) routesForGroup(gr *group, routes []RouteResult) (scoped []RouteResult, dedicated bool) {
	if len(routes) == 0 {
		return nil, false
	}
	if gr.key != "" || groupIsPureAntigravity(gr) {
		svcs := groupRouteServices(gr)
		if len(svcs) > 0 {
			var own []RouteResult
			for _, rt := range routes {
				if svcs[strings.ToLower(rt.Service)] {
					own = append(own, rt)
				}
			}
			if len(own) > 0 {
				return own, true
			}
		}
	}
	sharedSvcs := map[string]bool{}
	for _, g0 := range g.groups {
		if g0.key == "" {
			sharedSvcs = groupRouteServices(g0)
			break
		}
	}
	exclusiveOther := map[string]bool{}
	for _, other := range g.groups {
		if other.key == "" || other == gr {
			continue
		}
		for svc := range groupRouteServices(other) {
			if gr.key != "" || !sharedSvcs[svc] {
				exclusiveOther[svc] = true
			}
		}
	}
	if len(exclusiveOther) == 0 {
		return routes, false
	}
	var filtered []RouteResult
	for _, rt := range routes {
		if !exclusiveOther[strings.ToLower(rt.Service)] {
			filtered = append(filtered, rt)
		}
	}
	return filtered, false
}

func routeBypassIn(routes []RouteResult, a config.Allow, directCountry string) (RouteResult, bool) {
	for _, rt := range routes {
		if rt.Error || (rt.IP == "" && rt.Country == "") {
			continue
		}
		if rt.IP == "" {
			if countryOnlyBypass(a, rt.Country, directCountry) {
				return rt, true
			}
			continue
		}
		if !a.Matches(rt.IP, rt.Country) {
			return rt, true
		}
	}
	return RouteResult{}, false
}

func (g *Guard) groupRouteBypass(gr *group, a config.Allow) (RouteResult, bool) {
	scoped, _ := g.routesForGroup(gr, g.routes)
	return routeBypassIn(scoped, a, g.directCountry)
}

func (g *Guard) routeBypass(a config.Allow) (RouteResult, bool) {
	return routeBypassIn(g.routes, a, g.directCountry)
}

func (g *Guard) emit(now time.Time, e Event) {
	e.At = now
	switch e.Kind {
	case EvFrozen:
		g.counters.Freezes++
	case EvResumed:
		g.counters.Saves++
	case EvBlocked:
		g.counters.Blocks++
	case EvKilledNew:
		g.counters.Killed++
	}
	g.history = append(g.history, e)
	if len(g.history) > historyLen {
		g.history = g.history[len(g.history)-historyLen:]
	}
	g.pending = append(g.pending, e)
}

// publish must be called with g.mu held; it runs the listener without the lock.
func (g *Guard) publish(now time.Time) {
	s := g.snapshot(now)
	key := s.key()
	if key == g.lastKey && len(g.pending) == 0 {
		return
	}
	g.lastKey = key
	evs := g.pending
	g.pending = nil
	if f := g.listener; f != nil {
		g.mu.Unlock()
		f(s, evs)
		g.mu.Lock()
	}
}

// Step runs every ~500 ms and on OS network events: notices network changes,
// schedules checks, enforces the state.
func (g *Guard) Step(now time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()

	if !g.lastStep.IsZero() {
		if dt := now.Sub(g.lastStep).Seconds(); dt > 0 && dt < 5 && g.anyAlarm() {
			g.counters.FrozenSeconds += dt
		}
	}
	g.lastStep = now

	if fp := g.d.Fingerprint(); fp != g.lastFP {
		if g.lastFP != "" {
			g.emit(now, Event{Kind: EvNetChanged})
			g.clearMeasurements()
			g.knownDirectIP, g.knownDirectCC = "", ""
			g.transientMisses = 0
			if g.cfg.FreezeOnNetworkChange && !g.paused(now) {
				for _, gr := range g.groups {
					if gr.status == OK || gr.directOnly {
						g.toSuspect(now, gr, NetChanged, false)
					}
				}
			}
		}
		g.lastFP = fp
		g.invalidateProbe(now) // drop any in-flight check from the old network
	}

	if !g.pausedUntil.IsZero() && !g.paused(now) {
		g.exitPause(now)
	}

	if g.probing && now.Sub(g.probeStarted) > probeStuck {
		g.clearMeasurements()
		g.invalidateProbe(now)
		if !g.paused(now) && g.cfg.BlockWhenOffline {
			for _, gr := range g.groups {
				if gr.status == OK || gr.directOnly {
					g.toSuspect(now, gr, Unconfirmed, false)
				}
			}
		}
	}
	g.startProbeIfDue(now)

	g.refreshOnboarding(now)
	for _, gr := range g.groups {
		if !g.cfg.NeverClose && !g.onboardingWaiting && !gr.awaitingProbe && gr.status == Suspect && now.Sub(gr.since) >= g.cfg.Grace.D() {
			g.toBlocked(now, gr)
		}
	}
	g.enforce(now)
	g.publish(now)
}

func (g *Guard) startProbeIfDue(now time.Time) {
	if !g.probing && !now.Before(g.nextCheck) {
		g.probing = true
		g.probeGen++
		g.probeStarted = now
		g.d.StartProbe(g.probeGen, g.cfg.Clone())
	}
}

// exitPause ends a manual or timed pause by immediately freezing protected groups
// before a fresh IP check completes, closing any leak window if VPN dropped during pause.
func (g *Guard) exitPause(now time.Time) {
	g.pausedUntil = time.Time{}
	g.emit(now, Event{Kind: EvUnpaused})
	g.transientMisses = 0

	hasKnownMeasurement := !g.offline && (g.ip != "" || g.hasLiveCountryOnlyRoute())
	for _, gr := range g.groups {
		why := NetChanged
		switch {
		case g.offline && g.cfg.BlockWhenOffline:
			why = Offline
		case hasKnownMeasurement:
			if verdict := g.verdict(gr); verdict != NoReason {
				why = verdict
			}
		}
		gr.awaitingProbe = true
		g.toSuspect(now, gr, why, false)
	}
	g.clearMeasurements()
	g.invalidateProbe(now)
}

func (g *Guard) clearMeasurements() {
	g.ip, g.country, g.directIP, g.directCountry = "", "", "", ""
	g.proxy, g.pac = "", ""
	g.ip6, g.cc6, g.ip6Others, g.ip6Failed = "", "", nil, false
	g.votes, g.others = 0, nil
	g.dns, g.dnsCC, g.routes, g.intel = "", "", nil, IntelInfo{}
	g.netID = ""
	g.tunnel = false
}

func (g *Guard) invalidateProbe(now time.Time) {
	if g.probing {
		g.probeGen++
		g.probing = false
		if g.d.CancelProbe != nil {
			g.d.CancelProbe()
		}
	}
	g.nextCheck = now
}

// HandleProbe takes the result of an IP check started by StartProbe.
func (g *Guard) HandleProbe(now time.Time, r ProbeResult) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if r.Gen != 0 && r.Gen != g.probeGen {
		return // stale probe from an older network or config; ignore safely
	}
	defer g.publish(now)
	if !g.pausedUntil.IsZero() && !g.paused(now) {
		// This probe started during the pause. Hold protection until the next one.
		g.exitPause(now)
		g.startProbeIfDue(now)
		return
	}
	g.probing = false
	g.known = true

	wasTrusted := g.trusted()
	previousRouter := g.netID

	if g.cfg.SplitMode && r.DirectIP != "" {
		if g.lastDirectIP != "" && r.DirectIP != g.lastDirectIP {
			g.prevDirectIP = g.lastDirectIP
			g.directIPChanged = true
		}
		g.lastDirectIP = r.DirectIP
	}

	if r.Err != nil {
		// Anti-flap on unchanged tunnel: when all groups are already OK and the
		// network fingerprint has not changed, tolerate one transient timeout and
		// schedule an immediate 2s retry before freezing apps.
		if g.allOK() && !g.paused(now) && g.transientMisses == 0 {
			g.transientMisses++
			g.nextCheck = now.Add(2 * time.Second)
			return
		}
		g.transientMisses = 0
		if !g.offline {
			g.emit(now, Event{Kind: EvOffline})
		}
		g.clearMeasurements()
		g.proxy, g.pac = r.Proxy, r.PAC
		if g.cfg.SplitMode && r.DirectIP != "" {
			g.directIP, g.directCountry = r.DirectIP, r.DirectCountry
		}
		g.offline = true
		g.nextCheck = now.Add(FastCheck)
		g.maybeWarnPAC(now)
		if g.paused(now) {
			return
		}
		for _, gr := range g.groups {
			switch {
			case g.cfg.BlockWhenOffline && (gr.status == OK || gr.status == Starting || gr.directOnly || gr.awaitingProbe):
				gr.awaitingProbe = false
				g.toSuspect(now, gr, Offline, false)
			case !g.cfg.BlockWhenOffline && gr.status == Suspect && gr.reason == NetChanged:
				g.toOK(now, gr)
			case !g.cfg.BlockWhenOffline && gr.reason == DirectLeak && !gr.awaitingProbe:
				// An offline result cannot refute a known direct leak or change its scope.
			case gr.status == Suspect:
				wasAwaiting := gr.awaitingProbe
				gr.awaitingProbe = false
				gr.reason = Offline
				if wasAwaiting {
					gr.since = now
					g.announceFrozen(now, gr)
				}
			case !g.cfg.BlockWhenOffline && gr.status == Starting:
				gr.status = OK
			}
		}
		return
	}

	// Same anti-flap rule for a single unconfirmed poll on an unchanged tunnel
	// (no foreign IP, no split-IP conflict): retry quickly in 2s before freezing.
	if !wasTrusted && g.allOK() && !g.paused(now) && len(r.Others) == 0 && (r.IP == "" || r.IP == g.ip) && g.transientMisses == 0 {
		need := g.cfg.Need()
		if g.cfg.SplitMode {
			n := countIPRoutes(r.Routes)
			if n > 0 {
				need = min(max(1, g.cfg.MinAgree), n)
			} else if len(r.Routes) > 0 {
				need = 0
			} else {
				need = max(1, g.cfg.MinAgree)
			}
		}
		if r.Votes < need || ((g.cfg.SplitMode || g.cfg.RouteCheck) && !g.probeHasRouteBypass(r) && g.anyGroupRouteFailedFor(r.Routes)) {
			g.transientMisses++
			g.nextCheck = now.Add(2 * time.Second)
			return
		}
	}
	g.transientMisses = 0

	if g.offline {
		g.emit(now, Event{Kind: EvOnline, IP: r.IP, Country: r.Country})
	} else if g.ip != "" && r.IP != "" && r.IP != g.ip {
		g.emit(now, Event{Kind: EvIPChanged, IP: r.IP, Country: r.Country})
	}
	g.offline, g.ip, g.country = false, r.IP, r.Country
	g.directIP, g.directCountry = r.DirectIP, r.DirectCountry
	g.proxy, g.pac = r.Proxy, r.PAC
	if g.cfg.SplitMode || r.Proxy == "" {
		g.knownDirectIP, g.knownDirectCC = "", ""
	} else if r.DirectIP != "" {
		g.knownDirectIP, g.knownDirectCC = r.DirectIP, r.DirectCountry
	} else if g.knownDirectIP != "" {
		// A single silent direct probe cannot refute a previously observed direct IP while
		// the same network and system proxy remain active.
		g.directIP, g.directCountry = g.knownDirectIP, g.knownDirectCC
	}
	g.ip6, g.cc6, g.ip6Others, g.ip6Failed, g.votes, g.others = r.IP6, r.Country6, r.IP6Others, r.IP6Failed, r.Votes, r.Others
	g.dns, g.dnsCC = r.DNS, r.DNSCountry
	g.routes = append([]RouteResult(nil), r.Routes...)
	g.intel = r.Intel
	g.netID, g.tunnel = r.NetID, r.Tunnel
	if (!wasTrusted || previousRouter != g.netID) && g.trusted() {
		n, _ := g.cfg.Trusted(g.netID)
		g.emit(now, Event{Kind: EvTrusted, Network: n.Name})
	}

	if !g.cfg.AllowInitialized && g.cfg.Allow.IsEmpty() && len(g.cfg.AppRules) == 0 && !g.d.ConfigReadOnly && g.canAutoAllow(r) {
		// First run: persist the confirmed IP before mutating in-memory config so disk failure never diverges.
		next := g.cfg.Clone()
		next.Allow.AddIP(r.IP)
		if r.IP6 != "" && len(r.IP6Others) == 0 && !next.SplitMode && r.Country6 != "" && !isGeoBlockedAICountry(r.Country6) {
			next.Allow.AddIP(r.IP6)
		}
		next.AllowInitialized = true
		var saveErr error
		if g.d.SaveConfig != nil {
			saveErr = g.d.SaveConfig(next.Clone())
		}
		if saveErr != nil {
			g.enforceErr = "save initial config: " + saveErr.Error()
		} else {
			g.cfg = next
			g.emit(now, Event{Kind: EvAutoAllowed, IP: r.IP, Country: r.Country, Notify: true})
		}
	}

	g.maybeWarnPAC(now)
	g.maybeWarnDirect(now)
	if g.cfg.DNSCheck == "warn" && !g.trusted() && g.dnsLeak(g.cfg.Allow) {
		if k := g.netID + "|" + g.dnsCC; k != g.dnsWarned {
			g.dnsWarned = k
			g.emit(now, Event{Kind: EvDNSLeak, IP: g.dns, Country: g.dnsCC, Notify: true})
		}
	}
	g.maybeWarnIntel(now)
	g.reevaluateAll(now)
	if g.cfg.SplitMode && g.allOK() && !g.paused(now) {
		g.directIPChanged = false
		g.prevDirectIP = ""
	}
}

func (g *Guard) allOK() bool {
	if len(g.groups) == 0 {
		return false
	}
	for _, gr := range g.groups {
		if gr.status != OK {
			return false
		}
	}
	return true
}

func countIPRoutes(routes []RouteResult) int {
	n := 0
	for _, rt := range routes {
		if !rt.CountryOnly {
			n++
		}
	}
	return n
}

func (g *Guard) splitNeed() int {
	n := countIPRoutes(g.routes)
	if n == 0 {
		return max(1, g.cfg.MinAgree)
	}
	return min(max(1, g.cfg.MinAgree), n)
}

func allowedIPCountIn(routes []RouteResult, a config.Allow) int {
	n := 0
	for _, rt := range routes {
		if !rt.Error && !rt.CountryOnly && rt.IP != "" && a.Matches(rt.IP, rt.Country) {
			n++
		}
	}
	return n
}

func allRoutesFailedIn(routes []RouteResult) bool {
	if len(routes) == 0 {
		return false
	}
	for _, rt := range routes {
		if !rt.Error && (rt.IP != "" || rt.Country != "") {
			return false
		}
	}
	return true
}

// splitAllowedIPCount counts successful IP-bearing AI routes allowed by rule a.
// When routes were not populated (synthetic unit tests), it falls back to unanimous g.votes.
func (g *Guard) splitAllowedIPCount(a config.Allow) int {
	if len(g.routes) == 0 {
		if len(g.others) > 0 {
			return 0
		}
		return g.votes
	}
	return allowedIPCountIn(g.routes, a)
}

// canAutoAllow requires a single unanimous IP in a non-geo-blocked jurisdiction
// and waits for explicit user confirmation whenever the GUI onboarding card is pending.
func (g *Guard) canAutoAllow(r ProbeResult) bool {
	if r.IP == "" || len(r.Others) > 0 {
		return false
	}
	if r.Country == "" || isGeoBlockedAICountry(r.Country) {
		return false
	}
	if g.d.AwaitOnboarding != nil && g.d.AwaitOnboarding() {
		return false
	}
	if !g.cfg.SplitMode && r.PAC != "" {
		return false
	}
	if !g.cfg.SplitMode && g.cfg.DirectCheck == "block" && r.Proxy != "" && g.directIP != "" &&
		(g.directCountry == "" || isGeoBlockedAICountry(g.directCountry)) {
		return false
	}
	if g.cfg.SplitMode {
		return r.Votes >= g.splitNeed()
	}
	return r.Votes >= g.cfg.Need()
}

func (g *Guard) allRoutesFailed() bool {
	if len(g.routes) == 0 {
		return false
	}
	for _, rt := range g.routes {
		if !rt.Error && (rt.IP != "" || rt.Country != "") {
			return false
		}
	}
	return true
}

func hasLiveCountryOnlyRouteIn(routes []RouteResult) bool {
	for _, rt := range routes {
		if !rt.Error && rt.CountryOnly && strings.TrimSpace(rt.Country) != "" {
			return true
		}
	}
	return false
}

func (g *Guard) hasLiveCountryOnlyRoute() bool {
	return g.cfg != nil && g.cfg.SplitMode && hasLiveCountryOnlyRouteIn(g.routes)
}

func countryOnlyConfirmedIn(routes []RouteResult, a config.Allow, directCountry string, requireExplicitCountry bool) bool {
	// An exact-IP-only rule (no allowed countries) cannot be confirmed by a CountryOnly probe alone
	// when the group has zero IP-returning probes of its own.
	if len(a.IPs) > 0 && len(a.Countries) == 0 {
		return false
	}
	for _, rt := range routes {
		if rt.Error || !rt.CountryOnly || rt.Country == "" {
			continue
		}
		ok, unverified := EvalCountryOnlyRoute(a, rt.Country, directCountry)
		if !ok {
			continue
		}
		if requireExplicitCountry && unverified {
			continue
		}
		return true
	}
	return false
}

func (g *Guard) groupRouteFailed(gr *group) bool {
	scoped, _ := g.routesForGroup(gr, g.routes)
	return groupRouteFailedIn(gr, scoped)
}

func (g *Guard) anyGroupRouteFailedFor(routes []RouteResult) bool {
	for _, gr := range g.groups {
		scoped, _ := g.routesForGroup(gr, routes)
		if groupRouteFailedIn(gr, scoped) {
			return true
		}
	}
	return false
}

func (g *Guard) probeHasRouteBypass(r ProbeResult) bool {
	for _, gr := range g.groups {
		if gr.key == "" && len(gr.tgts) == 0 && len(g.groups) > 1 {
			continue
		}
		scoped, _ := g.routesForGroup(gr, r.Routes)
		if _, bad := routeBypassIn(scoped, g.allowFor(gr), r.DirectCountry); bad {
			return true
		}
	}
	return false
}

func groupRouteFailedIn(gr *group, routes []RouteResult) bool {
	if len(routes) == 0 {
		return false
	}
	failed := map[string]bool{}
	hasLiveIPRoute := false
	for _, rt := range routes {
		if rt.Error || (rt.IP == "" && rt.Country == "") {
			failed[strings.ToLower(rt.Service)] = true
		} else if !rt.CountryOnly && rt.IP != "" {
			hasLiveIPRoute = true
		}
	}
	if len(failed) == 0 {
		return false
	}
	for _, t := range gr.tgts {
		switch t.ID {
		case "claude":
			if failed["claude"] {
				return true
			}
		case "chatgpt", "codex":
			if failed["chatgpt"] {
				return true
			}
		case "cursor":
			if failed["cursor"] {
				return true
			}
		case "antigravity", "gemini":
			// A lone failure of clientservices.googleapis.com (CountryOnly) while IP routes
			// are healthy must not freeze the group on its own.
			if failed["antigravity"] && !hasLiveIPRoute {
				return true
			}
		case "perplexity":
			if failed["perplexity"] {
				return true
			}
		case "kimi":
			if failed["kimi"] {
				return true
			}
		case "grok":
			if failed["grok"] {
				return true
			}
		}
	}
	return false
}

// verdict says why the network is not trusted for a group, or NoReason if it is.
func (g *Guard) verdict(gr *group) Reason {
	if g.trusted() {
		return NoReason
	}
	// When every enabled app has its own app_rules entry, the empty shared group holds no apps.
	if gr.key == "" && len(gr.tgts) == 0 && len(g.groups) > 1 {
		return NoReason
	}
	a := g.allowFor(gr)
	scoped, dedicated := g.routesForGroup(gr, g.routes)

	if g.cfg.SplitMode {
		// In split-tunnel mode, AI routes are the source of truth; direct traffic may use the home IP.
		// Each group is evaluated against its own scoped routes so per-app rules (e.g. Claude -> IP A,
		// Codex -> IP B) never pause each other.
		if len(g.routes) == 0 {
			if !a.Matches(g.ip, g.country) {
				return IPNotAllowed
			}
			if g.splitAllowedIPCount(a) < g.splitNeed() {
				return Unconfirmed
			}
		} else if len(scoped) == 0 && !dedicated {
			if allowedIPCountIn(g.routes, a) == 0 {
				return IPNotAllowed
			}
			if allowedIPCountIn(g.routes, a) < g.splitNeed() {
				return Unconfirmed
			}
		} else {
			ipRouteTotal := countIPRoutes(scoped)
			allowedCount := allowedIPCountIn(scoped, a)
			if _, bad := routeBypassIn(scoped, a, g.directCountry); bad {
				if !dedicated && allowedCount == 0 && !a.Matches(g.ip, g.country) {
					return IPNotAllowed
				}
				return RouteBypass
			}
			if g.allRoutesFailed() || groupRouteFailedIn(gr, scoped) {
				return Unconfirmed
			}
			if ipRouteTotal > 0 {
				need := min(max(1, g.cfg.MinAgree), ipRouteTotal)
				if dedicated {
					need = ipRouteTotal
				}
				if allowedCount < need {
					return Unconfirmed
				}
			} else if !countryOnlyConfirmedIn(scoped, a, g.directCountry, g.ip == "") {
				return Unconfirmed
			}
		}
		if g.cfg.IPIntelCheck && g.cfg.IPIntelMode == "block" && g.intelBad() {
			return IntelRisk
		}
		return NoReason
	}

	// Regular VPN mode: if a per-app group has its own dedicated live IP route under RouteCheck,
	// authorize it against its own route rather than failing on another group's global egress IP.
	hasDedicatedLiveIP := dedicated && g.cfg.RouteCheck && countIPRoutes(scoped) > 0 && !allRoutesFailedIn(scoped)
	if !hasDedicatedLiveIP && !a.Matches(g.ip, g.country) {
		return IPNotAllowed
	}
	if !hasDedicatedLiveIP && (g.votes < g.cfg.Need() || len(g.others) > 0) {
		return Unconfirmed
	}
	if g.cfg.CheckIPv6 {
		if len(g.ip6Others) > 0 {
			return Unconfirmed
		}
		if g.ip6 != "" && !a.Matches(g.ip6, g.cc6) {
			return IPv6Leak
		}
	}
	if g.cfg.RouteCheck {
		if _, bad := routeBypassIn(scoped, a, g.directCountry); bad {
			return RouteBypass
		}
		if g.allRoutesFailed() || g.groupRouteFailed(gr) {
			return Unconfirmed
		}
	}
	if g.cfg.DNSCheck == "block" && g.dnsLeak(a) {
		return DNSLeak
	}
	if g.cfg.IPIntelCheck && g.cfg.IPIntelMode == "block" && g.intelBad() {
		return IntelRisk
	}
	if g.cfg.DirectCheck == "block" && g.directLeak(gr) {
		return DirectLeak
	}
	return NoReason
}

func (g *Guard) directLeak(gr *group) bool {
	return !g.cfg.SplitMode && g.proxy != "" && g.directIP != "" &&
		(gr.needsDirect || g.pac != "") && !g.allowFor(gr).Matches(g.directIP, g.directCountry)
}

func (g *Guard) maybeWarnDirect(now time.Time) {
	if g.cfg.DirectCheck != "warn" || g.paused(now) || g.trusted() {
		return
	}
	for _, gr := range g.groups {
		if g.directLeak(gr) {
			key := g.netID + "|" + g.proxy + "|" + g.pac + "|" + g.directIP
			if key != g.directWarned {
				g.directWarned = key
				g.emit(now, Event{Kind: EvDirectWarn, Reason: DirectLeak, DirectIP: g.directIP, DirectCountry: g.directCountry, PAC: g.pac, Notify: true})
			}
			return
		}
	}
}

func (g *Guard) reevaluateAll(now time.Time) {
	if g.offline || (g.ip == "" && !g.hasLiveCountryOnlyRoute()) {
		return
	}
	allOK := true
	for _, gr := range g.groups {
		g.reevaluate(now, gr)
		if gr.status != OK {
			allOK = false
		}
	}
	if allOK {
		g.nextCheck = now.Add(g.cfg.CheckInterval.D())
	} else {
		g.nextCheck = now.Add(FastCheck)
	}
}

func (g *Guard) reevaluate(now time.Time, gr *group) {
	if g.paused(now) {
		return
	}
	why := g.verdict(gr)
	if why == NoReason {
		g.toOK(now, gr)
		return
	}
	directOnly := why == DirectLeak && g.pac == ""
	switch {
	case gr.status == OK || gr.status == Starting || gr.awaitingProbe || (gr.directOnly && !directOnly):
		gr.awaitingProbe = false
		g.toSuspect(now, gr, why, directOnly)
	case gr.reason != why || gr.directOnly != directOnly:
		gr.reason, gr.directOnly = why, directOnly
		g.enforce(now)
		if gr.status == Suspect {
			g.announceFrozen(now, gr)
		}
	}
}

func (g *Guard) event(gr *group, kind EventKind, apps []string, notify bool) Event {
	e := Event{Kind: kind, Reason: gr.reason, IP: g.ip, Country: g.country,
		DirectIP: g.directIP, DirectCountry: g.directCountry, PAC: g.pac,
		IP6: g.ip6, Country6: g.cc6,
		Others: g.others, DNS: g.dns, DNSCountry: g.dnsCC, Intel: g.intel, Apps: apps, Dur: g.cfg.Grace.D(), Notify: notify}
	if gr.reason == RouteBypass {
		if rt, ok := g.groupRouteBypass(gr, g.allowFor(gr)); ok {
			e.RouteService, e.RouteIP, e.RouteCountry = rt.Service, rt.IP, rt.Country
		}
	}
	return e
}

func (g *Guard) toOK(now time.Time, gr *group) {
	notify := gr.status == Suspect && gr.reason != NetChanged && !gr.awaitingProbe
	if gr.status == Blocked {
		g.emit(now, g.event(gr, EvUnblocked, gr.names(), true))
	}
	resumed := g.resume(gr)
	if notify && len(resumed) > 0 {
		g.emit(now, g.event(gr, EvResumed, procs.AppNames(resumed), true))
	}
	gr.status, gr.reason = OK, NoReason
	gr.directOnly, gr.awaitingProbe = false, false
	gr.closing = map[int]closingProc{}
}

func (g *Guard) toSuspect(now time.Time, gr *group, r Reason, directOnly bool) {
	gr.status, gr.reason, gr.since = Suspect, r, now
	gr.directOnly = directOnly
	gr.closing = map[int]closingProc{}
	g.nextCheck = now
	g.enforce(now) // freeze right now, not on the next tick
	g.announceFrozen(now, gr)
}

// announceFrozen tells about the freeze unless it's a routine network-change check.
func (g *Guard) announceFrozen(now time.Time, gr *group) {
	if gr.reason == NetChanged || gr.awaitingProbe {
		return
	}
	g.emit(now, g.event(gr, EvFrozen, procs.AppNames(mapValues(gr.frozen)), len(gr.frozen) > 0))
}

func (g *Guard) toBlocked(now time.Time, gr *group) {
	gr.status, gr.since, gr.notifiedKO = Blocked, now, false
	apps := procs.AppNames(mapValues(gr.frozen))
	gr.enforceErr = ""
	gr.failedApps = map[string]string{}
	for pid, p := range gr.frozen {
		if err := g.d.Procs.Close(p); err != nil {
			msg := "close " + p.Name + ": " + err.Error()
			gr.enforceErr = msg
			gr.failedApps[p.AppID] = msg
		} else {
			delete(g.ownedStops, pid)
		}
		gr.closing[pid] = closingProc{proc: p, since: now}
	}
	gr.frozen = map[int]procs.Proc{}
	g.emit(now, g.event(gr, EvBlocked, apps, len(apps) > 0))
}

func (g *Guard) resume(gr *group) []procs.Proc {
	var done []procs.Proc
	gr.enforceErr = ""
	gr.failedApps = map[string]string{}
	resumed := map[int]bool{}
	for pid, p := range gr.frozen {
		if err := g.d.Procs.Resume(p); err != nil {
			msg := "resume " + p.Name + ": " + err.Error()
			gr.enforceErr = msg
			gr.failedApps[p.AppID] = msg
			continue // keep in gr.frozen so the next Step retries Resume
		}
		delete(gr.frozen, pid)
		delete(g.ownedStops, pid)
		resumed[pid] = true
		done = append(done, p)
	}
	for i, p := range gr.running {
		if resumed[p.PID] {
			gr.running[i].Stopped = false
			continue
		}
		if _, inFrozen := gr.frozen[p.PID]; inFrozen {
			continue
		}
		if p.Stopped && g.ownsStop(p) {
			if err := g.d.Procs.Resume(p); err != nil {
				msg := "resume " + p.Name + ": " + err.Error()
				gr.enforceErr = msg
				gr.failedApps[p.AppID] = msg
				continue
			}
			gr.running[i].Stopped = false
			delete(g.ownedStops, p.PID)
			done = append(done, p)
		}
	}
	return done
}

func (g *Guard) resumeAll() {
	for _, gr := range g.groups {
		g.resume(gr)
	}
	// Also scan live processes so any child process that was stopped by SATOR Gate
	// since the last Step() tick is guaranteed to receive SIGCONT on Pause or Shutdown.
	if g.d.Procs == nil {
		return
	}
	all, err := g.d.Procs.List()
	if err != nil {
		return
	}
	for _, p := range all {
		if p.Stopped && g.ownsStop(p) {
			if g.d.Procs.Resume(p) == nil {
				delete(g.ownedStops, p.PID)
			} else {
				g.pendingResume[p.PID] = p
			}
		}
	}
}

// anyAlarm: apps are frozen because something is wrong (not the short freeze at start).
func (g *Guard) anyAlarm() bool {
	for _, gr := range g.groups {
		if gr.status == Suspect && gr.reason != NetChanged && len(gr.frozen) > 0 {
			return true
		}
	}
	return false
}

func (g *Guard) ownerOf(p procs.Proc) *group {
	for _, gr := range g.groups {
		if p.AppID != "" {
			for _, t := range gr.tgts {
				if t.ID == p.AppID {
					return gr
				}
			}
			continue
		}
		if len(procs.Filter([]procs.Proc{p}, gr.tgts, g.d.Self)) > 0 {
			return gr
		}
	}
	return nil
}

// releaseUntargeted resumes frozen processes that no group claims any more.
func (g *Guard) releaseUntargeted() {
	for _, gr := range g.groups {
		for pid, p := range gr.frozen {
			if to := g.ownerOf(p); to != gr {
				if to != nil && to.status != OK {
					to.frozen[pid] = p
					delete(gr.frozen, pid)
					continue
				}
				if err := g.d.Procs.Resume(p); err != nil {
					g.pendingResume[pid] = p
					g.enforceErr = "resume " + p.Name + ": " + err.Error()
				} else {
					delete(g.ownedStops, pid)
				}
				delete(gr.frozen, pid)
			}
		}
	}
}

func (g *Guard) enforce(now time.Time) {
	all, err := g.d.Procs.List()
	if err != nil {
		g.enforceErr = "list processes: " + err.Error()
		return
	}
	g.enforceErr = ""

	live := make(map[int]*procs.Proc, len(all))
	for i := range all {
		live[all[i].PID] = &all[i]
	}
	for pid, start := range g.ownedStops {
		if p := live[pid]; p == nil || p.Start != start {
			delete(g.ownedStops, pid)
		}
	}
	for pid, p := range g.pendingResume {
		if cur := live[pid]; cur == nil || cur.Start != p.Start {
			delete(g.pendingResume, pid)
			continue
		}
		if err := g.d.Procs.Resume(p); err != nil {
			g.enforceErr = "resume " + p.Name + ": " + err.Error()
		} else {
			delete(g.pendingResume, pid)
			delete(g.ownedStops, pid)
		}
	}
	var tgts []procs.Target
	groupOf := map[string]*group{}
	for _, gr := range g.groups {
		tgts = append(tgts, gr.tgts...)
		for _, t := range gr.tgts {
			groupOf[t.ID] = gr
		}
	}
	// One pass over all targets, so a process (or a child) belongs to exactly one group.
	list := procs.Filter(all, tgts, g.d.Self)
	if !g.recovered {
		// If SATOR Gate crashed while apps were frozen, resume only processes frozen
		// by SATOR Gate (or fall back to resuming list once when InitialOwnedStops is nil).
		g.recovered = true
		resumedPIDs := map[int]bool{}
		if g.d.InitialOwnedStops != nil {
			for _, p := range all {
				if start, ok := g.d.InitialOwnedStops[p.PID]; ok && start == p.Start {
					if err := g.d.Procs.Resume(p); err == nil {
						delete(g.ownedStops, p.PID)
						resumedPIDs[p.PID] = true
					} else {
						g.pendingResume[p.PID] = p
					}
				}
			}
		} else {
			for _, p := range list {
				if g.d.Procs.Resume(p) == nil {
					resumedPIDs[p.PID] = true
				}
			}
		}
		for i := range list {
			if resumedPIDs[list[i].PID] {
				list[i].Stopped = false
			}
		}
	}

	for _, gr := range g.groups {
		gr.running = nil
	}
	matched := make(map[int]*group, len(list))
	for _, p := range list {
		if gr := groupOf[p.AppID]; gr != nil {
			gr.running = append(gr.running, p)
			matched[p.PID] = gr
		}
	}
	// A stopped or closing child may be reparented to launchd. Keep enforcing
	// the original policy while the same process lives, even after losing its parent.
	for _, gr := range g.groups {
		for pid, p := range gr.frozen {
			cur := live[pid]
			switch {
			case cur == nil || cur.Start != p.Start:
				delete(gr.frozen, pid)
			case matched[pid] == nil:
				orphan := *cur
				orphan.AppID, orphan.App = p.AppID, p.App
				gr.running = append(gr.running, orphan)
				matched[pid] = gr
			case matched[pid] != gr:
				delete(gr.frozen, pid)
			}
		}
		for pid, cl := range gr.closing {
			cur := live[pid]
			switch {
			case cur == nil || cur.Start != cl.proc.Start:
				delete(gr.closing, pid)
			case matched[pid] == nil:
				orphan := *cur
				orphan.AppID, orphan.App = cl.proc.AppID, cl.proc.App
				gr.running = append(gr.running, orphan)
				matched[pid] = gr
			case matched[pid] != gr:
				delete(gr.closing, pid)
			}
		}
	}
	for _, gr := range g.groups {
		g.enforceGroup(now, gr)
	}
	if len(g.ownedStops) > 0 {
		for _, p := range all {
			if !g.ownsStop(p) {
				continue
			}
			if _, waiting := g.pendingResume[p.PID]; waiting {
				continue
			}
			if gr := matched[p.PID]; gr != nil {
				if !g.paused(now) && gr.status != OK {
					continue
				}
				if _, tracked := gr.frozen[p.PID]; tracked || p.Stopped {
					continue
				}
			}
			if !p.StopKnown || p.Stopped {
				if err := g.d.Procs.Resume(p); err != nil {
					g.pendingResume[p.PID] = p
					g.enforceErr = "resume " + p.Name + ": " + err.Error()
					continue
				}
			}
			delete(g.ownedStops, p.PID)
		}
	}
}

func (g *Guard) enforceGroup(now time.Time, gr *group) {
	if g.paused(now) || gr.status == OK {
		g.resume(gr)
		return
	}
	alive := map[int]bool{}
	var started []procs.Proc
	if gr.status != Blocked {
		gr.enforceErr = ""
		gr.failedApps = map[string]string{}
	}
	for i, p := range gr.running {
		if gr.directOnly && !gr.directApps[p.AppID] {
			// GUI and browser apps use the healthy OS system proxy; release if previously frozen.
			if _, wasFrozen := gr.frozen[p.PID]; wasFrozen || (p.Stopped && g.ownsStop(p)) {
				if err := g.d.Procs.Resume(p); err == nil {
					gr.running[i].Stopped = false
					delete(gr.frozen, p.PID)
					delete(g.ownedStops, p.PID)
				}
			}
			continue
		}
		alive[p.PID] = true
		switch gr.status {
		case Starting, Suspect:
			// A different start time means the PID went to a new process: freeze that one too.
			// If a process we froze received an external SIGCONT (!p.Stopped), freeze it again.
			if f, ok := gr.frozen[p.PID]; !ok || f.Start != p.Start || (p.StopKnown && !p.Stopped) {
				if !ok && p.StopKnown && p.Stopped && !g.ownsStop(p) {
					continue // stopped by the user (Ctrl+Z), not by SATOR Gate
				}
				if err := g.d.Procs.Freeze(p); err == nil {
					pFrozen := p
					if pFrozen.StopKnown {
						pFrozen.Stopped = true
					}
					gr.running[i] = pFrozen
					gr.frozen[p.PID] = pFrozen
					g.ownedStops[p.PID] = p.Start
				} else {
					msg := "freeze " + p.Name + ": " + err.Error()
					gr.enforceErr = msg
					gr.failedApps[p.AppID] = msg
				}
			}
		case Blocked:
			if cl, ok := gr.closing[p.PID]; ok {
				if now.Sub(cl.since) >= g.cfg.CloseTimeout.D() {
					if err := g.d.Procs.Kill(p); err != nil {
						msg := "kill " + p.Name + ": " + err.Error()
						gr.enforceErr = msg
						gr.failedApps[p.AppID] = msg
					} else {
						delete(gr.failedApps, p.AppID)
						delete(g.ownedStops, p.PID)
					}
				}
				continue
			}
			// Started while blocked: nothing to save yet, so no polite close.
			if err := g.d.Procs.Kill(p); err != nil {
				msg := "kill " + p.Name + ": " + err.Error()
				gr.enforceErr = msg
				gr.failedApps[p.AppID] = msg
			} else {
				gr.closing[p.PID] = closingProc{proc: p, since: now}
				started = append(started, p)
			}
		}
	}
	for pid := range gr.closing {
		if !alive[pid] {
			delete(gr.closing, pid)
		}
	}
	if gr.status == Blocked {
		aliveApps := map[string]bool{}
		for _, p := range gr.running {
			aliveApps[p.AppID] = true
		}
		for appID := range gr.failedApps {
			if !aliveApps[appID] {
				delete(gr.failedApps, appID)
			}
		}
		if len(gr.failedApps) == 0 {
			gr.enforceErr = ""
		}
	}
	if len(started) > 0 {
		g.emit(now, g.event(gr, EvKilledNew, procs.AppNames(started), !gr.notifiedKO))
		gr.notifiedKO = true
	}
}

func (g *Guard) save() error {
	if g.d.ConfigReadOnly {
		return errConfigReadOnly
	}
	if g.d.SaveConfig != nil {
		return g.d.SaveConfig(g.cfg.Clone())
	}
	return nil
}

// ---- actions from the menu, the panel and the CLI ----

// apply swaps in an edited config and re-checks everything against it.
// When save is true, persisting to disk happens first so a write failure never
// leaves in-memory state out of sync with disk.
func (g *Guard) apply(now time.Time, c *config.Config, save bool) error {
	prev := g.cfg
	if save {
		if g.d.ConfigReadOnly {
			return errConfigReadOnly
		}
		if g.d.SaveConfig != nil {
			if err := g.d.SaveConfig(c.Clone()); err != nil {
				return err
			}
		}
	}
	routeTargetsChanged := prev != nil && (c.RouteCheck || c.SplitMode) &&
		!slices.Equal(
			netwatch.TargetsForConfig(prev.Apps, prev.CustomApps),
			netwatch.TargetsForConfig(c.Apps, c.CustomApps),
		)
	netChanged := prev == nil ||
		prev.SplitMode != c.SplitMode ||
		prev.RouteCheck != c.RouteCheck ||
		prev.CheckIPv6 != c.CheckIPv6 ||
		prev.DNSCheck != c.DNSCheck ||
		(prev.DirectCheck != c.DirectCheck && !c.SplitMode) ||
		prev.MinAgree != c.MinAgree ||
		!slices.Equal(prev.IPServices, c.IPServices) ||
		!slices.Equal(prev.IPv6Services, c.IPv6Services) ||
		routeTargetsChanged
	if resumed := g.setConfig(c); len(resumed) > 0 {
		g.emit(now, Event{Kind: EvResumed, IP: g.ip, Country: g.country, Apps: procs.AppNames(resumed), Notify: true})
	}
	g.refreshOnboarding(now)
	g.releaseUntargeted()
	if !c.IPIntelCheck {
		g.intel = IntelInfo{}
		g.intelWarned = ""
	} else if prev != nil && !prev.IPIntelCheck && c.IPIntelCheck {
		g.nextCheck = now
	}
	if c.IPIntelMode != "warn" {
		g.intelWarned = ""
	}
	if c.DirectCheck != "warn" {
		g.directWarned = ""
	}
	if !c.SplitMode {
		g.lastDirectIP = ""
		g.prevDirectIP = ""
		g.directIPChanged = false
	} else {
		g.knownDirectIP, g.knownDirectCC = "", ""
	}
	if netChanged {
		// Drop cached measurements from the previous routing mode/service set so
		// they can never authorize apps under the new policy before a fresh probe.
		g.clearMeasurements()
		g.invalidateProbe(now)
		if !g.paused(now) {
			for _, gr := range g.groups {
				if gr.status == OK || gr.directOnly {
					g.toSuspect(now, gr, NetChanged, false)
				}
			}
		}
	}
	g.maybeWarnIntel(now)
	g.reevaluateAll(now)
	if g.cfg.SplitMode && g.allOK() && !g.paused(now) {
		g.directIPChanged = false
		g.prevDirectIP = ""
	}
	g.enforce(now)
	return nil
}

// SetIntel updates cached IP intelligence asynchronously once background enrichment
// finishes, re-evaluating warn/block policies immediately when applicable.
func (g *Guard) SetIntel(now time.Time, ip string, info IntelInfo) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.offline || g.ip == "" || g.ip != ip {
		return
	}
	g.intel = info
	if g.cfg.IPIntelCheck && (g.cfg.IPIntelMode == "warn" || g.cfg.IPIntelMode == "block") {
		g.maybeWarnIntel(now)
		g.reevaluateAll(now)
		g.enforce(now)
	}
	g.publish(now)
}

func (g *Guard) currentIPConfirmed() bool {
	if g.ip == "" || len(g.others) > 0 {
		return false
	}
	if g.cfg.SplitMode {
		return g.votes >= g.splitNeed()
	}
	return g.votes >= g.cfg.Need()
}

// SetConfig applies an edited config.yaml. When a previously damaged config.yaml
// is repaired on disk and parses cleanly again, read-only protection is lifted.
func (g *Guard) SetConfig(now time.Time, c *config.Config) {
	g.mu.Lock()
	defer g.mu.Unlock()
	defer g.publish(now)
	g.d.ConfigReadOnly = false
	_ = g.apply(now, c, false)
}

// Update changes the config from the menu or the panel and saves it.
func (g *Guard) Update(now time.Time, fn func(*config.Config)) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	defer g.publish(now)
	c := g.cfg.Clone()
	fn(c)
	return g.apply(now, c, true)
}

func (g *Guard) AllowCurrentIP(now time.Time) bool {
	ok, _ := g.allowCurrentIP(now)
	return ok
}

func (g *Guard) AllowCurrentIPErr(now time.Time) error {
	_, err := g.allowCurrentIP(now)
	return err
}

func (g *Guard) allowCurrentIP(now time.Time) (bool, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	defer g.publish(now)
	if g.ip == "" {
		return false, errors.New("no current IP to allow")
	}
	if !g.currentIPConfirmed() {
		return false, errors.New("current IP is unconfirmed or services disagree")
	}
	c := g.cfg.Clone()
	added := c.Allow.AddIP(g.ip)
	if g.ip6 != "" && len(g.ip6Others) == 0 && !c.SplitMode && c.Allow.AddIP(g.ip6) {
		added = true
	}
	if !added {
		return false, nil
	}
	c.AllowInitialized = true
	if err := g.apply(now, c, true); err != nil {
		return false, err
	}
	g.emit(now, Event{Kind: EvAllowedIP, IP: g.ip, Country: g.country})
	return true, nil
}

func (g *Guard) AllowCurrentCountry(now time.Time) bool {
	ok, _ := g.allowCurrentCountry(now)
	return ok
}

func (g *Guard) AllowCurrentCountryErr(now time.Time) error {
	_, err := g.allowCurrentCountry(now)
	return err
}

func (g *Guard) allowCurrentCountry(now time.Time) (bool, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	defer g.publish(now)
	if g.country == "" {
		return false, errors.New("no current country to allow")
	}
	if !g.currentIPConfirmed() {
		return false, errors.New("current IP is unconfirmed or services disagree")
	}
	c := g.cfg.Clone()
	added := c.Allow.AddCountry(g.country)
	if g.ip6 != "" && len(g.ip6Others) == 0 && !c.SplitMode && g.cc6 != "" && c.Allow.AddCountry(g.cc6) {
		added = true
	}
	if !added {
		return false, nil
	}
	c.AllowInitialized = true
	if err := g.apply(now, c, true); err != nil {
		return false, err
	}
	g.emit(now, Event{Kind: EvAllowedCountry, IP: g.ip, Country: g.country})
	return true, nil
}

// TrustCurrentNetwork marks the local network SATOR Gate is on as trusted.
func (g *Guard) TrustCurrentNetwork(now time.Time, name string) bool {
	return g.TrustNetwork(now, "", name)
}

// TrustNetwork rejects stale panel submissions after a router change.
func (g *Guard) TrustNetwork(now time.Time, expectedID, name string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	defer g.publish(now)
	if ok, _, _ := g.trustStatus(); !ok || (expectedID != "" && g.netID != expectedID) {
		return false
	}
	if name = strings.TrimSpace(name); name == "" {
		name = g.netID
	}
	c := g.cfg.Clone()
	c.TrustedNetworks = append(c.TrustedNetworks, config.TrustedNetwork{Name: name, ID: g.netID})
	if err := g.apply(now, c, true); err != nil {
		return false
	}
	g.emit(now, Event{Kind: EvTrusted, Network: name})
	return true
}

// ToggleApp turns a built-in preset on or off.
func (g *Guard) ToggleApp(now time.Time, id string) error {
	return g.Update(now, func(c *config.Config) {
		if i := slices.Index(c.Apps, id); i >= 0 {
			c.Apps = slices.Delete(c.Apps, i, i+1)
		} else {
			c.Apps = append(c.Apps, id)
		}
	})
}

// Pause stops protecting for d (Forever = until restart).
func (g *Guard) Pause(now time.Time, d time.Duration) {
	g.mu.Lock()
	defer g.mu.Unlock()
	defer g.publish(now)
	wallNow := now.Round(0)
	if d == Forever {
		g.pausedUntil = wallNow.AddDate(100, 0, 0)
	} else {
		g.pausedUntil = wallNow.Add(d)
	}
	for _, gr := range g.groups {
		gr.status, gr.reason = OK, NoReason
		gr.directOnly, gr.awaitingProbe = false, false
		gr.closing = map[int]closingProc{}
	}
	g.resumeAll()
	g.emit(now, Event{Kind: EvPaused, Dur: d})
}

func (g *Guard) Unpause(now time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	defer g.publish(now)
	if g.pausedUntil.IsZero() {
		return
	}
	g.exitPause(now)
	g.startProbeIfDue(now)
	g.enforce(now)
}

// CheckNow re-checks the IP on the next step.
func (g *Guard) CheckNow(now time.Time) {
	g.mu.Lock()
	g.nextCheck = now
	g.mu.Unlock()
}

// Shutdown un-freezes everything; called on exit.
func (g *Guard) Shutdown() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.resumeAll()
	for pid, p := range g.pendingResume {
		if g.d.Procs.Resume(p) == nil {
			delete(g.pendingResume, pid)
			delete(g.ownedStops, pid)
		}
	}
}

func (g *Guard) Snapshot(now time.Time) Snapshot {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.snapshot(now)
}

func mapValues(m map[int]procs.Proc) []procs.Proc {
	out := make([]procs.Proc, 0, len(m))
	for _, p := range m {
		out = append(out, p)
	}
	return out
}
