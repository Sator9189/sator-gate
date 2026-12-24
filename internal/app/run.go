package app

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/sator/sator-gate/internal/config"
	"github.com/sator/sator-gate/internal/guard"
	"github.com/sator/sator-gate/internal/netwatch"
	"github.com/sator/sator-gate/internal/procs"
)

const (
	tick          = 500 * time.Millisecond
	cfgPoll       = 2 * time.Second
	heartbeatTick = 15 * time.Second
	httpTimeout   = 10 * time.Second
	intelTimeout  = 1500 * time.Millisecond
)

// Runner owns the guard and feeds it time, IP checks and config edits.
type Runner struct {
	G             *guard.Guard
	results       chan guard.ProbeResult
	geo           *netwatch.Geo
	intel         *netwatch.Intel
	intelMu       sync.Mutex
	intelPending  map[string]bool
	ctx           context.Context
	probeMu       sync.Mutex
	probeCancel   context.CancelFunc
	modMu         sync.Mutex // save runs on the menu's goroutine too
	cfgMod        time.Time
	readOnlyCfg   bool
	OnConfigError func(error)
}

var (
	newProcs            = procs.New
	currentProxyInfo    = netwatch.SystemProxyInfo
	currentTunnelActive = netwatch.TunnelActive
	currentGlobalIPv6   = netwatch.HasGlobalIPv6
)

func NewRunner(ctx context.Context, cfg *config.Config, readOnlyConfig ...bool) *Runner {
	ro := len(readOnlyConfig) > 0 && readOnlyConfig[0]
	r := &Runner{
		results:      make(chan guard.ProbeResult, 8),
		geo:          netwatch.NewGeo(),
		intel:        netwatch.NewIntel(),
		intelPending: map[string]bool{},
		ctx:          ctx,
		readOnlyCfg:  ro,
	}
	if st, err := os.Stat(ConfigPath()); err == nil {
		r.cfgMod = st.ModTime()
	}
	if ro && cfg != nil {
		cfg = cfg.Clone()
		cfg.Allow = config.Allow{}
		cfg.AppRules = map[string]config.Allow{}
		cfg.TrustedNetworks = nil
		cfg.BlockWhenOffline = true
		cfg.NeverClose = true
		cfg.FreezeOnNetworkChange = true
		cfg.AllowInitialized = true
	}
	initialOwned := resolveInitialOwnedStops()
	r.G = guard.New(cfg, guard.Deps{
		Fingerprint:       netwatch.Fingerprint,
		StartProbe:        r.probe,
		CancelProbe:       r.cancelProbe,
		Procs:             newProcs(),
		SaveConfig:        r.save,
		ConfigReadOnly:    ro,
		Self:              os.Getpid(),
		InitialOwnedStops: initialOwned,
	})
	return r
}

// resolveInitialOwnedStops returns a non-nil map by default (even when state.json
// does not exist yet) so a fresh start never wakes the user's own Ctrl+Z jobs.
// It returns nil only when migrating a legacy v0.2 state.json that recorded
// Frozen > 0 without per-PID FrozenPIDs.
func resolveInitialOwnedStops() map[int]int64 {
	prev, err := ReadState()
	if err != nil {
		return map[int]int64{}
	}
	if prev.Frozen > 0 && len(prev.FrozenPIDs) == 0 {
		return nil
	}
	owned := make(map[int]int64, len(prev.FrozenPIDs))
	for _, fp := range prev.FrozenPIDs {
		if fp.PID > 1 {
			owned[fp.PID] = fp.Start
		}
	}
	return owned
}

func (r *Runner) cancelProbe() {
	r.probeMu.Lock()
	if r.probeCancel != nil {
		r.probeCancel()
		r.probeCancel = nil
	}
	r.probeMu.Unlock()
}

func (r *Runner) probe(gen uint64, c *config.Config) {
	r.probeMu.Lock()
	if r.probeCancel != nil {
		r.probeCancel()
	}
	pctx, cancel := context.WithCancel(r.ctx)
	r.probeCancel = cancel
	r.probeMu.Unlock()

	go func() {
		defer cancel()
		pinfo := currentProxyInfo()
		res := guard.ProbeResult{Gen: gen, PAC: pinfo.PAC, Tunnel: currentTunnelActive()}
		if pinfo.URL != nil {
			res.Proxy = pinfo.URL.String()
		}
		var v4 netwatch.IPResult
		var err4 error = netwatch.ErrOffline
		var directV4 netwatch.IPResult
		var directErr4 error = netwatch.ErrOffline
		var v6 netwatch.IPResult
		var err6 error = netwatch.ErrOffline
		var routeChecks []netwatch.RouteCheck
		var wg sync.WaitGroup

		wg.Add(1)
		go func() {
			defer wg.Done()
			if c.SplitMode {
				v4, err4 = netwatch.PublicIPDirect(pctx, c.IPServices, httpTimeout, false, 1)
				return
			}
			v4, err4 = netwatch.PublicIP(pctx, c.IPServices, httpTimeout, false, c.Need())
		}()

		// When an OS system proxy is active in regular VPN mode, also measure the direct
		// path bypassing the proxy so terminal programs (Claude Code, Codex, git, CLI tools)
		// cannot silently exit through an unallowed home IP while the proxy IP looks green.
		if !c.SplitMode && c.DirectCheck != "off" && pinfo.URL != nil {
			wg.Add(1)
			go func() {
				defer wg.Done()
				directV4, directErr4 = netwatch.PublicIPDirect(pctx, c.IPServices, httpTimeout, false, 1)
			}()
		}

		if c.CheckIPv6 && !c.SplitMode {
			wg.Add(1)
			go func() {
				defer wg.Done()
				v6, err6 = netwatch.PublicIP(pctx, c.IPv6Services, httpTimeout, true, 1)
			}()
		}

		if c.RouteCheck || c.SplitMode {
			wg.Add(1)
			go func() {
				defer wg.Done()
				routeChecks = netwatch.CheckRoutes(pctx, netwatch.TargetsForConfig(c.Apps, c.CustomApps), httpTimeout)
			}()
		}

		wg.Add(1)
		go func() {
			defer wg.Done()
			res.NetID = netwatch.NetworkID()
			if !c.SplitMode && c.DNSCheck != "off" {
				ctx, ccancel := context.WithTimeout(pctx, httpTimeout)
				res.DNS = netwatch.DNSResolver(ctx)
				ccancel()
			}
		}()

		wg.Wait()
		if pctx.Err() != nil {
			return // cancelled because network or config changed
		}

		res = assembleProbeResult(c, res, v4, err4, v6, err6, routeChecks, func(ip string) string {
			return r.geo.Country(pctx, ip, httpTimeout)
		})
		if !c.SplitMode && c.DirectCheck != "off" {
			if pinfo.URL != nil && directErr4 == nil && directV4.IP != "" {
				res.DirectIP = directV4.IP
				if directV4.IP == res.IP && res.Country != "" {
					res.DirectCountry = res.Country
				} else {
					res.DirectCountry = r.geo.Country(pctx, directV4.IP, httpTimeout)
				}
			} else if pinfo.URL == nil && pinfo.PAC != "" && res.Err == nil && res.IP != "" {
				res.DirectIP = res.IP
				res.DirectCountry = res.Country
			}
		}

		// Advisory IP intelligence never blocks urgent guard decisions: use cache
		// immediately and warm unknown IPs asynchronously in the background.
		if res.Err == nil && res.IP != "" && c.IPIntelCheck {
			if cached, ok := r.intel.Cached(res.IP); ok {
				res.Intel = toGuardIntel(cached)
				if res.Country == "" && cached.Country != "" {
					res.Country = cached.Country
				}
			} else {
				res.Intel = guard.IntelInfo{Risk: "unknown", RiskReason: "lookup_pending"}
				r.warmIntelAsync(res.IP)
			}
		}

		if pctx.Err() != nil {
			return
		}
		select {
		case r.results <- res:
		case <-pctx.Done():
		case <-r.ctx.Done():
		}
	}()
}

func assembleProbeResult(
	c *config.Config,
	res guard.ProbeResult,
	v4 netwatch.IPResult, err4 error,
	v6 netwatch.IPResult, err6 error,
	routeChecks []netwatch.RouteCheck,
	countryOf func(string) string,
) guard.ProbeResult {
	rIP, rCC, rVotes, rOthers := netwatch.ConsensusRouteIP(routeChecks)

	if c.SplitMode {
		if err4 == nil && v4.IP != "" {
			res.DirectIP = v4.IP
			res.DirectCountry = countryOf(v4.IP)
		}
		if rIP == "" {
			liveCC := ""
			for _, rc := range routeChecks {
				if !rc.Error && rc.CountryOnly && rc.Country != "" {
					liveCC = rc.Country
					break
				}
			}
			if liveCC != "" {
				res.Country = liveCC
			} else {
				res.Err = netwatch.ErrOffline
			}
		} else {
			res.IP, res.Country, res.Votes, res.Others = rIP, rCC, rVotes, rOthers
			if res.Country == "" {
				res.Country = countryOf(res.IP)
			}
		}
	} else {
		res.IP, res.Votes, res.Others, res.Err = v4.IP, v4.Votes, v4.Others, err4
		// Channel priority & China/DPI resilience: if generic IP services timed out or fell
		// short of min_agree (with zero conflicting IPs), trust unanimous AI route traces
		// from the user's enabled AI services (Cloudflare /cdn-cgi/trace).
		ipRouteCount := 0
		for _, rc := range routeChecks {
			if !rc.CountryOnly {
				ipRouteCount++
			}
		}
		if c.RouteCheck && ipRouteCount > 0 && rIP != "" && len(rOthers) == 0 {
			allAI := rVotes == ipRouteCount
			if res.Err != nil {
				res.Err = nil
				res.IP = rIP
				res.Country = rCC
				res.Votes = rVotes
				if allAI && res.Votes < c.Need() {
					res.Votes = c.Need()
				}
				res.Others = nil
			} else if res.Votes < c.Need() && len(res.Others) == 0 && rIP == res.IP {
				res.Votes += rVotes
				if allAI && res.Votes < c.Need() {
					res.Votes = c.Need()
				}
				if res.Country == "" {
					res.Country = rCC
				}
			}
		}
		if res.Err == nil && res.Country == "" && res.IP != "" {
			res.Country = countryOf(res.IP)
		}
	}

	if res.DNS != "" {
		res.DNSCountry = countryOf(res.DNS)
	}
	if err6 == nil {
		res.IP6 = v6.IP
		res.IP6Others = v6.Others
		res.Country6 = countryOf(v6.IP)
	} else if c.CheckIPv6 && !c.SplitMode && (res.Proxy != "" || currentGlobalIPv6()) {
		res.IP6Failed = true
	}
	if len(routeChecks) > 0 {
		res.Routes = make([]guard.RouteResult, 0, len(routeChecks))
		for _, rc := range routeChecks {
			if rc.Error || (rc.IP == "" && rc.Country == "") {
				res.Routes = append(res.Routes, guard.RouteResult{Service: rc.Service, CountryOnly: rc.CountryOnly, Error: true})
				continue
			}
			cc := rc.Country
			if cc == "" && rc.IP != "" {
				cc = countryOf(rc.IP)
			}
			res.Routes = append(res.Routes, guard.RouteResult{Service: rc.Service, IP: rc.IP, Country: cc, CountryOnly: rc.CountryOnly})
		}
	}
	return res
}

func toGuardIntel(intel netwatch.IPIntel) guard.IntelInfo {
	return guard.IntelInfo{
		ISP:           intel.ISP,
		ASN:           intel.ASN,
		Source:        intel.Source,
		Hosting:       intel.Hosting,
		NetworkType:   intel.NetworkType,
		IsVPN:         intel.IsVPN,
		IsProxy:       intel.IsProxy,
		IsTor:         intel.IsTor,
		IsAbuser:      intel.IsAbuser,
		AbuseScore:    intel.AbuseScore,
		TrustScore:    intel.TrustScore,
		TrustLevel:    intel.TrustLevel,
		Risk:          intel.Risk,
		RiskReason:    intel.RiskReason,
		IPTimezone:    intel.Timezone,
		LocalTimezone: intel.LocalTimezone,
		TZMismatch:    intel.TZMismatch,
		TZDiffHours:   intel.TZDiffHours,
	}
}

func (r *Runner) warmIntelAsync(ip string) {
	if r.ctx.Err() != nil {
		return
	}
	r.intelMu.Lock()
	if r.intelPending[ip] {
		r.intelMu.Unlock()
		return
	}
	r.intelPending[ip] = true
	r.intelMu.Unlock()
	go func() {
		defer func() {
			r.intelMu.Lock()
			delete(r.intelPending, ip)
			r.intelMu.Unlock()
		}()
		bgCtx, cancel := context.WithTimeout(r.ctx, httpTimeout)
		defer cancel()
		meta := r.intel.Lookup(bgCtx, ip, httpTimeout)
		if r.ctx.Err() == nil && r.G != nil {
			r.G.SetIntel(time.Now(), ip, toGuardIntel(meta))
		}
	}()
}

// HardenProfilePerms normalizes permissions on the profile directory and all
// existing files (including legacy 0.1.0 files that may have been created 0644).
func HardenProfilePerms() {
	dir := Dir()
	_ = os.MkdirAll(dir, 0o700)
	_ = os.Chmod(dir, 0o700)
	for _, name := range []string{
		"config.yaml",
		"config.yaml.last-good",
		"sator-gate.log",
		"sator-gate.log.1",
		"sator-gate.log.old",
		"state.json",
		"stats.json",
		"telegram.json",
		"panel.json",
		"onboarded",
		"sator-gate-report.txt",
	} {
		p := filepath.Join(dir, name)
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			_ = os.Chmod(p, 0o600)
		}
	}
}

func (r *Runner) save(c *config.Config) error {
	r.modMu.Lock()
	defer r.modMu.Unlock()
	err := config.Save(ConfigPath(), c)
	if st, e := os.Stat(ConfigPath()); e == nil {
		r.cfgMod = st.ModTime() // our own write is not an "edit" to reload
	}
	return err
}

func (r *Runner) reloadIfEdited(now time.Time) {
	r.modMu.Lock()
	st, err := os.Stat(ConfigPath())
	if err != nil || st.ModTime().Equal(r.cfgMod) {
		r.modMu.Unlock()
		return
	}
	r.cfgMod = st.ModTime()
	r.modMu.Unlock()
	data, err := os.ReadFile(ConfigPath())
	if err != nil {
		return
	}
	c, err := config.Parse(data)
	if err != nil {
		Logf("config.yaml: %v", err)
		if r.OnConfigError != nil {
			r.OnConfigError(err)
		}
		return
	}
	if err := config.SaveLastGood(ConfigPath(), c); err != nil {
		Logf("config.yaml.last-good: %v", err)
	}
	Logf("config.yaml перечитан")
	r.G.SetConfig(now, c)
}

// Run blocks until ctx is cancelled, then un-freezes everything.
func (r *Runner) Run() {
	t := time.NewTicker(tick)
	defer t.Stop()
	cp := time.NewTicker(cfgPoll)
	defer cp.Stop()
	hb := time.NewTicker(heartbeatTick)
	defer hb.Stop()
	defer r.cancelProbe()
	defer func() {
		r.G.Shutdown()
		syncShutdownState(r.G.Snapshot(time.Now()).FrozenPIDs)
	}()
	changes := netwatch.Changes(r.ctx)
	last := time.Now()
	r.G.Step(last)
	for {
		select {
		case <-r.ctx.Done():
			return
		case <-changes:
			if now := time.Now(); now.Sub(last) >= 100*time.Millisecond {
				r.G.Step(now)
				last = now
			}
		case now := <-t.C:
			r.G.Step(now)
			last = now
		case res := <-r.results:
			r.G.HandleProbe(time.Now(), res)
		case now := <-cp.C:
			r.reloadIfEdited(now)
		case <-hb.C:
			TouchState()
		}
	}
}

// State is what `sator-gate status` reads from state.json.
type State struct {
	Updated    time.Time         `json:"updated"`
	Status     string            `json:"status"`
	Line       string            `json:"line"`
	IP         string            `json:"ip"`
	Country    string            `json:"country"`
	Allowed    bool              `json:"allowed"`
	Apps       []string          `json:"running_apps"`
	Frozen     int               `json:"frozen"`
	FrozenPIDs []guard.FrozenPID `json:"frozen_pids,omitempty"`
	PID        int               `json:"pid"`
	Paused     bool              `json:"paused"`
	ConfigLoc  string            `json:"config"`
}

var stateMu sync.Mutex

func WriteState(s State) {
	stateMu.Lock()
	defer stateMu.Unlock()
	s.Updated = time.Now()
	s.PID = os.Getpid()
	s.ConfigLoc = ConfigPath()
	_ = os.MkdirAll(filepath.Dir(StatePath()), 0o700)
	b, _ := json.MarshalIndent(s, "", "  ")
	tmp := StatePath() + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil {
		_ = os.Chmod(tmp, 0o600)
		_ = os.Rename(tmp, StatePath())
	}
}

// TouchState refreshes the heartbeat timestamp of state.json even when network state hasn't changed.
func TouchState() {
	stateMu.Lock()
	defer stateMu.Unlock()
	b, err := os.ReadFile(StatePath())
	if err != nil {
		return
	}
	var s State
	if json.Unmarshal(b, &s) != nil || s.PID != os.Getpid() {
		return
	}
	s.Updated = time.Now()
	out, _ := json.MarshalIndent(s, "", "  ")
	tmp := StatePath() + ".tmp"
	if os.WriteFile(tmp, out, 0o600) == nil {
		_ = os.Chmod(tmp, 0o600)
		_ = os.Rename(tmp, StatePath())
	}
}

func ReadState() (State, error) {
	var s State
	b, err := os.ReadFile(StatePath())
	if err != nil {
		return s, err
	}
	return s, json.Unmarshal(b, &s)
}

func syncShutdownState(remaining []guard.FrozenPID) {
	stateMu.Lock()
	defer stateMu.Unlock()
	b, err := os.ReadFile(StatePath())
	if err != nil {
		return
	}
	var s State
	if json.Unmarshal(b, &s) != nil || s.PID != os.Getpid() {
		return
	}
	s.Updated = time.Now()
	s.Frozen = len(remaining)
	s.FrozenPIDs = remaining
	out, _ := json.MarshalIndent(s, "", "  ")
	tmp := StatePath() + ".tmp"
	if os.WriteFile(tmp, out, 0o600) == nil {
		_ = os.Chmod(tmp, 0o600)
		_ = os.Rename(tmp, StatePath())
	}
}
