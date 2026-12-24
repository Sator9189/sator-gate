package guard

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/sator/sator-gate/internal/config"
	"github.com/sator/sator-gate/internal/procs"
)

type EventKind int

const (
	EvAutoAllowed EventKind = iota // first run: current IP became the allowed one
	EvNetChanged                   // local network changed
	EvIPChanged                    // public IP changed
	EvOffline                      // internet is gone
	EvOnline                       // internet is back
	EvFrozen                       // apps frozen (Reason says why)
	EvResumed                      // allowed IP is back within grace, apps continue
	EvBlocked                      // grace ran out, apps closed
	EvKilledNew                    // an app was started while blocked
	EvUnblocked                    // allowed IP is back after a block
	EvPaused
	EvUnpaused
	EvAllowedIP
	EvAllowedCountry
	EvDNSLeak   // DNS resolver is elsewhere than the VPN (dns_check: warn)
	EvTrusted   // on a trusted network (or it was just added)
	EvIntelWarn // IP reputation or timezone warning (ip_intel_mode: warn)
	EvPACWarn   // PAC / WPAD auto-proxy is active; routing depends on an external script
	EvDirectWarn
)

// FrozenPID records a process frozen by SATOR Gate so crash recovery only resumes owned stops.
type FrozenPID struct {
	PID   int   `json:"pid"`
	Start int64 `json:"start"`
}

type Event struct {
	At                                  time.Time
	Kind                                EventKind
	Reason                              Reason
	IP, Country                         string
	DirectIP, DirectCountry             string
	IP6, Country6                       string
	Others                              []string
	DNS, DNSCountry                     string
	RouteService, RouteIP, RouteCountry string
	PAC                                 string
	Intel                               IntelInfo
	Network                             string
	Apps                                []string
	Dur                                 time.Duration
	Notify                              bool // worth a system notification, not just a line in the history
}

// GroupState is one set of apps sharing rules, for the panel.
type GroupState struct {
	Key        string // "" for the shared rules
	Apps       []string
	Status     Status
	Reason     Reason
	DirectOnly bool
	GraceLeft  time.Duration
	Running    []string
	Frozen     int
	EnforceErr string
}

type Snapshot struct {
	Status                  Status // the worst of the groups
	Reason                  Reason
	IP, Country             string
	DirectIP, DirectCountry string
	DirectWarning           bool
	DirectIPChanged         bool
	PrevDirectIP            string
	Proxy                   string // active OS system proxy URL, if any
	PAC                     string // active OS PAC URL (or "inline"/"wpad"), if any
	IP6, Country6           string
	IP6Failed               bool     // IPv6 check was enabled, but all IPv6 probes failed/timed out
	Others                  []string // addresses other IP services reported
	DNS, DNSCountry         string
	DNSLeak                 bool
	Routes                  []RouteResult
	Intel                   IntelInfo
	EnforceErr              string
	ConfigReadOnly          bool
	NetID                   string
	Network                 string // name of the trusted network we're on, if any
	TrustedSuppressed       string // saved trusted network name currently ignored (VPN active, geo-blocked, or unconfirmed exit)
	CanTrust                bool   // true when the current physical router can safely be added to trusted_networks
	TrustBlock              string // "", "no_router", "already_trusted", "vpn_active", "unverified_ip", "geo_blocked"
	Offline                 bool
	Checking                bool
	AllowedNow              bool          // the shared rules allow the current network
	GraceLeft               time.Duration // shortest time until apps are closed
	PausedUntil             time.Time     // zero if not paused
	Running                 []procs.Proc  // protected apps' processes right now
	Frozen                  int
	FrozenPIDs              []FrozenPID       // processes stopped by SATOR Gate itself
	FrozenApps              map[string]bool   // AppIDs that have at least one actually frozen process
	EnforceErrApps          map[string]string // AppID -> last Freeze/Resume/Close/Kill error
	Groups                  []GroupState
	Counters                Counters
	Config                  *config.Config
	History                 []Event
}

func (g *Guard) snapshot(now time.Time) Snapshot {
	s := Snapshot{
		Status: OK,
		IP:     g.ip, Country: g.country, DirectIP: g.directIP, DirectCountry: g.directCountry,
		Proxy: g.proxy, PAC: g.pac,
		IP6: g.ip6, Country6: g.cc6, IP6Failed: g.ip6Failed, Others: append([]string(nil), g.others...),
		DNS: g.dns, DNSCountry: g.dnsCC, Routes: append([]RouteResult(nil), g.routes...), Intel: g.intel,
		EnforceErr: g.enforceErr, ConfigReadOnly: g.d.ConfigReadOnly, NetID: g.netID,
		Offline: g.offline, Checking: g.probing,
		FrozenApps:     map[string]bool{},
		EnforceErrApps: map[string]string{},
		Counters:       g.counters,
		Config:         g.cfg.Clone(),
		History:        append([]Event(nil), g.history...),
	}
	s.CanTrust, s.TrustBlock, s.TrustedSuppressed = g.trustStatus()
	if n, ok := g.cfg.Trusted(g.netID); ok && s.TrustBlock == "already_trusted" {
		if n.Name != "" {
			s.Network = n.Name
		} else {
			s.Network = n.ID
		}
	}
	s.DNSLeak = !g.cfg.SplitMode && g.cfg.DNSCheck != "off" && s.Network == "" && g.dnsLeak(g.cfg.Allow)
	if g.paused(now) {
		s.PausedUntil = g.pausedUntil
	}
	if len(g.ownedStops) > 0 {
		s.FrozenPIDs = make([]FrozenPID, 0, len(g.ownedStops))
		for pid, start := range g.ownedStops {
			s.FrozenPIDs = append(s.FrozenPIDs, FrozenPID{PID: pid, Start: start})
		}
		sort.Slice(s.FrozenPIDs, func(i, j int) bool { return s.FrozenPIDs[i].PID < s.FrozenPIDs[j].PID })
	}
	anyTargets := false
	for _, gr := range g.groups {
		if len(gr.tgts) > 0 {
			anyTargets = true
			break
		}
	}
	s.Frozen = len(s.FrozenPIDs)
	first := true
	for _, gr := range g.groups {
		gs := GroupState{Key: gr.key, Apps: gr.names(), Status: gr.status, Reason: gr.reason, DirectOnly: gr.directOnly, Frozen: len(gr.frozen), EnforceErr: gr.enforceErr}
		if g.cfg.DirectCheck == "warn" && !s.Paused() && !s.Offline && s.Network == "" && g.directLeak(gr) {
			s.DirectWarning = true
		}
		if gr.enforceErr != "" && s.EnforceErr == "" {
			s.EnforceErr = gr.enforceErr
		}
		for _, p := range gr.frozen {
			s.FrozenApps[p.AppID] = true
		}
		for _, p := range gr.running {
			if p.Stopped && g.ownsStop(p) {
				s.FrozenApps[p.AppID] = true
			}
		}
		for id, msg := range gr.failedApps {
			s.EnforceErrApps[id] = msg
		}
		if gr.status == Suspect {
			gs.GraceLeft = g.cfg.Grace.D()
			if !gr.awaitingProbe && !g.onboardingWaiting {
				gs.GraceLeft = max(0, gs.GraceLeft-now.Sub(gr.since))
			}
		}
		gs.Running = procs.AppNames(gr.running)
		s.Running = append(s.Running, gr.running...)

		hasEgress := g.ip != "" || g.hasLiveCountryOnlyRoute()
		if gr.key == "" {
			why := g.verdict(gr)
			s.AllowedNow = hasEgress && !g.offline && (why == NoReason || (why == DirectLeak && gr.directOnly))
		}
		if gr.key == "" && len(gr.tgts) == 0 && anyTargets {
			s.Groups = append(s.Groups, gs)
			continue
		}
		if first || worse(gr.status, s.Status) || (gr.status == Suspect && s.Status == Suspect && gs.GraceLeft < s.GraceLeft) {
			s.Status, s.Reason, s.GraceLeft = gr.status, gr.reason, gs.GraceLeft
			first = false
		}
		s.Groups = append(s.Groups, gs)
	}
	for _, p := range g.pendingResume {
		if p.AppID != "" {
			s.FrozenApps[p.AppID] = true
		}
	}
	if len(g.groups) > 1 && len(g.groups[0].tgts) == 0 {
		s.AllowedNow = (g.ip != "" || g.hasLiveCountryOnlyRoute()) && !g.offline && s.Status == OK
	}
	if g.cfg.SplitMode && g.directIPChanged && !s.AllowedNow && !s.Paused() {
		s.DirectIPChanged = true
		s.PrevDirectIP = g.prevDirectIP
	}
	return s
}

// Paused reports whether protection is paused.
func (s Snapshot) Paused() bool { return !s.PausedUntil.IsZero() }

// Allowed reports whether the shared rules allow the current network.
func (s Snapshot) Allowed() bool { return s.AllowedNow }

// key changes whenever something visible in the menu changes (the grace countdown by the second).
func (s Snapshot) key() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%d|%d|%s|%s|%s|%s|%t|%v|%s|%s|%s|%t|%d|%d|%d|%d|%v|%d|", s.Status, s.Reason, s.IP, s.Country, s.IP6, s.Country6, s.IP6Failed,
		s.Others, s.DNS, s.DNSCountry, s.Network, s.Offline, int(s.GraceLeft.Seconds()), s.Frozen, len(s.FrozenApps), len(s.EnforceErrApps), s.PausedUntil.Unix(), len(s.Running))
	for _, gr := range s.Groups {
		fmt.Fprintf(&b, "%d%d%t%d%v;", gr.Status, gr.Reason, gr.DirectOnly, int(gr.GraceLeft.Seconds()), gr.Running)
	}
	fmt.Fprintf(&b, "|%v|%v|%v|%v|%v|%v|%t|%t|%t|%t|%s|%t|%t|%s|%s|%s|%s|%t|%s|%s|%t|%s|%t|%d",
		s.Config.Allow, s.Config.Apps, len(s.Config.CustomApps), s.Config.AppRules, s.Config.TrustedNetworks, s.Routes,
		s.Config.NeverClose, s.Config.RouteCheck, s.Config.SplitMode, s.Config.IPIntelCheck, s.Config.IPIntelMode,
		s.Config.Sound, s.Config.TelegramActions, s.Config.MenuBar,
		s.Proxy, s.PAC,
		s.DirectIP, s.DirectIPChanged, s.PrevDirectIP, s.Intel.Risk, s.Intel.TZMismatch, s.EnforceErr, s.ConfigReadOnly, len(s.FrozenPIDs))
	fmt.Fprintf(&b, "|%s|%t|%t|%s|%s", s.Config.DirectCheck, s.DirectWarning, s.CanTrust, s.TrustBlock, s.TrustedSuppressed)
	return b.String()
}
