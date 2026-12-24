package guard

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/sator/sator-gate/internal/config"
	"github.com/sator/sator-gate/internal/procs"
)

// fakeProcs records what the guard did to each process.
type fakeProcs struct {
	procs     []procs.Proc
	frozen    map[int]bool
	closed    map[int]bool
	killed    map[int]bool
	freezes   map[int]int
	resumes   map[int]int
	listErr   error
	freezeErr error
	resumeErr error
	closeErr  error
	killErr   error
}

func newFakeProcs(ps ...procs.Proc) *fakeProcs {
	return &fakeProcs{
		procs: ps, frozen: map[int]bool{}, closed: map[int]bool{}, killed: map[int]bool{},
		freezes: map[int]int{}, resumes: map[int]int{},
	}
}

func (f *fakeProcs) List() ([]procs.Proc, error) {
	if f.listErr != nil {
		return nil, f.listErr
	}
	return f.procs, nil
}
func (f *fakeProcs) Freeze(p procs.Proc) error {
	if f.freezeErr != nil {
		return f.freezeErr
	}
	f.frozen[p.PID] = true
	f.freezes[p.PID]++
	for i := range f.procs {
		if f.procs[i].PID == p.PID && f.procs[i].StopKnown {
			f.procs[i].Stopped = true
		}
	}
	return nil
}
func (f *fakeProcs) Resume(p procs.Proc) error {
	if f.resumeErr != nil {
		return f.resumeErr
	}
	f.frozen[p.PID] = false
	f.resumes[p.PID]++
	for i := range f.procs {
		if f.procs[i].PID == p.PID && f.procs[i].StopKnown {
			f.procs[i].Stopped = false
		}
	}
	return nil
}
func (f *fakeProcs) Close(p procs.Proc) error {
	if f.closeErr != nil {
		return f.closeErr
	}
	f.closed[p.PID] = true
	f.frozen[p.PID] = false
	return nil
}
func (f *fakeProcs) Kill(p procs.Proc) error {
	if f.killErr != nil {
		return f.killErr
	}
	f.killed[p.PID] = true
	return nil
}
func (f *fakeProcs) remove(pid int) {
	for i, p := range f.procs {
		if p.PID == pid {
			f.procs = append(f.procs[:i], f.procs[i+1:]...)
			return
		}
	}
}

var claude = procs.Proc{PID: 100, Name: "Claude", Path: "/Applications/Claude.app/Contents/MacOS/Claude"}
var other = procs.Proc{PID: 200, Name: "Safari", Path: "/Applications/Safari.app/Contents/MacOS/Safari"}

type harness struct {
	t       *testing.T
	g       *Guard
	p       *fakeProcs
	now     time.Time
	fp      string
	probes  int
	lastGen uint64
	cancels int
	saveErr error
	saved   *config.Config
	events  []Event
}

func newHarness(t *testing.T, allow ...string) *harness {
	h := &harness{t: t, p: newFakeProcs(claude, other), now: time.Date(2026, 11, 3, 12, 0, 0, 0, time.UTC), fp: "en0=192.168.0.10,utun6=172.19.0.1"}
	cfg := config.Default()
	cfg.Allow.IPs = allow
	if len(allow) > 0 {
		cfg.AllowInitialized = true
	}
	h.g = New(cfg, Deps{
		Fingerprint: func() string { return h.fp },
		StartProbe:  func(gen uint64, _ *config.Config) { h.probes++; h.lastGen = gen },
		CancelProbe: func() { h.cancels++ },
		Procs:       h.p,
		SaveConfig: func(c *config.Config) error {
			if h.saveErr != nil {
				return h.saveErr
			}
			h.saved = c
			return nil
		},
	})
	h.g.OnChange(func(_ Snapshot, evs []Event) { h.events = append(h.events, evs...) })
	return h
}

func (h *harness) step(d time.Duration) { h.now = h.now.Add(d); h.g.Step(h.now) }
func (h *harness) probe(ip, cc string) {
	h.g.HandleProbe(h.now, ProbeResult{IP: ip, Country: cc, Votes: 2})
}
func (h *harness) probeFull(r ProbeResult) { h.g.HandleProbe(h.now, r) }
func (h *harness) offline()                { h.g.HandleProbe(h.now, ProbeResult{Err: errors.New("offline")}) }
func (h *harness) status() Status          { return h.g.Snapshot(h.now).Status }

func (h *harness) want(s Status) {
	h.t.Helper()
	if got := h.status(); got != s {
		h.t.Fatalf("status = %v, want %v", got, s)
	}
}

func (h *harness) had(k EventKind) bool {
	for _, e := range h.events {
		if e.Kind == k {
			return true
		}
	}
	return false
}

func TestFirstRunAllowsCurrentIP(t *testing.T) {
	h := newHarness(t)
	h.step(0)
	if !h.p.frozen[claude.PID] {
		t.Fatal("apps must stay frozen until the first check")
	}
	if h.p.frozen[other.PID] {
		t.Fatal("unrelated app frozen")
	}
	h.probe("64.137.54.87", "NL")
	h.want(OK)
	if h.p.frozen[claude.PID] {
		t.Fatal("claude still frozen after OK")
	}
	if h.saved == nil || len(h.saved.Allow.IPs) != 1 || h.saved.Allow.IPs[0] != "64.137.54.87" {
		t.Fatalf("first IP not saved to config: %+v", h.saved)
	}
	if !h.had(EvAutoAllowed) {
		t.Fatal("no EvAutoAllowed")
	}
}

func TestVPNDropAndReturnWithinGrace(t *testing.T) {
	h := newHarness(t, "64.137.54.87")
	h.step(0)
	h.probe("64.137.54.87", "NL")
	h.want(OK)

	// VPN off: the tunnel interface disappears.
	h.fp = "en0=192.168.0.10"
	h.step(500 * time.Millisecond)
	h.want(Suspect)
	if !h.p.frozen[claude.PID] {
		t.Fatal("claude not frozen on network change")
	}
	h.probe("95.24.1.1", "RU")
	h.want(Suspect)
	if !h.had(EvFrozen) {
		t.Fatal("no EvFrozen for a disallowed IP")
	}

	// VPN back 10 s later: same IP, apps continue.
	h.fp = "en0=192.168.0.10,utun6=172.19.0.1"
	h.step(10 * time.Second)
	h.probe("64.137.54.87", "NL")
	h.want(OK)
	if h.p.frozen[claude.PID] || h.p.closed[claude.PID] {
		t.Fatal("claude must be resumed, not closed")
	}
	if !h.had(EvResumed) {
		t.Fatal("no EvResumed")
	}
}

func TestNetworkBlipWithSameIPIsSilent(t *testing.T) {
	h := newHarness(t, "64.137.54.87")
	h.step(0)
	h.probe("64.137.54.87", "NL")
	h.events = nil
	h.fp = "en0=192.168.0.11,utun6=172.19.0.1"
	h.step(500 * time.Millisecond)
	h.probe("64.137.54.87", "NL")
	h.want(OK)
	for _, e := range h.events {
		if e.Notify {
			t.Fatalf("routine re-check must not notify, got %+v", e)
		}
	}
}

func TestGraceRunsOutThenBlockedThenAutoUnblock(t *testing.T) {
	h := newHarness(t, "64.137.54.87")
	h.g.cfg.NeverClose = false
	h.step(0)
	h.probe("64.137.54.87", "NL")
	h.step(time.Second)
	h.probe("95.24.1.1", "RU")
	h.want(Suspect)

	h.step(21 * time.Second)
	h.want(Blocked)
	if !h.p.closed[claude.PID] {
		t.Fatal("claude not asked to close after grace")
	}
	// Still running after close_timeout: force.
	h.step(6 * time.Second)
	if !h.p.killed[claude.PID] {
		t.Fatal("claude not killed after close_timeout")
	}
	h.p.remove(claude.PID)
	h.step(500 * time.Millisecond)

	// Started again while blocked: killed at once.
	relaunched := procs.Proc{PID: 101, Name: "Claude", Path: claude.Path}
	h.p.procs = append(h.p.procs, relaunched)
	h.step(500 * time.Millisecond)
	if !h.p.killed[101] {
		t.Fatal("relaunch while blocked not killed")
	}
	if !h.had(EvKilledNew) {
		t.Fatal("no EvKilledNew")
	}
	h.p.remove(101)

	h.step(2 * time.Second)
	h.probe("64.137.54.87", "NL")
	h.want(OK)
	if !h.had(EvUnblocked) {
		t.Fatal("no EvUnblocked")
	}
}

func TestCountryAllowList(t *testing.T) {
	h := newHarness(t)
	h.g.cfg.Allow.Countries = []string{"NL"}
	h.step(0)
	h.probe("64.137.54.87", "NL")
	h.want(OK)
	// The VPN rotated to another NL address: still fine.
	h.step(time.Second)
	h.probe("185.10.10.10", "NL")
	h.want(OK)
	h.step(time.Second)
	h.probe("185.10.10.11", "DE")
	h.want(Suspect)
	// Unknown country (lookup failed) is not allowed.
	h.step(time.Second)
	h.probe("185.10.10.12", "")
	h.want(Suspect)
}

func TestOffline(t *testing.T) {
	h := newHarness(t, "64.137.54.87")
	h.step(0)
	h.probe("64.137.54.87", "NL")
	h.want(OK)
	h.step(time.Second)
	// First transient offline on an unchanged tunnel schedules a fast 2s retry without flapping.
	h.offline()
	h.want(OK)
	h.step(2 * time.Second)
	// Second consecutive offline freezes immediately.
	h.offline()
	h.want(Suspect)
	if s := h.g.Snapshot(h.now); s.Reason != Offline || !s.Offline {
		t.Fatalf("snapshot %+v", s)
	}
	h.step(time.Second)
	h.probe("64.137.54.87", "NL")
	h.want(OK)
}

func TestTransientUnconfirmedAntiFlap(t *testing.T) {
	h := newHarness(t, "64.137.54.87")
	h.step(0)
	h.probe("64.137.54.87", "NL")
	h.want(OK)

	// Single low-vote poll on unchanged tunnel with same IP does not flap.
	h.step(time.Second)
	h.probeFull(ProbeResult{IP: "64.137.54.87", Country: "NL", Votes: 1})
	h.want(OK)

	// Consecutive unconfirmed poll freezes immediately.
	h.step(2 * time.Second)
	h.probeFull(ProbeResult{IP: "64.137.54.87", Country: "NL", Votes: 1})
	h.want(Suspect)
	if s := h.g.Snapshot(h.now); s.Reason != Unconfirmed {
		t.Fatalf("expected Unconfirmed after consecutive miss, got %v", s.Reason)
	}

	// Recover back to OK, then verify a foreign IP freezes immediately (never delayed by anti-flap).
	h.step(time.Second)
	h.probe("64.137.54.87", "NL")
	h.want(OK)
	h.step(time.Second)
	h.probeFull(ProbeResult{IP: "95.24.1.1", Country: "RU", Votes: 1})
	h.want(Suspect)
}

func TestOfflineIgnoredWhenDisabled(t *testing.T) {
	h := newHarness(t, "64.137.54.87")
	h.g.cfg.BlockWhenOffline = false
	h.step(0)
	h.offline()
	h.want(OK)
}

func TestAllowCurrentIPFromMenu(t *testing.T) {
	h := newHarness(t, "64.137.54.87")
	h.step(0)
	h.probe("5.5.5.5", "DE")
	h.want(Suspect)
	if !h.g.AllowCurrentIP(h.now) {
		t.Fatal("AllowCurrentIP returned false")
	}
	h.want(OK)
	if h.p.frozen[claude.PID] {
		t.Fatal("still frozen")
	}
	if len(h.saved.Allow.IPs) != 2 {
		t.Fatalf("not saved: %v", h.saved.Allow.IPs)
	}
}

func TestAllowCountryFromMenu(t *testing.T) {
	h := newHarness(t, "64.137.54.87")
	h.step(0)
	h.probe("5.5.5.5", "DE")
	h.g.AllowCurrentCountry(h.now)
	h.want(OK)
	if h.saved.Allow.Countries[0] != "DE" {
		t.Fatal("country not saved")
	}
}

func TestPause(t *testing.T) {
	h := newHarness(t, "64.137.54.87")
	h.step(0)
	h.probe("5.5.5.5", "DE")
	h.want(Suspect)
	h.g.Pause(h.now, 15*time.Minute)
	h.want(OK)
	if h.p.frozen[claude.PID] {
		t.Fatal("frozen during pause")
	}
	// Network changes during the pause do nothing.
	h.fp = "en0=10.0.0.2"
	h.step(time.Second)
	h.probe("5.5.5.5", "DE")
	h.want(OK)
	// Pause ends: protection is back.
	h.step(15 * time.Minute)
	h.probe("5.5.5.5", "DE")
	h.want(Suspect)
}

func TestShutdownResumes(t *testing.T) {
	h := newHarness(t, "64.137.54.87")
	h.step(0)
	h.probe("5.5.5.5", "DE")
	h.g.Shutdown()
	if h.p.frozen[claude.PID] {
		t.Fatal("left frozen on shutdown")
	}
}

func TestToggleApp(t *testing.T) {
	h := newHarness(t, "64.137.54.87")
	h.step(0)
	h.probe("5.5.5.5", "DE")
	h.g.ToggleApp(h.now, "claude")
	if h.p.frozen[claude.PID] {
		t.Fatal("app removed from protection must be resumed")
	}
	h.g.ToggleApp(h.now, "claude")
	if !h.p.frozen[claude.PID] {
		t.Fatal("app added back must be frozen while suspect")
	}
}

func TestProbeScheduling(t *testing.T) {
	h := newHarness(t, "64.137.54.87")
	h.step(0)
	if h.probes != 1 {
		t.Fatalf("probes = %d", h.probes)
	}
	h.step(time.Second)
	if h.probes != 1 {
		t.Fatal("second probe started while the first is running")
	}
	h.probe("64.137.54.87", "NL")
	h.step(3 * time.Second)
	if h.probes != 1 {
		t.Fatal("probe before check_interval")
	}
	h.step(3 * time.Second)
	if h.probes != 2 {
		t.Fatalf("no probe after check_interval, probes = %d", h.probes)
	}
	h.probe("64.137.54.87", "NL")
	h.fp = "changed"
	h.step(500 * time.Millisecond)
	if h.probes != 3 {
		t.Fatal("network change must trigger an immediate probe")
	}
}

func TestConfigEditResumesWithNotice(t *testing.T) {
	h := newHarness(t, "64.137.54.87")
	h.step(0)
	h.probe("5.5.5.5", "DE")
	c := h.g.cfg.Clone()
	c.Allow.Countries = []string{"DE"}
	h.events = nil
	h.g.SetConfig(h.now, c)
	h.want(OK)
	if h.p.frozen[claude.PID] {
		t.Fatal("still frozen")
	}
	if !h.had(EvResumed) {
		t.Fatal("allowing via config.yaml must say the app is running again")
	}
}

func TestIPv6Leak(t *testing.T) {
	h := newHarness(t)
	h.g.cfg.Allow.Countries = []string{"NL"}
	h.step(0)
	// The VPN tunnels IPv4 only; IPv6 goes out directly from Russia.
	h.probeFull(ProbeResult{IP: "64.137.54.87", Country: "NL", Votes: 2, IP6: "2a02:2698:1:2::5", Country6: "RU"})
	h.want(Suspect)
	if s := h.g.Snapshot(h.now); s.Reason != IPv6Leak || s.Allowed() {
		t.Fatalf("reason = %v, allowed = %v", s.Reason, s.Allowed())
	}
	if !h.p.frozen[claude.PID] {
		t.Fatal("not frozen on IPv6 leak")
	}
	// IPv6 through the VPN too: fine.
	h.step(time.Second)
	h.probeFull(ProbeResult{IP: "64.137.54.87", Country: "NL", Votes: 2, IP6: "2a0e:1c80:1::7", Country6: "NL"})
	h.want(OK)
	// IPv6 check off: the leak is ignored.
	h.g.cfg.CheckIPv6 = false
	h.step(time.Second)
	h.probeFull(ProbeResult{IP: "64.137.54.87", Country: "NL", Votes: 2, IP6: "2a02:2698:1:2::5", Country6: "RU"})
	h.want(OK)
}

func TestFirstRunAllowsIPv6Network(t *testing.T) {
	h := newHarness(t)
	h.step(0)
	h.probeFull(ProbeResult{IP: "64.137.54.87", Country: "NL", Votes: 2, IP6: "2a0e:1c80:1:2:aaaa:bbbb:cccc:dddd", Country6: "NL"})
	h.want(OK)
	if got := h.saved.Allow.IPs; len(got) != 2 || got[1] != "2a0e:1c80:1:2::/64" {
		t.Fatalf("allowed = %v", got)
	}
	// A new privacy address in the same /64 is still allowed.
	h.step(time.Second)
	h.probeFull(ProbeResult{IP: "64.137.54.87", Country: "NL", Votes: 2, IP6: "2a0e:1c80:1:2:1111:2222:3333:4444"})
	h.want(OK)
}

func TestUnconfirmedIP(t *testing.T) {
	h := newHarness(t, "64.137.54.87")
	h.step(0)
	// Only one service answered: not enough to unfreeze.
	h.probeFull(ProbeResult{IP: "64.137.54.87", Country: "NL", Votes: 1})
	h.want(Suspect)
	if h.g.Snapshot(h.now).Reason != Unconfirmed {
		t.Fatal("want Unconfirmed")
	}
	// Two agree, but a third saw another address: looks like a leak.
	h.step(time.Second)
	h.probeFull(ProbeResult{IP: "64.137.54.87", Country: "NL", Votes: 2, Others: []string{"95.24.1.1"}})
	h.want(Suspect)
	h.step(time.Second)
	h.probe("64.137.54.87", "NL")
	h.want(OK)
	// With a single self-hosted service, one answer is enough.
	h.g.cfg.IPServices = []string{"https://ip.example.com"}
	h.step(10 * time.Second)
	h.probeFull(ProbeResult{IP: "64.137.54.87", Country: "NL", Votes: 1})
	h.want(OK)
}

var cursor = procs.Proc{PID: 300, Name: "Cursor", Path: "/Applications/Cursor.app/Contents/MacOS/Cursor"}

func TestPerAppRules(t *testing.T) {
	h := newHarness(t, "64.137.54.87")
	h.p.procs = append(h.p.procs, cursor)
	c := h.g.cfg.Clone()
	c.Apps = []string{"claude", "cursor"}
	c.AppRules = map[string]config.Allow{"cursor": {Countries: []string{"DE"}}}
	h.g.SetConfig(h.now, c)
	h.step(0)
	h.probe("64.137.54.87", "NL")
	h.want(Suspect) // Cursor's own rule doesn't allow NL
	if h.p.frozen[claude.PID] || !h.p.frozen[cursor.PID] {
		t.Fatalf("claude frozen=%v cursor frozen=%v", h.p.frozen[claude.PID], h.p.frozen[cursor.PID])
	}
	// The VPN moves to Germany: Cursor's rule fits, the shared one doesn't.
	h.step(time.Second)
	h.probe("85.10.1.1", "DE")
	if !h.p.frozen[claude.PID] || h.p.frozen[cursor.PID] {
		t.Fatal("rules not applied per app")
	}
	s := h.g.Snapshot(h.now)
	if len(s.Groups) != 2 || s.Groups[1].Key != "cursor" || s.Groups[1].Status != OK || s.Groups[0].Status != Suspect {
		t.Fatalf("groups %+v", s.Groups)
	}
	// Removing the rule puts Cursor back under the shared list; nothing stays frozen by accident.
	c = h.g.cfg.Clone()
	delete(c.AppRules, "cursor")
	h.g.SetConfig(h.now, c)
	if s := h.g.Snapshot(h.now); len(s.Groups) != 1 {
		t.Fatalf("groups after removing the rule: %d", len(s.Groups))
	}
	if !h.p.frozen[cursor.PID] {
		t.Fatal("cursor must now follow the shared (frozen) state")
	}
}

func TestTrustedNetwork(t *testing.T) {
	h := newHarness(t, "64.137.54.87")
	h.step(0)
	// At home, no VPN: Dutch IP, but the router is trusted.
	h.probeFull(ProbeResult{IP: "203.0.113.1", Country: "NL", Votes: 2, NetID: "aa:bb:cc:dd:ee:ff"})
	h.want(Suspect)
	if !h.g.TrustCurrentNetwork(h.now, "Дом") {
		t.Fatal("TrustCurrentNetwork")
	}
	h.want(OK)
	if h.saved.TrustedNetworks[0].Name != "Дом" || h.g.Snapshot(h.now).Network != "Дом" {
		t.Fatal("not saved")
	}
	// Leaving home: another router with the same Dutch IP restores protection.
	h.step(time.Second)
	h.probeFull(ProbeResult{IP: "203.0.113.1", Country: "NL", Votes: 2, NetID: "11:22:33:44:55:66"})
	h.want(Suspect)
}

func TestDNSLeak(t *testing.T) {
	h := newHarness(t, "64.137.54.87")
	h.step(0)
	leak := ProbeResult{IP: "64.137.54.87", Country: "NL", Votes: 2, DNS: "95.24.0.53", DNSCountry: "RU"}
	h.probeFull(leak)
	h.want(OK) // warn by default: notify, don't freeze
	if !h.had(EvDNSLeak) || !h.g.Snapshot(h.now).DNSLeak {
		t.Fatal("no DNS leak warning")
	}
	h.events = nil
	h.step(5 * time.Second)
	h.probeFull(leak)
	if h.had(EvDNSLeak) {
		t.Fatal("warned twice for the same network")
	}
	h.g.cfg.DNSCheck = "block"
	h.step(5 * time.Second)
	h.probeFull(leak)
	h.want(Suspect)
	if h.g.Snapshot(h.now).Reason != DNSLeak {
		t.Fatal("want DNSLeak")
	}
	// DNS through the VPN: fine.
	h.step(time.Second)
	h.probeFull(ProbeResult{IP: "64.137.54.87", Country: "NL", Votes: 2, DNS: "1.1.1.1", DNSCountry: "NL"})
	h.want(OK)
}

func TestCounters(t *testing.T) {
	h := newHarness(t, "64.137.54.87")
	h.step(0)
	h.probe("64.137.54.87", "NL")
	h.step(time.Second)
	h.probe("95.24.1.1", "RU")
	h.step(time.Second)
	h.step(time.Second)
	h.probe("64.137.54.87", "NL")
	c := h.g.Snapshot(h.now).Counters
	if c.Freezes != 1 || c.Saves != 1 || c.FrozenSeconds < 1.5 {
		t.Fatalf("%+v", c)
	}
}

func TestRemovingRuleResumesWithNotice(t *testing.T) {
	h := newHarness(t, "64.137.54.87")
	h.p.procs = append(h.p.procs, cursor)
	c := h.g.cfg.Clone()
	c.Apps = []string{"claude", "cursor"}
	c.AppRules = map[string]config.Allow{"cursor": {Countries: []string{"DE"}}}
	h.g.SetConfig(h.now, c)
	h.step(0)
	h.probe("64.137.54.87", "NL")
	if !h.p.frozen[cursor.PID] {
		t.Fatal("cursor should be frozen by its rule")
	}
	h.events = nil
	c = h.g.cfg.Clone()
	delete(c.AppRules, "cursor")
	h.g.SetConfig(h.now, c)
	if h.p.frozen[cursor.PID] || !h.had(EvResumed) {
		t.Fatalf("cursor frozen=%v, resumed event=%v", h.p.frozen[cursor.PID], h.had(EvResumed))
	}
}

// A frozen app quit and its PID went to a new copy of the app: the new one is frozen too.
func TestReusedPIDIsFrozenAgain(t *testing.T) {
	h := newHarness(t, "64.137.54.87")
	h.step(0)
	h.probe("64.137.54.87", "NL")
	h.fp = "en0=192.168.0.10"
	h.step(500 * time.Millisecond)
	h.probe("95.24.1.1", "RU")
	if !h.p.frozen[claude.PID] {
		t.Fatal("claude not frozen")
	}
	h.p.remove(claude.PID)
	h.p.frozen[claude.PID] = false
	fresh := claude
	fresh.Start = 7
	h.p.procs = append(h.p.procs, fresh)
	h.step(500 * time.Millisecond)
	if !h.p.frozen[claude.PID] {
		t.Fatal("new process with a reused PID was left running")
	}
}

func TestNeverCloseStaysFrozen(t *testing.T) {
	h := newHarness(t, "64.137.54.87")
	h.step(0)
	h.probe("64.137.54.87", "NL")
	h.step(time.Second)
	h.probe("95.24.1.1", "RU")
	h.want(Suspect)

	h.step(30 * time.Second)
	h.want(Suspect)
	if h.p.closed[claude.PID] || h.p.killed[claude.PID] {
		t.Fatal("app must not be closed or killed when never_close is true")
	}
	if !h.p.frozen[claude.PID] {
		t.Fatal("app must remain frozen")
	}

	h.step(2 * time.Second)
	h.probe("64.137.54.87", "NL")
	h.want(OK)
	if h.p.frozen[claude.PID] {
		t.Fatal("app must resume once allowed IP returns")
	}
}

func TestRouteBypass(t *testing.T) {
	h := newHarness(t)
	h.g.cfg.Allow.Countries = []string{"US"}
	h.step(0)
	h.probeFull(ProbeResult{
		IP: "64.49.12.139", Country: "US", Votes: 2,
		Routes: []RouteResult{{Service: "Claude", IP: "95.24.1.1", Country: "RU"}},
	})
	h.want(Suspect)
	s := h.g.Snapshot(h.now)
	if s.Reason != RouteBypass || !h.p.frozen[claude.PID] {
		t.Fatalf("expected RouteBypass freeze, got reason=%v frozen=%v", s.Reason, h.p.frozen[claude.PID])
	}

	h.step(time.Second)
	h.probeFull(ProbeResult{
		IP: "64.49.12.139", Country: "US", Votes: 2,
		Routes: []RouteResult{{Service: "Claude", IP: "64.49.12.139", Country: "US"}},
	})
	h.want(OK)

	h.g.cfg.RouteCheck = false
	h.step(time.Second)
	h.probeFull(ProbeResult{
		IP: "64.49.12.139", Country: "US", Votes: 2,
		Routes: []RouteResult{{Service: "Claude", IP: "95.24.1.1", Country: "RU"}},
	})
	h.want(OK)
}

func TestSplitModeAllowsDirectHomeIPAndGuardsAIRoutes(t *testing.T) {
	h := newHarness(t)
	h.g.cfg.Allow.Countries = []string{"US"}
	h.g.cfg.AllowInitialized = true
	h.g.cfg.SplitMode = true
	h.step(0)

	// Only 1 of 3 AI routes responded while min_agree=2: must NOT unlock.
	h.probeFull(ProbeResult{
		IP: "64.49.12.139", Country: "US", DirectIP: "120.85.10.1", DirectCountry: "CN", Votes: 1,
		Routes: []RouteResult{
			{Service: "Claude", IP: "64.49.12.139", Country: "US"},
			{Service: "ChatGPT", Error: true},
			{Service: "Perplexity", Error: true},
		},
	})
	h.want(Suspect)
	if s := h.g.Snapshot(h.now); s.Reason != Unconfirmed {
		t.Fatalf("expected Unconfirmed for 1/3 routes when min_agree=2, got %v", s.Reason)
	}

	// Regular traffic goes direct from China/Russia, while 2/3 AI routes agree on US VPN.
	h.step(time.Second)
	h.probeFull(ProbeResult{
		IP:            "64.49.12.139",
		Country:       "US",
		DirectIP:      "120.85.10.1",
		DirectCountry: "CN",
		Votes:         2,
		Routes: []RouteResult{
			{Service: "Claude", IP: "64.49.12.139", Country: "US"},
			{Service: "ChatGPT", IP: "64.49.12.139", Country: "US"},
			{Service: "Perplexity", Error: true},
		},
		Intel: IntelInfo{ISP: "Comcast Cable", Risk: "low"},
	})
	h.want(OK)
	if h.p.frozen[claude.PID] {
		t.Fatal("split_mode must allow running when AI routes meet quorum in allowed country")
	}

	// If one AI route leaks to CN/RU, split_mode must immediately pause.
	h.step(time.Second)
	h.probeFull(ProbeResult{
		IP:            "64.49.12.139",
		Country:       "US",
		DirectIP:      "120.85.10.1",
		DirectCountry: "CN",
		Votes:         2,
		Others:        []string{"120.85.10.1"},
		Routes: []RouteResult{
			{Service: "Claude", IP: "64.49.12.139", Country: "US"},
			{Service: "ChatGPT", IP: "120.85.10.1", Country: "CN"},
		},
	})
	h.want(Suspect)
	if s := h.g.Snapshot(h.now); s.Reason != RouteBypass || !h.p.frozen[claude.PID] {
		t.Fatalf("expected RouteBypass in split_mode, got reason=%v frozen=%v", s.Reason, h.p.frozen[claude.PID])
	}
}

func TestRejectedIPDoesNotAutoAllowAgain(t *testing.T) {
	h := newHarness(t)
	h.step(0)
	h.probe("82.10.20.30", "DE")
	h.want(OK) // non-blocked jurisdiction auto-allowed when no GUI onboarding wait is wired

	// User clicks "No, not VPN": clears allow list and marks initialized.
	if err := h.g.Update(h.now, func(c *config.Config) {
		c.Allow = config.Allow{}
		c.AllowInitialized = true
	}); err != nil {
		t.Fatal(err)
	}
	h.want(Suspect)

	// Next probe with the same IP must NOT re-allow it.
	h.step(2 * time.Second)
	h.probe("82.10.20.30", "DE")
	h.want(Suspect)
	if !h.g.Snapshot(h.now).Config.Allow.IsEmpty() {
		t.Fatal("rejected IP was auto-allowed again")
	}
}

func TestFirstRunDoesNotAutoAllowUnconfirmed(t *testing.T) {
	h := newHarness(t)
	h.step(0)
	h.probeFull(ProbeResult{IP: "95.24.1.1", Country: "RU", Votes: 1})
	h.want(Suspect)
	if !h.g.Snapshot(h.now).Config.Allow.IsEmpty() {
		t.Fatal("unconfirmed IP must not be auto-allowed on first run")
	}
	h.step(time.Second)
	h.probeFull(ProbeResult{IP: "95.24.1.1", Country: "RU", Votes: 2, Others: []string{"1.2.3.4"}})
	h.want(Suspect)
	if !h.g.Snapshot(h.now).Config.Allow.IsEmpty() {
		t.Fatal("split/disagreeing IP must not be auto-allowed on first run")
	}
}

func TestStaleProbeDroppedAfterNetworkChange(t *testing.T) {
	h := newHarness(t, "64.137.54.87")
	h.step(0)
	gen1 := h.lastGen
	h.probeFull(ProbeResult{Gen: gen1, IP: "64.137.54.87", Country: "NL", Votes: 2})
	h.want(OK)

	// Trigger a periodic probe on the allowed network.
	h.step(6 * time.Second)
	staleGen := h.lastGen

	// Network drops before staleGen finishes; guard freezes immediately and cancels old probe.
	h.fp = "en0=192.168.0.10"
	h.step(100 * time.Millisecond)
	h.want(Suspect)
	if h.cancels == 0 {
		t.Fatal("expected CancelProbe to be called on network change")
	}
	newGen := h.lastGen
	if newGen == staleGen {
		t.Fatalf("expected new probe generation after network change, still %d", newGen)
	}

	// Late arrival of the old allowed result must be ignored and MUST NOT resume apps.
	h.probeFull(ProbeResult{Gen: staleGen, IP: "64.137.54.87", Country: "NL", Votes: 2})
	h.want(Suspect)
	if !h.p.frozen[claude.PID] {
		t.Fatal("stale probe result wrongly resumed protected app")
	}
}

func TestAllRoutesFailedBlocksInNormalMode(t *testing.T) {
	h := newHarness(t, "64.49.12.139")
	h.step(0)
	h.probeFull(ProbeResult{
		IP: "64.49.12.139", Country: "US", Votes: 2,
		Routes: []RouteResult{
			{Service: "Claude", Error: true},
			{Service: "ChatGPT", Error: true},
		},
	})
	h.want(Suspect)
	if s := h.g.Snapshot(h.now); s.Reason != Unconfirmed {
		t.Fatalf("expected Unconfirmed when all AI routes fail, got %v", s.Reason)
	}
}

func TestProcessErrorsReportedAndResumeRetried(t *testing.T) {
	h := newHarness(t, "64.137.54.87")
	h.p.freezeErr = errors.New("operation not permitted")
	h.step(0)
	if s := h.g.Snapshot(h.now); s.EnforceErr == "" {
		t.Fatal("expected EnforceErr when Freeze fails")
	}

	// Now Freeze succeeds, then Resume fails once and succeeds on retry.
	h.p.freezeErr = nil
	h.step(time.Second)
	if !h.p.frozen[claude.PID] {
		t.Fatal("expected app to be frozen")
	}
	h.p.resumeErr = errors.New("temporary failure")
	h.probe("64.137.54.87", "NL")
	h.want(OK)
	if !h.p.frozen[claude.PID] {
		t.Fatal("process must stay tracked as frozen when Resume fails")
	}
	if s := h.g.Snapshot(h.now); s.EnforceErr == "" {
		t.Fatal("expected EnforceErr when Resume fails")
	}
	// Clear error and run next Step: Resume must retry and succeed.
	h.p.resumeErr = nil
	h.step(time.Second)
	if h.p.frozen[claude.PID] {
		t.Fatal("expected failed Resume to be retried on next Step")
	}
	if s := h.g.Snapshot(h.now); s.EnforceErr != "" {
		t.Fatalf("expected EnforceErr cleared after retry, got %q", s.EnforceErr)
	}
}

func TestReadOnlyConfigBlocksSaveAndAutoAllow(t *testing.T) {
	p := newFakeProcs(claude)
	cfg := config.Default()
	cfg.AllowInitialized = true
	saved := false
	g := New(cfg, Deps{
		Fingerprint:    func() string { return "en0=1" },
		StartProbe:     func(uint64, *config.Config) {},
		Procs:          p,
		SaveConfig:     func(*config.Config) error { saved = true; return nil },
		ConfigReadOnly: true,
	})
	now := time.Now()
	g.Step(now)
	g.HandleProbe(now, ProbeResult{IP: "95.24.1.1", Country: "RU", Votes: 2})
	if saved || !g.Snapshot(now).Config.Allow.IsEmpty() {
		t.Fatal("read-only damaged config must never auto-allow or save")
	}
	if err := g.Update(now, func(c *config.Config) { c.NeverClose = false }); err == nil {
		t.Fatal("Update must fail when ConfigReadOnly is true")
	}
	// Repairing config.yaml on disk (loaded via SetConfig) lifts read-only mode.
	repaired := config.Default()
	repaired.Allow.IPs = []string{"64.137.54.87"}
	repaired.AllowInitialized = true
	g.SetConfig(now, repaired)
	if g.Snapshot(now).ConfigReadOnly {
		t.Fatal("SetConfig must clear ConfigReadOnly once valid config is loaded")
	}
	if err := g.Update(now, func(c *config.Config) { c.NeverClose = false }); err != nil {
		t.Fatalf("Update after repair failed: %v", err)
	}
}

func TestListCloseKillErrorsAndFrozenAppsSnapshot(t *testing.T) {
	h := newHarness(t, "64.137.54.87")
	h.g.cfg.NeverClose = false
	h.g.cfg.Grace = config.Duration(5 * time.Second)
	h.g.cfg.CloseTimeout = config.Duration(2 * time.Second)

	// List failure surfaces EnforceErr.
	h.p.listErr = errors.New("sysctl failed")
	h.step(0)
	if s := h.g.Snapshot(h.now); s.EnforceErr == "" {
		t.Fatal("expected EnforceErr on List failure")
	}
	h.p.listErr = nil

	// Freeze failure: FrozenApps must stay false and EnforceErrApps must record the app.
	h.p.freezeErr = errors.New("eperm")
	h.step(time.Second)
	s := h.g.Snapshot(h.now)
	if s.FrozenApps["claude"] {
		t.Fatal("FrozenApps must not report claude as frozen when Freeze failed")
	}
	if s.EnforceErrApps["claude"] == "" {
		t.Fatalf("expected EnforceErrApps[claude], got %+v", s.EnforceErrApps)
	}

	// Freeze succeeds -> FrozenApps["claude"] == true.
	h.p.freezeErr = nil
	h.step(time.Second)
	s = h.g.Snapshot(h.now)
	if !s.FrozenApps["claude"] || s.EnforceErr != "" {
		t.Fatalf("expected claude frozen without error, frozen=%v err=%q", s.FrozenApps["claude"], s.EnforceErr)
	}

	// Transition to Blocked with Close error -> recorded in EnforceErr.
	h.probe("95.24.1.1", "RU")
	h.p.closeErr = errors.New("close denied")
	h.step(6 * time.Second)
	h.want(Blocked)
	// Trigger Kill after CloseTimeout with Kill error -> recorded in EnforceErr.
	h.p.killErr = errors.New("kill denied")
	h.step(3 * time.Second)
	s = h.g.Snapshot(h.now)
	if s.EnforceErr == "" || s.EnforceErrApps["claude"] == "" {
		t.Fatalf("expected Kill error recorded, err=%q apps=%+v", s.EnforceErr, s.EnforceErrApps)
	}
}

func TestModeSwitchClearsStaleProbeAndHoldsPause(t *testing.T) {
	h := newHarness(t, "64.137.54.87")
	h.g.cfg.RouteCheck = false
	h.step(0)
	h.probe("64.137.54.87", "NL")
	h.want(OK)

	// Switching to split_mode must clear cached IP/votes from regular IP services
	// and pause apps until fresh AI route probes confirm the new policy.
	if err := h.g.Update(h.now, func(c *config.Config) { c.SplitMode = true }); err != nil {
		t.Fatal(err)
	}
	s := h.g.Snapshot(h.now)
	if s.IP != "" || s.Status != Suspect || !h.p.frozen[claude.PID] {
		t.Fatalf("mode switch must clear old IP and hold pause, got ip=%q status=%v frozen=%v", s.IP, s.Status, h.p.frozen[claude.PID])
	}
}

func TestPendingResumeRetriedWhenAppRemovedFromProtection(t *testing.T) {
	h := newHarness(t, "64.137.54.87")
	h.step(0)
	h.probe("95.24.1.1", "RU")
	h.want(Suspect)
	if !h.p.frozen[claude.PID] {
		t.Fatal("claude should be frozen")
	}
	// Resume fails while removing claude from protected apps.
	h.p.resumeErr = errors.New("eperm")
	if err := h.g.ToggleApp(h.now, "claude"); err != nil {
		t.Fatal(err)
	}
	if !h.p.frozen[claude.PID] {
		t.Fatal("claude is still frozen on OS after Resume error")
	}
	if h.g.Snapshot(h.now).EnforceErr == "" {
		t.Fatal("expected EnforceErr when releaseUntargeted Resume fails")
	}
	// Next Step after error clears must retry Resume and unfreeze claude.
	h.p.resumeErr = nil
	h.step(time.Second)
	if h.p.frozen[claude.PID] {
		t.Fatal("pendingResume did not unfreeze removed app on retry")
	}
}

func TestAllowCurrentIPErrRejectsUnconfirmedAndReportsDiskError(t *testing.T) {
	h := newHarness(t, "64.137.54.87")
	h.step(0)
	h.probeFull(ProbeResult{IP: "95.24.1.1", Country: "RU", Votes: 1, Others: []string{"1.2.3.4"}})
	if err := h.g.AllowCurrentIPErr(h.now); err == nil {
		t.Fatal("AllowCurrentIPErr must reject split/unconfirmed IP")
	}
	h.step(time.Second)
	h.probe("95.24.1.1", "RU")
	h.saveErr = errors.New("read-only fs")
	if err := h.g.AllowCurrentIPErr(h.now); err == nil {
		t.Fatal("AllowCurrentIPErr must surface SaveConfig error")
	}
}

func TestUpdateReturnsSaveErrorWithoutMutatingState(t *testing.T) {
	h := newHarness(t, "64.137.54.87")
	h.saveErr = errors.New("disk full")
	if err := h.g.Update(h.now, func(c *config.Config) { c.SplitMode = true }); err == nil {
		t.Fatal("expected save error from Update")
	}
	if h.g.Snapshot(h.now).Config.SplitMode {
		t.Fatal("in-memory config mutated despite SaveConfig failure")
	}
}

func TestNetworkChangeAndProbeStuckClearMeasurementsAndHoldPause(t *testing.T) {
	h := newHarness(t, "64.137.54.87")
	h.step(0)
	h.probe("64.137.54.87", "NL")
	h.want(OK)

	// Physical network change: must clear cached IP/votes so a non-network config update cannot resume early.
	h.fp = "en0=192.168.1.50"
	h.step(500 * time.Millisecond)
	h.want(Suspect)
	if s := h.g.Snapshot(h.now); s.IP != "" {
		t.Fatalf("expected IP cleared on network change, got %q", s.IP)
	}
	if err := h.g.Update(h.now, func(c *config.Config) { c.MenuBar = "country" }); err != nil {
		t.Fatal(err)
	}
	h.want(Suspect)
	if !h.p.frozen[claude.PID] {
		t.Fatal("non-network setting edit after network change resumed app using stale measurement")
	}

	// Fresh probe restores OK, then next periodic probe gets stuck (>30s): must clear measurements and pause.
	h.probe("64.137.54.87", "NL")
	h.want(OK)
	h.step(6 * time.Second)  // starts periodic probe
	h.step(31 * time.Second) // exceeds probeStuck
	h.want(Suspect)
	if s := h.g.Snapshot(h.now); s.Reason != Unconfirmed || s.IP != "" || !h.p.frozen[claude.PID] {
		t.Fatalf("expected Suspect/Unconfirmed with cleared IP on probeStuck, got status=%v reason=%v ip=%q frozen=%v", s.Status, s.Reason, s.IP, h.p.frozen[claude.PID])
	}
}

func TestIPv6DisagreementAndPerAppRouteFailureAndCloseErrorPreserved(t *testing.T) {
	h := newHarness(t, "64.49.12.139")
	h.p.procs = append(h.p.procs, cursor)
	c := h.g.cfg.Clone()
	c.Apps = []string{"claude", "cursor"}
	c.AppRules = map[string]config.Allow{"cursor": {IPs: []string{"64.49.12.139"}}}
	c.NeverClose = false
	c.Grace = config.Duration(5 * time.Second)
	c.CloseTimeout = config.Duration(10 * time.Second)
	h.g.SetConfig(h.now, c)
	h.step(0)

	// 1. IPv6 disagreement (IP6Others non-empty) must block as Unconfirmed and refuse AllowCurrentIP of disputed IPv6.
	h.probeFull(ProbeResult{
		IP: "64.49.12.139", Country: "US", Votes: 2,
		IP6: "2a0e:1c80:1::1", Country6: "US", IP6Others: []string{"2a02:2698:1::9"},
	})
	h.want(Suspect)
	if s := h.g.Snapshot(h.now); s.Reason != Unconfirmed {
		t.Fatalf("expected Unconfirmed on IPv6 disagreement, got %v", s.Reason)
	}

	// 2. When Claude route fails while ChatGPT/Perplexity succeed, Claude group is Unconfirmed while Cursor group is OK.
	h.step(time.Second)
	h.probeFull(ProbeResult{
		IP: "64.49.12.139", Country: "US", Votes: 2,
		Routes: []RouteResult{
			{Service: "Claude", Error: true},
			{Service: "ChatGPT", IP: "64.49.12.139", Country: "US"},
			{Service: "Perplexity", IP: "64.49.12.139", Country: "US"},
		},
	})
	if !h.p.frozen[claude.PID] || h.p.frozen[cursor.PID] {
		t.Fatalf("expected claude frozen and cursor running when only Claude route failed: claude=%v cursor=%v", h.p.frozen[claude.PID], h.p.frozen[cursor.PID])
	}

	// 3. When grace expires and Close fails in toBlocked, enforceGroup in the same tick must preserve the Close error.
	h.p.closeErr = errors.New("sigterm failed")
	h.step(6 * time.Second)
	s := h.g.Snapshot(h.now)
	if s.EnforceErr == "" || s.EnforceErrApps["claude"] == "" {
		t.Fatalf("Close error from toBlocked was wiped in same tick: err=%q apps=%+v", s.EnforceErr, s.EnforceErrApps)
	}
}

func TestReadOnlyRecoveryPolicyForcesSafeFlags(t *testing.T) {
	p := newFakeProcs(claude)
	unsafeCfg := config.Default()
	unsafeCfg.Allow.IPs = []string{"64.137.54.87"}
	unsafeCfg.TrustedNetworks = []config.TrustedNetwork{{Name: "Home", ID: "aa:bb:cc:dd:ee:ff"}}
	unsafeCfg.BlockWhenOffline = false
	unsafeCfg.NeverClose = false
	unsafeCfg.FreezeOnNetworkChange = false
	g := New(unsafeCfg, Deps{
		Fingerprint:    func() string { return "en0=1" },
		StartProbe:     func(uint64, *config.Config) {},
		Procs:          p,
		ConfigReadOnly: true,
	})
	now := time.Now()
	g.Step(now)
	// Offline error during recovery must NOT unlock apps even if previous config had BlockWhenOffline=false.
	g.HandleProbe(now, ProbeResult{Err: errors.New("offline"), NetID: "aa:bb:cc:dd:ee:ff"})
	s := g.Snapshot(now)
	if s.Status != Suspect || !p.frozen[claude.PID] || !s.Config.NeverClose || !s.Config.BlockWhenOffline {
		t.Fatalf("recovery mode failed to enforce safe policy: status=%v frozen=%v cfg=%+v", s.Status, p.frozen[claude.PID], s.Config)
	}
}

func TestOwnedStopsRespectsCtrlZAndReFreezesExternalSIGCONT(t *testing.T) {
	owned := procs.Proc{PID: 100, Start: 11, Name: "Claude", Path: claude.Path, StopKnown: true, Stopped: true}
	ctrlZ := procs.Proc{PID: 101, Start: 22, Name: "claude", Path: "/usr/local/bin/claude", StopKnown: true, Stopped: true}
	running := procs.Proc{PID: 102, Start: 33, Name: "claude", Path: "/usr/local/bin/claude", StopKnown: true, Stopped: false}
	p := newFakeProcs(owned, ctrlZ, running)

	cfg := config.Default()
	cfg.Allow.IPs = []string{"64.137.54.87"}
	cfg.AllowInitialized = true
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

	g := New(cfg, Deps{
		Fingerprint:       func() string { return "en0=1" },
		StartProbe:        func(uint64, *config.Config) {},
		Procs:             p,
		InitialOwnedStops: map[int]int64{100: 11}, // only PID 100 was frozen by SATOR Gate before crash
	})

	// Startup step + allowed probe -> OK.
	g.Step(now)
	g.HandleProbe(now, ProbeResult{IP: "64.137.54.87", Country: "NL", Votes: 2})
	if s := g.Snapshot(now); s.Status != OK {
		t.Fatalf("expected OK, got %v", s.Status)
	}
	// Owned crash-frozen process (PID 100) must be resumed; user Ctrl+Z process (PID 101) must NEVER be resumed!
	if p.procs[0].Stopped {
		t.Fatal("owned stop PID 100 was not resumed")
	}
	if !p.procs[1].Stopped || p.resumes[101] != 0 || p.freezes[101] != 0 {
		t.Fatalf("user Ctrl+Z process PID 101 was touched: stopped=%v resumes=%d freezes=%d", p.procs[1].Stopped, p.resumes[101], p.freezes[101])
	}
	if g.Snapshot(now).FrozenApps["claude"] {
		t.Fatal("user Ctrl+Z process must not mark FrozenApps[claude]=true")
	}

	// While in OK, user suspends PID 102 with Ctrl+Z -> next Step must NOT wake PID 102.
	p.procs[2].Stopped = true
	now = now.Add(time.Second)
	g.Step(now)
	if !p.procs[2].Stopped || p.resumes[102] > 1 {
		t.Fatalf("Ctrl+Z during OK was resumed by guard: stopped=%v resumes=%d", p.procs[2].Stopped, p.resumes[102])
	}
	// User runs `fg` on PID 102 -> running again.
	p.procs[2].Stopped = false

	// Disallowed IP -> Suspect: PID 100 and PID 102 get frozen and recorded in FrozenPIDs; Ctrl+Z PID 101 remains untouched.
	now = now.Add(time.Second)
	g.HandleProbe(now, ProbeResult{IP: "95.24.1.1", Country: "RU", Votes: 2})
	snap := g.Snapshot(now)
	if snap.Status != Suspect || !p.procs[0].Stopped || !p.procs[2].Stopped {
		t.Fatalf("expected Suspect with active processes frozen, got status=%v p0=%v p2=%v", snap.Status, p.procs[0].Stopped, p.procs[2].Stopped)
	}
	if len(snap.FrozenPIDs) != 2 || snap.FrozenPIDs[0].PID != 100 || snap.FrozenPIDs[1].PID != 102 {
		t.Fatalf("expected FrozenPIDs [100, 102], got %+v", snap.FrozenPIDs)
	}

	// External SIGCONT wakes PID 100 while still in Suspect -> next Step must re-freeze PID 100!
	beforeFreezes := p.freezes[100]
	p.procs[0].Stopped = false
	p.frozen[100] = false
	now = now.Add(500 * time.Millisecond)
	g.Step(now)
	if !p.procs[0].Stopped || p.freezes[100] <= beforeFreezes {
		t.Fatalf("externally woken process in Suspect was not re-frozen: stopped=%v freezes=%d->%d", p.procs[0].Stopped, beforeFreezes, p.freezes[100])
	}

	// Also verify resume(gr) wakes a process in g.running whose stop is owned even if gr.frozen was cleared.
	g.mu.Lock()
	g.groups[0].frozen = map[int]procs.Proc{}
	g.mu.Unlock()
	now = now.Add(time.Second)
	g.HandleProbe(now, ProbeResult{IP: "64.137.54.87", Country: "NL", Votes: 2})
	if p.procs[0].Stopped || p.procs[2].Stopped {
		t.Fatalf("owned stops in gr.running were not resumed on OK: p0=%v p2=%v", p.procs[0].Stopped, p.procs[2].Stopped)
	}
	if !p.procs[1].Stopped {
		t.Fatal("user Ctrl+Z PID 101 must still be stopped after returning to OK")
	}
}

func TestEmptyInitialOwnedStopsOnFreshStartPreservesCtrlZ(t *testing.T) {
	ctrlZ := procs.Proc{PID: 201, Start: 10, Name: "claude", Path: "/usr/local/bin/claude", StopKnown: true, Stopped: true}
	active := procs.Proc{PID: 202, Start: 20, Name: "Claude", Path: claude.Path, StopKnown: true, Stopped: false}
	p := newFakeProcs(ctrlZ, active)

	cfg := config.Default()
	cfg.Allow.IPs = []string{"64.137.54.87"}
	cfg.AllowInitialized = true
	now := time.Date(2026, 12, 1, 13, 0, 0, 0, time.UTC)

	g := New(cfg, Deps{
		Fingerprint:       func() string { return "en0=1" },
		StartProbe:        func(uint64, *config.Config) {},
		Procs:             p,
		InitialOwnedStops: map[int]int64{}, // fresh start with no prior state.json
	})

	// Step in Starting: active PID 202 is frozen and recorded in FrozenPIDs; pre-stopped Ctrl+Z PID 201 gets neither Resume nor ownedStops!
	g.Step(now)
	sStart := g.Snapshot(now)
	if p.resumes[201] != 0 || p.freezes[201] != 0 || !p.procs[0].Stopped {
		t.Fatalf("pre-stopped Ctrl+Z PID 201 was touched in Starting: resumes=%d freezes=%d stopped=%v", p.resumes[201], p.freezes[201], p.procs[0].Stopped)
	}
	if !p.procs[1].Stopped || len(sStart.FrozenPIDs) != 1 || sStart.FrozenPIDs[0].PID != 202 {
		t.Fatalf("expected only active PID 202 in FrozenPIDs during Starting, got %+v (active stopped=%v)", sStart.FrozenPIDs, p.procs[1].Stopped)
	}

	// Transition Starting -> OK: active PID 202 resumes; Ctrl+Z PID 201 remains stopped with zero Resume calls.
	g.HandleProbe(now, ProbeResult{IP: "64.137.54.87", Country: "NL", Votes: 2})
	sOK := g.Snapshot(now)
	if sOK.Status != OK || p.procs[1].Stopped || len(sOK.FrozenPIDs) != 0 {
		t.Fatalf("expected OK with active PID 202 resumed and empty FrozenPIDs, got status=%v p202Stopped=%v frozenPIDs=%+v", sOK.Status, p.procs[1].Stopped, sOK.FrozenPIDs)
	}
	if p.resumes[201] != 0 || !p.procs[0].Stopped {
		t.Fatalf("pre-stopped Ctrl+Z PID 201 was woken on Starting->OK: resumes=%d stopped=%v", p.resumes[201], p.procs[0].Stopped)
	}
}

func TestIPIntelModesInfoWarnAndBlockIncludingAsyncSetIntel(t *testing.T) {
	h := newHarness(t, "64.137.54.87")
	dcIntel := IntelInfo{ISP: "DigitalOcean, LLC", Hosting: true, Risk: "high", RiskReason: "datacenter"}

	// 1. Default mode is "info": datacenter IP does NOT block and does NOT emit EvIntelWarn.
	h.step(0)
	h.probeFull(ProbeResult{IP: "64.137.54.87", Country: "NL", Votes: 2, Intel: dcIntel})
	h.want(OK)
	if h.had(EvIntelWarn) {
		t.Fatal("info mode must not emit EvIntelWarn")
	}

	// 2. Switch to "warn": emits EvIntelWarn once per unique (ip|reason|tz), keeps status OK.
	h.events = nil
	if err := h.g.Update(h.now, func(c *config.Config) { c.IPIntelMode = "warn" }); err != nil {
		t.Fatal(err)
	}
	h.want(OK)
	warns := 0
	for _, e := range h.events {
		if e.Kind == EvIntelWarn && e.Notify {
			warns++
		}
	}
	if warns != 1 {
		t.Fatalf("expected exactly 1 EvIntelWarn on switch to warn, got %d (%+v)", warns, h.events)
	}
	// Repeat probe with identical intel -> must NOT warn a second time.
	h.events = nil
	h.step(5 * time.Second)
	h.probeFull(ProbeResult{IP: "64.137.54.87", Country: "NL", Votes: 2, Intel: dcIntel})
	if h.had(EvIntelWarn) {
		t.Fatal("warn mode emitted duplicate EvIntelWarn for same IP and reason")
	}

	// 3. Switch to "block": immediately pauses apps with Reason == IntelRisk.
	if err := h.g.Update(h.now, func(c *config.Config) { c.IPIntelMode = "block" }); err != nil {
		t.Fatal(err)
	}
	h.want(Suspect)
	if s := h.g.Snapshot(h.now); s.Reason != IntelRisk || !h.p.frozen[claude.PID] {
		t.Fatalf("expected Suspect/IntelRisk in block mode, got status=%v reason=%v frozen=%v", s.Status, s.Reason, h.p.frozen[claude.PID])
	}

	// 4. Async SetIntel: probe arrives with lookup_pending (OK), then SetIntel delivers TZ mismatch -> pauses with IntelRisk!
	h.step(2 * time.Second)
	h.probeFull(ProbeResult{
		IP: "64.137.54.87", Country: "NL", Votes: 2,
		Intel: IntelInfo{Risk: "unknown", RiskReason: "lookup_pending"},
	})
	h.want(OK)
	h.g.SetIntel(h.now, "64.137.54.87", IntelInfo{
		ISP: "KPN", Risk: "medium", RiskReason: "tz_mismatch", TZMismatch: true, TZDiffHours: 5,
	})
	h.want(Suspect)
	if s := h.g.Snapshot(h.now); s.Reason != IntelRisk || !h.p.frozen[claude.PID] {
		t.Fatalf("async SetIntel in block mode did not pause apps: status=%v reason=%v frozen=%v", s.Status, s.Reason, h.p.frozen[claude.PID])
	}
}

func TestKimiGroupRouteFailed(t *testing.T) {
	kimiProc := procs.Proc{PID: 400, Name: "kimi", Path: "/Users/u/.kimi-code/bin/kimi"}
	h := newHarness(t, "64.49.12.139")
	h.p.procs = append(h.p.procs, kimiProc)
	c := h.g.cfg.Clone()
	c.Apps = []string{"claude", "kimi"}
	c.AppRules = map[string]config.Allow{"kimi": {IPs: []string{"64.49.12.139"}}}
	h.g.SetConfig(h.now, c)
	h.step(0)

	h.probeFull(ProbeResult{
		IP: "64.49.12.139", Country: "US", Votes: 2,
		Routes: []RouteResult{
			{Service: "Claude", IP: "64.49.12.139", Country: "US"},
			{Service: "ChatGPT", IP: "64.49.12.139", Country: "US"},
			{Service: "Perplexity", IP: "64.49.12.139", Country: "US"},
			{Service: "Kimi", Error: true},
		},
	})
	if h.p.frozen[claude.PID] || !h.p.frozen[kimiProc.PID] {
		t.Fatalf("expected kimi frozen and claude running when only Kimi route failed: claude=%v kimi=%v", h.p.frozen[claude.PID], h.p.frozen[kimiProc.PID])
	}
}

func TestSplitModeDirectIPChangedHint(t *testing.T) {
	h := newHarness(t, "64.49.12.139")
	c := h.g.cfg.Clone()
	c.SplitMode = true
	h.g.SetConfig(h.now, c)
	h.step(0)

	// 1. Initial OK state with home direct IP and US AI routes.
	h.probeFull(ProbeResult{
		IP: "64.49.12.139", Country: "US", Votes: 2,
		DirectIP: "95.165.10.1", DirectCountry: "RU",
		Routes: []RouteResult{
			{Service: "Claude", IP: "64.49.12.139", Country: "US"},
			{Service: "ChatGPT", IP: "64.49.12.139", Country: "US"},
		},
	})
	h.want(OK)
	if s := h.g.Snapshot(h.now); s.DirectIPChanged || s.DirectIP != "95.165.10.1" {
		t.Fatalf("unexpected initial split snapshot: changed=%v direct=%q", s.DirectIPChanged, s.DirectIP)
	}

	// 2. Home IP rotates and AI routes fall back to disallowed home IP -> DirectIPChanged=true.
	h.step(2 * time.Second)
	h.probeFull(ProbeResult{
		IP: "95.165.99.2", Country: "RU", Votes: 2,
		DirectIP: "95.165.99.2", DirectCountry: "RU",
		Routes: []RouteResult{
			{Service: "Claude", IP: "95.165.99.2", Country: "RU"},
			{Service: "ChatGPT", IP: "95.165.99.2", Country: "RU"},
		},
	})
	h.want(Suspect)
	s := h.g.Snapshot(h.now)
	if !s.DirectIPChanged || s.PrevDirectIP != "95.165.10.1" || s.DirectIP != "95.165.99.2" {
		t.Fatalf("expected DirectIPChanged hint after home IP change: %+v", s)
	}

	// 3. User updates IP binding in Smart DNS -> AI routes recover to allowed IP -> hint clears.
	h.step(2 * time.Second)
	h.probeFull(ProbeResult{
		IP: "64.49.12.139", Country: "US", Votes: 2,
		DirectIP: "95.165.99.2", DirectCountry: "RU",
		Routes: []RouteResult{
			{Service: "Claude", IP: "64.49.12.139", Country: "US"},
			{Service: "ChatGPT", IP: "64.49.12.139", Country: "US"},
		},
	})
	h.want(OK)
	if s := h.g.Snapshot(h.now); s.DirectIPChanged || s.PrevDirectIP != "" {
		t.Fatalf("expected DirectIPChanged cleared on recovery: changed=%v prev=%q", s.DirectIPChanged, s.PrevDirectIP)
	}

	// 4. Home IP rotates again and AI routes stop answering (ErrOffline) -> directIP & hint preserved after anti-flap retry.
	h.step(2 * time.Second)
	h.probeFull(ProbeResult{Err: errors.New("offline"), DirectIP: "95.165.100.3", DirectCountry: "RU"})
	h.step(2 * time.Second)
	h.probeFull(ProbeResult{Err: errors.New("offline"), DirectIP: "95.165.100.3", DirectCountry: "RU"})
	h.want(Suspect)
	s = h.g.Snapshot(h.now)
	if !s.DirectIPChanged || s.DirectIP != "95.165.100.3" || s.PrevDirectIP != "95.165.99.2" {
		t.Fatalf("expected DirectIPChanged preserved on Smart DNS offline: changed=%v direct=%q prev=%q", s.DirectIPChanged, s.DirectIP, s.PrevDirectIP)
	}
}

func TestAntigravityCountryOnlyRouteAndBypass(t *testing.T) {
	// IP-only allowlist (no countries listed): Antigravity country-only route matching egress country must be OK,
	// and a home country bypass must trigger RouteBypass.
	h := newHarness(t, "64.49.12.139")
	c := h.g.cfg.Clone()
	c.SplitMode = true
	h.g.SetConfig(h.now, c)
	h.step(0)

	h.probeFull(ProbeResult{
		IP: "64.49.12.139", Country: "US", Votes: 2,
		DirectIP: "95.165.10.1", DirectCountry: "RU",
		Routes: []RouteResult{
			{Service: "Claude", IP: "64.49.12.139", Country: "US"},
			{Service: "Cursor", IP: "64.49.12.139", Country: "US"},
			{Service: "Antigravity", Country: "US", CountryOnly: true},
		},
	})
	h.want(OK)

	// Antigravity leaks through RU while Claude/Cursor stay US -> RouteBypass!
	h.step(2 * time.Second)
	h.probeFull(ProbeResult{
		IP: "64.49.12.139", Country: "US", Votes: 2,
		DirectIP: "95.165.10.1", DirectCountry: "RU",
		Routes: []RouteResult{
			{Service: "Claude", IP: "64.49.12.139", Country: "US"},
			{Service: "Cursor", IP: "64.49.12.139", Country: "US"},
			{Service: "Antigravity", Country: "RU", CountryOnly: true},
		},
	})
	h.want(Suspect)
	if s := h.g.Snapshot(h.now); s.Reason != RouteBypass {
		t.Fatalf("expected RouteBypass when Antigravity exits via RU, got %v", s.Reason)
	}

	// Multi-country allowlist (US + NL): Claude/Cursor exit via US while Antigravity exits via NL -> must be OK!
	if err := h.g.Update(h.now, func(cfg *config.Config) {
		cfg.Apps = []string{"claude", "cursor", "antigravity"}
		cfg.Allow.IPs = nil
		cfg.Allow.Countries = []string{"US", "NL"}
	}); err != nil {
		t.Fatal(err)
	}
	h.step(2 * time.Second)
	h.probeFull(ProbeResult{
		IP: "64.49.12.139", Country: "US", Votes: 2,
		DirectIP: "95.165.10.1", DirectCountry: "RU",
		Routes: []RouteResult{
			{Service: "Claude", IP: "64.49.12.139", Country: "US"},
			{Service: "Cursor", IP: "64.49.12.139", Country: "US"},
			{Service: "Antigravity", Country: "NL", CountryOnly: true},
		},
	})
	h.want(OK)

	// Geo-DB divergence: Allow=[NL], IP routes exit in NL, Google X-Country returns DE (foreign, non-home, non-geoblocked) -> must NOT freeze!
	if err := h.g.Update(h.now, func(cfg *config.Config) {
		cfg.Allow.IPs = nil
		cfg.Allow.Countries = []string{"NL"}
	}); err != nil {
		t.Fatal(err)
	}
	h.step(2 * time.Second)
	h.probeFull(ProbeResult{
		IP: "64.137.54.87", Country: "NL", Votes: 2,
		DirectIP: "95.165.10.1", DirectCountry: "RU",
		Routes: []RouteResult{
			{Service: "Claude", IP: "64.137.54.87", Country: "NL"},
			{Service: "Cursor", IP: "64.137.54.87", Country: "NL"},
			{Service: "Antigravity", Country: "DE", CountryOnly: true},
		},
	})
	h.want(OK)

	// Lone failure of CountryOnly Antigravity probe while IP routes are healthy must NOT freeze the group.
	h.step(2 * time.Second)
	failedAGOnly := ProbeResult{
		IP: "64.137.54.87", Country: "NL", Votes: 2,
		DirectIP: "95.165.10.1", DirectCountry: "RU",
		Routes: []RouteResult{
			{Service: "Claude", IP: "64.137.54.87", Country: "NL"},
			{Service: "Cursor", IP: "64.137.54.87", Country: "NL"},
			{Service: "Antigravity", CountryOnly: true, Error: true},
		},
	}
	h.probeFull(failedAGOnly)
	h.want(OK)
	h.step(2 * time.Second)
	h.probeFull(failedAGOnly)
	h.want(OK)

	// Persistent failure of a required IP route (Cursor) triggers 2s anti-flap retry, then pauses with Unconfirmed.
	if err := h.g.Update(h.now, func(cfg *config.Config) {
		cfg.MinAgree = 1
	}); err != nil {
		t.Fatal(err)
	}
	h.step(2 * time.Second)
	h.probeFull(ProbeResult{
		IP: "64.137.54.87", Country: "NL", Votes: 2,
		DirectIP: "95.165.10.1", DirectCountry: "RU",
		Routes: []RouteResult{
			{Service: "Claude", IP: "64.137.54.87", Country: "NL"},
			{Service: "Cursor", IP: "64.137.54.87", Country: "NL"},
		},
	})
	h.want(OK)

	failedCursor := ProbeResult{
		IP: "64.137.54.87", Country: "NL", Votes: 1,
		DirectIP: "95.165.10.1", DirectCountry: "RU",
		Routes: []RouteResult{
			{Service: "Claude", IP: "64.137.54.87", Country: "NL"},
			{Service: "Cursor", Error: true},
		},
	}
	h.step(2 * time.Second)
	h.probeFull(failedCursor)
	h.want(OK) // first transient miss tolerated
	h.step(2 * time.Second)
	h.probeFull(failedCursor)
	h.want(Suspect)
	if s := h.g.Snapshot(h.now); s.Reason != Unconfirmed {
		t.Fatalf("expected Unconfirmed on persistent protected IP route failure in SplitMode, got %v", s.Reason)
	}
}

func TestSplitModeMultiAllowedIPsAndAppListInvalidation(t *testing.T) {
	h := newHarness(t, "64.137.54.87", "64.49.12.139")
	c := h.g.cfg.Clone()
	c.SplitMode = true
	c.MinAgree = 2
	c.Apps = []string{"claude", "chatgpt"}
	h.g.SetConfig(h.now, c)
	h.step(0)

	// Claude exits via allowed NL IP (1 vote) and ChatGPT exits via allowed US IP (1 vote):
	// both are allowed and total allowed IP routes = 2 >= splitNeed(2) -> must be OK!
	h.probeFull(ProbeResult{
		IP: "64.137.54.87", Country: "NL", Votes: 1,
		Others:   []string{"64.49.12.139"},
		DirectIP: "95.165.10.1", DirectCountry: "RU",
		Routes: []RouteResult{
			{Service: "Claude", IP: "64.137.54.87", Country: "NL"},
			{Service: "ChatGPT", IP: "64.49.12.139", Country: "US"},
		},
	})
	h.want(OK)

	// Manual AllowCurrentIPErr still rejects ambiguous multi-IP egress so it never authorizes half of a split.
	if err := h.g.AllowCurrentIPErr(h.now); err == nil {
		t.Fatal("expected AllowCurrentIPErr to refuse ambiguous multi-IP split egress")
	}

	// Enabling a new protected AI app (Cursor) changes route targets -> must invalidate cached measurements immediately!
	if err := h.g.ToggleApp(h.now, "cursor"); err != nil {
		t.Fatal(err)
	}
	s := h.g.Snapshot(h.now)
	if s.Status != Suspect || s.Reason != NetChanged || len(s.Routes) != 0 {
		t.Fatalf("expected route cache invalidated on enabling Cursor, got status=%v reason=%v routes=%+v", s.Status, s.Reason, s.Routes)
	}

	// If one of the split IPs is NOT allowed, verdict must immediately report RouteBypass.
	h.step(time.Second)
	h.probeFull(ProbeResult{
		IP: "64.137.54.87", Country: "NL", Votes: 2,
		Others:   []string{"185.12.4.9"},
		DirectIP: "95.165.10.1", DirectCountry: "RU",
		Routes: []RouteResult{
			{Service: "Claude", IP: "64.137.54.87", Country: "NL"},
			{Service: "ChatGPT", IP: "64.49.12.139", Country: "US"},
			{Service: "Cursor", IP: "185.12.4.9", Country: "DE"},
		},
	})
	h.want(Suspect)
	if s := h.g.Snapshot(h.now); s.Reason != RouteBypass {
		t.Fatalf("expected RouteBypass when Cursor exits via unallowed IP, got %v", s.Reason)
	}
}

func TestPerAppRulesDistinctAllowedExitsDoNotPauseEachOther(t *testing.T) {
	codexProc := procs.Proc{PID: 501, Name: "codex", Path: "/usr/local/bin/codex"}
	h := newHarness(t, "203.0.113.55")
	h.p.procs = append(h.p.procs, codexProc, cursor)

	c := h.g.cfg.Clone()
	c.SplitMode = true
	c.Apps = []string{"claude", "codex", "cursor"}
	c.Allow = config.Allow{IPs: []string{"203.0.113.55"}} // shared rule for Cursor
	c.AppRules = map[string]config.Allow{
		"claude": {IPs: []string{"64.137.54.87"}}, // IP A only
		"codex":  {IPs: []string{"64.49.12.139"}}, // IP B only
	}
	h.g.SetConfig(h.now, c)
	h.step(0)

	// 1. Each app exits via its own allowed IP (Claude -> A, Codex -> B, Cursor -> shared C): ALL three must run!
	h.probeFull(ProbeResult{
		IP: "64.137.54.87", Country: "NL", Votes: 1,
		Others:   []string{"203.0.113.55", "64.49.12.139"},
		DirectIP: "95.165.10.1", DirectCountry: "RU",
		Routes: []RouteResult{
			{Service: "Claude", IP: "64.137.54.87", Country: "NL"},
			{Service: "ChatGPT", IP: "64.49.12.139", Country: "US"},
			{Service: "Cursor", IP: "203.0.113.55", Country: "DE"},
		},
	})
	h.want(OK)
	if h.p.frozen[claude.PID] || h.p.frozen[codexProc.PID] || h.p.frozen[cursor.PID] {
		t.Fatalf("expected all 3 apps running on their own allowed exits, got frozen: claude=%v codex=%v cursor=%v",
			h.p.frozen[claude.PID], h.p.frozen[codexProc.PID], h.p.frozen[cursor.PID])
	}

	// 2. Only Claude leaks to an unallowed IP while Codex and Cursor stay on their allowed exits:
	//    ONLY Claude is paused; Codex and Cursor keep running!
	h.step(2 * time.Second)
	h.probeFull(ProbeResult{
		IP: "64.49.12.139", Country: "US", Votes: 1,
		Others:   []string{"185.12.4.9", "203.0.113.55"},
		DirectIP: "95.165.10.1", DirectCountry: "RU",
		Routes: []RouteResult{
			{Service: "Claude", IP: "185.12.4.9", Country: "DE"},
			{Service: "ChatGPT", IP: "64.49.12.139", Country: "US"},
			{Service: "Cursor", IP: "203.0.113.55", Country: "DE"},
		},
	})
	h.want(Suspect)
	if !h.p.frozen[claude.PID] || h.p.frozen[codexProc.PID] || h.p.frozen[cursor.PID] {
		t.Fatalf("expected ONLY claude frozen, got frozen: claude=%v codex=%v cursor=%v",
			h.p.frozen[claude.PID], h.p.frozen[codexProc.PID], h.p.frozen[cursor.PID])
	}

	// 3. Also verify when ALL enabled apps have their own app_rules (empty shared group):
	if err := h.g.Update(h.now, func(cfg *config.Config) {
		cfg.Apps = []string{"claude", "codex"}
		cfg.Allow = config.Allow{}
	}); err != nil {
		t.Fatal(err)
	}
	h.step(2 * time.Second)
	h.probeFull(ProbeResult{
		IP: "64.137.54.87", Country: "NL", Votes: 1,
		Others:   []string{"64.49.12.139"},
		DirectIP: "95.165.10.1", DirectCountry: "RU",
		Routes: []RouteResult{
			{Service: "Claude", IP: "64.137.54.87", Country: "NL"},
			{Service: "ChatGPT", IP: "64.49.12.139", Country: "US"},
		},
	})
	s := h.g.Snapshot(h.now)
	if s.Status != OK || !s.AllowedNow || h.p.frozen[claude.PID] || h.p.frozen[codexProc.PID] {
		t.Fatalf("expected OK & AllowedNow when all apps have satisfied app_rules, got status=%v allowedNow=%v", s.Status, s.AllowedNow)
	}

	// 4. Codex 1.4b: Dedicated Antigravity rule by exact IP (no countries) MUST NOT be confirmed by
	//    another service's answer from an unrelated IP! Claude runs (OK), Antigravity stays paused (Unconfirmed).
	agProc := procs.Proc{PID: 509, Name: "Antigravity", Path: "/Applications/Antigravity.app/Contents/MacOS/Antigravity"}
	h.p.procs = append(h.p.procs, agProc)
	if err := h.g.Update(h.now, func(cfg *config.Config) {
		cfg.Apps = []string{"claude", "antigravity"}
		cfg.Allow = config.Allow{}
		cfg.AppRules = map[string]config.Allow{
			"claude":      {IPs: []string{"64.137.54.87"}},
			"antigravity": {IPs: []string{"185.10.10.10"}}, // exact IP only, zero countries
		}
	}); err != nil {
		t.Fatal(err)
	}
	h.step(2 * time.Second)
	h.probeFull(ProbeResult{
		IP: "64.137.54.87", Country: "NL", Votes: 1,
		DirectIP: "95.165.10.1", DirectCountry: "RU",
		Routes: []RouteResult{
			{Service: "Claude", IP: "64.137.54.87", Country: "NL"},
			{Service: "Antigravity", Country: "DE", CountryOnly: true},
		},
	})
	sAG := h.g.Snapshot(h.now)
	if sAG.Status != Suspect || sAG.Reason != Unconfirmed || h.p.frozen[claude.PID] || !h.p.frozen[agProc.PID] {
		t.Fatalf("expected Claude running and Antigravity paused (Unconfirmed) on unconfirmed exact-IP app_rule, got status=%v reason=%v claudeFrozen=%v agFrozen=%v",
			sAG.Status, sAG.Reason, h.p.frozen[claude.PID], h.p.frozen[agProc.PID])
	}

	// Once Antigravity's own rule specifies a country (e.g. DE, or NL soft country policy), Antigravity resumes!
	if err := h.g.Update(h.now, func(cfg *config.Config) {
		cfg.AppRules["antigravity"] = config.Allow{Countries: []string{"DE"}}
	}); err != nil {
		t.Fatal(err)
	}
	h.step(time.Second)
	sAG2 := h.g.Snapshot(h.now)
	if sAG2.Status != OK || h.p.frozen[claude.PID] || h.p.frozen[agProc.PID] {
		t.Fatalf("expected both Claude and Antigravity running once Antigravity uses a country rule, got status=%v agFrozen=%v",
			sAG2.Status, h.p.frozen[agProc.PID])
	}

	// Empty Allow{} must never authorize a CountryOnly route.
	if ok, unv := EvalCountryOnlyRoute(config.Allow{}, "DE", "RU"); ok || unv {
		t.Fatalf("expected empty Allow{} to reject CountryOnly route, got ok=%v unv=%v", ok, unv)
	}

	// 5. Sole enabled Antigravity (cfg.Apps=["antigravity"], shared Allow):
	//    fallback disabled Claude/ChatGPT probes must neither falsely confirm an exact-IP rule
	//    nor falsely block Antigravity when Antigravity has a valid country rule and Claude is unrouted!
	if err := h.g.Update(h.now, func(cfg *config.Config) {
		cfg.Apps = []string{"antigravity"}
		cfg.AppRules = nil
		cfg.Allow = config.Allow{IPs: []string{"185.10.10.10"}}
	}); err != nil {
		t.Fatal(err)
	}
	h.step(2 * time.Second)
	h.probeFull(ProbeResult{
		IP: "185.10.10.10", Country: "DE", Votes: 2,
		DirectIP: "95.165.10.1", DirectCountry: "RU",
		Routes: []RouteResult{
			{Service: "Claude", IP: "185.10.10.10", Country: "DE"},
			{Service: "ChatGPT", IP: "185.10.10.10", Country: "DE"},
			{Service: "Antigravity", Country: "DE", CountryOnly: true},
		},
	})
	if sSoleIP := h.g.Snapshot(h.now); sSoleIP.Status != Suspect || sSoleIP.Reason != Unconfirmed || !h.p.frozen[agProc.PID] {
		t.Fatalf("expected sole Antigravity with exact-IP shared Allow to stay Unconfirmed despite fallback Claude probe, got status=%v reason=%v", sSoleIP.Status, sSoleIP.Reason)
	}

	if err := h.g.Update(h.now, func(cfg *config.Config) {
		cfg.Allow = config.Allow{Countries: []string{"DE"}}
	}); err != nil {
		t.Fatal(err)
	}
	h.step(2 * time.Second)
	h.probeFull(ProbeResult{
		IP: "95.165.10.1", Country: "RU", Votes: 2,
		DirectIP: "95.165.10.1", DirectCountry: "RU",
		Routes: []RouteResult{
			{Service: "Claude", IP: "95.165.10.1", Country: "RU"},
			{Service: "ChatGPT", IP: "95.165.10.1", Country: "RU"},
			{Service: "Antigravity", Country: "DE", CountryOnly: true},
		},
	})
	if sSoleCC := h.g.Snapshot(h.now); sSoleCC.Status != OK || h.p.frozen[agProc.PID] {
		t.Fatalf("expected sole Antigravity with DE country rule to run even when disabled Claude goes direct RU, got status=%v reason=%v", sSoleCC.Status, sSoleCC.Reason)
	}
}

func TestProbeStuckAndTransientOfflineRespectBlockWhenOfflineFalse(t *testing.T) {
	h := newHarness(t, "64.49.12.139")
	c := h.g.cfg.Clone()
	c.BlockWhenOffline = false
	h.g.SetConfig(h.now, c)
	h.step(0)
	h.probe("64.49.12.139", "US")
	h.want(OK)

	// Single transient offline timeout on an unchanged tunnel must not wipe IP or freeze apps.
	h.offline()
	h.want(OK)
	if s := h.g.Snapshot(h.now); s.Offline || s.IP != "64.49.12.139" || h.p.frozen[claude.PID] {
		t.Fatalf("expected single transient offline miss to be tolerated, got offline=%v ip=%q frozen=%v", s.Offline, s.IP, h.p.frozen[claude.PID])
	}

	// If a periodic probe hangs past probeStuck (>30s) on an unchanged network while BlockWhenOffline=false,
	// Guard resets the probe cleanly without freezing apps, then still blocks immediately if a foreign IP arrives.
	h.step(3 * time.Second)
	h.step(31 * time.Second)
	h.want(OK)
	if h.p.frozen[claude.PID] {
		t.Fatal("probeStuck froze app despite BlockWhenOffline=false on unchanged network")
	}
	h.probe("183.13.0.61", "CN")
	h.want(Suspect)
	if !h.p.frozen[claude.PID] {
		t.Fatal("foreign IP after probeStuck recovery must still freeze app")
	}
}

func TestNetChangedToOfflineUnfreezesWhenBlockWhenOfflineFalse(t *testing.T) {
	h := newHarness(t, "64.49.12.139")
	c := h.g.cfg.Clone()
	c.FreezeOnNetworkChange = true
	c.BlockWhenOffline = false
	h.g.SetConfig(h.now, c)
	h.step(0)
	h.probe("64.49.12.139", "US")
	h.want(OK)

	// Toggle network off: FreezeOnNetworkChange pauses briefly (NetChanged),
	// then probe reports Offline. With BlockWhenOffline=false, apps must unfreeze!
	h.fp = "en0=10.0.0.2"
	h.step(time.Second)
	h.want(Suspect)
	if !h.p.frozen[claude.PID] {
		t.Fatal("expected FreezeOnNetworkChange to pause app during network switch")
	}
	h.offline()
	h.want(OK)
	if h.p.frozen[claude.PID] {
		t.Fatal("expected app to unfreeze on NetChanged -> Offline when BlockWhenOffline=false")
	}

	// Contrast: if a foreign IP was already seen (IPNotAllowed), going Offline must keep it frozen.
	h.probe("183.13.0.61", "CN")
	h.want(Suspect)
	h.offline()
	h.want(Suspect)
	if !h.p.frozen[claude.PID] {
		t.Fatal("expected app frozen for IPNotAllowed to stay frozen when network goes offline")
	}

	// Pause must resume all frozen apps immediately.
	h.g.Pause(h.now, 15*time.Minute)
	if h.p.frozen[claude.PID] {
		t.Fatal("expected Pause to immediately resume frozen app")
	}
}

func TestExitPauseFreezesImmediatelyBeforeProbeCompletes(t *testing.T) {
	// 1. Timer expiration when cached IP from before pause was allowed (may be stale):
	// apps must freeze immediately on pause end before the new probe returns.
	h := newHarness(t, "64.137.54.87")
	h.step(0)
	h.probe("64.137.54.87", "NL")
	h.want(OK)

	h.g.Pause(h.now, 15*time.Minute)
	h.want(OK)
	probesBefore := h.probes
	h.step(15*time.Minute + time.Second)
	h.want(Suspect)
	if !h.p.frozen[claude.PID] {
		t.Fatal("expected claude to freeze immediately when pause timer expires before probe finishes")
	}
	if h.probes <= probesBefore {
		t.Fatal("expected immediate probe after pause expires")
	}
	// VPN dropped silently while paused: app remained frozen with zero leak window.
	h.probe("95.24.1.1", "RU")
	h.want(Suspect)
	if s := h.g.Snapshot(h.now); s.Reason != IPNotAllowed || !h.p.frozen[claude.PID] {
		t.Fatalf("expected IPNotAllowed after probe, got reason=%v frozen=%v", s.Reason, h.p.frozen[claude.PID])
	}

	// 2. Manual Unpause when a foreign IP was already observed during pause:
	// must freeze immediately with IPNotAllowed and trigger a fresh probe right away.
	h.g.Pause(h.now, 15*time.Minute)
	if h.p.frozen[claude.PID] {
		t.Fatal("expected claude unfrozen during second pause")
	}
	h.probe("95.24.1.1", "RU")
	h.want(OK) // still paused
	probesBefore = h.probes
	h.g.Unpause(h.now)
	h.want(Suspect)
	if !h.p.frozen[claude.PID] {
		t.Fatal("expected manual Unpause to freeze claude immediately")
	}
	if s := h.g.Snapshot(h.now); s.Reason != IPNotAllowed {
		t.Fatalf("expected immediate IPNotAllowed on manual Unpause, got %v", s.Reason)
	}
	if h.probes <= probesBefore {
		t.Fatal("expected manual Unpause to start a fresh probe immediately")
	}
}

func TestPauseStripsMonotonicClockForSleepSafety(t *testing.T) {
	h := newHarness(t, "64.137.54.87")
	realNow := time.Now() // carries monotonic reading ("m=+...")
	h.g.Pause(realNow, 15*time.Minute)
	snap := h.g.Snapshot(realNow)
	if !snap.Paused() {
		t.Fatal("expected guard to be paused")
	}
	if strings.Contains(snap.PausedUntil.String(), "m=") {
		t.Fatalf("PausedUntil retained Go monotonic clock reading across sleep: %s", snap.PausedUntil.String())
	}
	// Simulate wall clock advancing 8 hours overnight: pause must end immediately on first step.
	wakeWall := realNow.Round(0).Add(8 * time.Hour)
	h.g.Step(wakeWall)
	if h.g.Snapshot(wakeWall).Paused() {
		t.Fatal("pause remained active after 8h wall-clock sleep")
	}
	if !h.p.frozen[claude.PID] {
		t.Fatal("expected app to be frozen on wake after pause expired during sleep")
	}
}

func TestSystemProxyDirectLeakFreezesTerminalAppsOnly(t *testing.T) {
	chromeProc := procs.Proc{PID: 300, Name: "chrome", Path: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"}
	h := newHarness(t, "64.137.54.87")
	h.p = newFakeProcs(claude, chromeProc, other)
	h.g.d.Procs = h.p
	c := h.g.cfg.Clone()
	c.Apps = []string{"claude", "chrome"}
	c.RouteCheck = false
	c.DirectCheck = "block"
	h.g.SetConfig(h.now, c)

	h.step(0)
	// VPN runs as a system proxy (NL allowed), while direct traffic exits from RU.
	h.probeFull(ProbeResult{
		IP: "64.137.54.87", Country: "NL", Votes: 2,
		Proxy:    "http://127.0.0.1:7890",
		DirectIP: "95.24.1.1", DirectCountry: "RU",
	})
	snap := h.g.Snapshot(h.now)
	if snap.Status != Suspect || snap.Reason != DirectLeak {
		t.Fatalf("expected overall Suspect/DirectLeak, got status=%v reason=%v", snap.Status, snap.Reason)
	}
	if !h.p.frozen[claude.PID] {
		t.Fatal("terminal app claude must be frozen when direct IP bypasses system proxy")
	}
	if h.p.frozen[chromeProc.PID] {
		t.Fatal("browser chrome uses system proxy and must remain unfrozen")
	}
	if snap.FrozenApps["chrome"] || !snap.FrozenApps["claude"] {
		t.Fatalf("expected FrozenApps to contain only claude, got %+v", snap.FrozenApps)
	}
	if !snap.AllowedNow {
		t.Fatal("expected AllowedNow=true for allowed proxy IP so UI does not prompt to re-allow it")
	}

	// User turns on TUN mode in VPN client: direct path now exits via NL too -> claude resumes.
	h.step(2 * time.Second)
	h.probeFull(ProbeResult{
		IP: "64.137.54.87", Country: "NL", Votes: 2,
		Proxy:    "http://127.0.0.1:7890",
		DirectIP: "64.137.54.87", DirectCountry: "NL",
	})
	h.want(OK)
	if h.p.frozen[claude.PID] || h.p.frozen[chromeProc.PID] {
		t.Fatal("both claude and chrome must run once TUN covers direct traffic")
	}
}

func TestPACWarnsAndBlocksCombinedProxyDirectBypass(t *testing.T) {
	chromeProc := procs.Proc{PID: 300, Name: "chrome", Path: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"}
	h := newHarness(t, "64.137.54.87")
	h.p = newFakeProcs(claude, chromeProc)
	h.g.d.Procs = h.p
	c := h.g.cfg.Clone()
	c.Apps = []string{"claude", "chrome"}
	c.RouteCheck = false
	c.DirectCheck = "block"
	h.g.SetConfig(h.now, c)

	h.step(0)
	// Both static proxy and PAC active while direct IP is RU: browsers evaluate PAC first and may go DIRECT.
	h.probeFull(ProbeResult{
		IP: "64.137.54.87", Country: "NL", Votes: 2,
		Proxy:    "http://127.0.0.1:7890",
		PAC:      "http://127.0.0.1:7890/pac",
		DirectIP: "95.24.1.1", DirectCountry: "RU",
	})
	if !h.had(EvPACWarn) {
		t.Fatal("expected EvPACWarn when PAC is active")
	}
	if !h.p.frozen[claude.PID] || !h.p.frozen[chromeProc.PID] {
		t.Fatalf("expected both claude and chrome frozen when PAC + unallowed direct IP are active: claude=%v chrome=%v",
			h.p.frozen[claude.PID], h.p.frozen[chromeProc.PID])
	}
}

var directLeakChrome = procs.Proc{PID: 300, Name: "chrome", Path: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"}

func newDirectLeakHarness(t *testing.T, edit func(*config.Config)) *harness {
	h := newHarness(t, "64.137.54.87")
	h.p.procs = append(h.p.procs, directLeakChrome)
	c := h.g.cfg.Clone()
	c.Apps = []string{"claude", "chrome"}
	c.RouteCheck = false
	c.DirectCheck = "block"
	if edit != nil {
		edit(c)
	}
	h.g.SetConfig(h.now, c)
	h.step(0)
	return h
}

func directLeakProbe(pac bool) ProbeResult {
	r := ProbeResult{IP: "64.137.54.87", Country: "NL", Votes: 2, Proxy: "http://127.0.0.1:7890",
		DirectIP: "95.24.1.1", DirectCountry: "RU"}
	if pac {
		r.PAC = "http://127.0.0.1:7890/pac"
	}
	return r
}

func TestDirectLeakNeverMasksFullBlockingReason(t *testing.T) {
	for _, tc := range []struct {
		name   string
		reason Reason
		config func(*config.Config)
		probe  func(*ProbeResult)
	}{
		{"DNS", DNSLeak, func(c *config.Config) { c.DNSCheck = "block" },
			func(r *ProbeResult) { r.DNS, r.DNSCountry = "95.24.1.2", "RU" }},
		{"IP reputation", IntelRisk, func(c *config.Config) { c.IPIntelCheck, c.IPIntelMode = true, "block" },
			func(r *ProbeResult) { r.Intel = IntelInfo{Risk: "high"} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newDirectLeakHarness(t, tc.config)
			r := directLeakProbe(false)
			h.probeFull(r)
			tc.probe(&r)
			h.probeFull(r)
			s := h.g.Snapshot(h.now)
			if s.Reason != tc.reason || s.Groups[0].DirectOnly || s.AllowedNow || !h.p.frozen[directLeakChrome.PID] {
				t.Fatalf("expected full freeze for reason %v, got %+v", tc.reason, s.Groups[0])
			}
		})
	}
}

func TestDirectLeakScopeAcrossProbeInvalidation(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*harness)
		reason Reason
	}{
		{"network", func(h *harness) { h.fp = "en0=192.168.1.70"; h.step(time.Second) }, NetChanged},
		{"settings", func(h *harness) {
			if err := h.g.Update(h.now, func(c *config.Config) { c.CheckIPv6 = !c.CheckIPv6 }); err != nil {
				h.t.Fatal(err)
			}
		}, NetChanged},
		{"stuck", func(h *harness) { h.step(FastCheck); h.step(probeStuck + time.Second) }, Unconfirmed},
	} {
		for _, pac := range []bool{false, true} {
			label := "/static"
			want := tc.reason
			if pac {
				label = "/PAC"
				want = DirectLeak
			}
			t.Run(tc.name+label, func(t *testing.T) {
				h := newDirectLeakHarness(t, nil)
				r := directLeakProbe(pac)
				h.probeFull(r)
				if h.p.frozen[directLeakChrome.PID] != pac {
					t.Fatal("incorrect initial freeze scope")
				}
				tc.change(h)
				s := h.g.Snapshot(h.now)
				if s.Status != Suspect || s.Reason != want || s.PAC != "" || s.Groups[0].DirectOnly ||
					!s.FrozenApps["chrome"] || !h.p.frozen[directLeakChrome.PID] {
					t.Fatalf("lost full freeze while refreshing measurements: %+v PAC=%q", s.Groups[0], s.PAC)
				}
				h.probeFull(directLeakProbe(false))
				if h.p.frozen[directLeakChrome.PID] || !h.g.Snapshot(h.now).Groups[0].DirectOnly {
					t.Fatal("fresh static proxy result did not narrow freeze")
				}
			})
		}
	}
}

func TestDirectLeakKeepsScopeWhenOfflineBlockingIsOff(t *testing.T) {
	h := newDirectLeakHarness(t, func(c *config.Config) {
		c.BlockWhenOffline, c.FreezeOnNetworkChange = false, false
	})
	h.probeFull(directLeakProbe(false))
	h.fp = "en0=192.168.1.70"
	h.step(time.Second)
	h.step(probeStuck + time.Second)
	h.offline()
	s := h.g.Snapshot(h.now)
	if s.Status != Suspect || s.Reason != DirectLeak || !s.Groups[0].DirectOnly ||
		!h.p.frozen[claude.PID] || h.p.frozen[directLeakChrome.PID] {
		t.Fatalf("offline changed the known direct-only freeze: %+v", s.Groups[0])
	}
}

func TestDirectLeakExpansionRestartsGrace(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*harness)
		reason Reason
	}{
		{"main IP", func(h *harness) { h.probe("95.24.1.2", "RU") }, IPNotAllowed},
		{"PAC", func(h *harness) { h.probeFull(directLeakProbe(true)) }, DirectLeak},
		{"network", func(h *harness) { h.fp = "en0=192.168.1.70"; h.step(time.Millisecond) }, NetChanged},
		{"offline", func(h *harness) { h.offline() }, Offline},
	} {
		for _, prior := range []Status{Suspect, Blocked} {
			label := "/suspect"
			elapsed := 4 * time.Second
			if prior == Blocked {
				label = "/blocked"
				elapsed = 5 * time.Second
			}
			t.Run(tc.name+label, func(t *testing.T) {
				h := newDirectLeakHarness(t, func(c *config.Config) {
					c.NeverClose = false
					c.Grace = config.Duration(5 * time.Second)
				})
				h.probeFull(directLeakProbe(false))
				h.step(elapsed)
				h.want(prior)
				tc.change(h)
				s := h.g.Snapshot(h.now)
				pid := directLeakChrome.PID
				if s.Status != Suspect || s.Reason != tc.reason || s.GraceLeft != 5*time.Second || !h.p.frozen[pid] {
					t.Fatalf("expected fresh grace for the browser, got %+v", s.Groups[0])
				}
				h.step(4 * time.Second)
				if h.p.closed[pid] || h.p.killed[pid] {
					t.Fatal("browser closed before its own grace expired")
				}
				h.step(time.Second)
				if !h.p.closed[pid] || h.p.killed[pid] {
					t.Fatal("browser must receive a polite close once its grace expires")
				}
			})
		}
	}
}

func TestDirectCheckModesAndUnreachableDirectPath(t *testing.T) {
	for _, tc := range []struct {
		name, mode, ip string
		status         Status
		warn           bool
	}{
		{"block", "block", "95.24.1.1", Suspect, false},
		{"warn", "warn", "95.24.1.1", OK, true},
		{"off", "off", "95.24.1.1", OK, false},
		{"unreachable in block", "block", "", OK, false},
		{"unreachable in warn", "warn", "", OK, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newDirectLeakHarness(t, func(c *config.Config) { c.DirectCheck = tc.mode })
			r := directLeakProbe(false)
			r.DirectIP = tc.ip
			if r.DirectIP == "" {
				r.DirectCountry = ""
			}
			h.probeFull(r)
			h.probeFull(r)
			h.want(tc.status)
			warnings := 0
			for _, e := range h.events {
				if e.Kind == EvDirectWarn && e.Notify {
					warnings++
				}
			}
			if warnings > 1 || (warnings == 1) != tc.warn || h.g.Snapshot(h.now).DirectWarning != tc.warn ||
				h.p.frozen[claude.PID] != (tc.status == Suspect) {
				t.Fatalf("incorrect direct policy: warnings=%d frozen=%v", warnings, h.p.frozen[claude.PID])
			}
		})
	}
}

func TestDecliningFirstRunStartsFreshGrace(t *testing.T) {
	h := newHarness(t)
	c := h.g.cfg.Clone()
	c.NeverClose = false
	c.Grace = config.Duration(5 * time.Second)
	h.g.SetConfig(h.now, c)
	h.g.SetAwaitOnboarding(func() bool { return true })
	h.step(0)
	h.probe("82.10.20.30", "DE")
	h.step(time.Minute)
	h.want(Suspect)
	if err := h.g.Update(h.now, func(c *config.Config) {
		c.Allow = config.Allow{}
		c.AllowInitialized = true
	}); err != nil {
		t.Fatal(err)
	}
	h.step(4 * time.Second)
	if h.p.closed[claude.PID] || h.p.killed[claude.PID] {
		t.Fatal("first-run grace was used up while waiting for the answer")
	}
	h.step(time.Second)
	h.want(Blocked)
	if !h.p.closed[claude.PID] {
		t.Fatal("expected a polite close after the new grace period")
	}
}

func TestExitPauseOnlyNotifiesAfterFreshProbe(t *testing.T) {
	for _, tc := range []struct {
		name    string
		unpause func(*harness)
		ip, cc  string
		notify  bool
	}{
		{"manual with recovery", func(h *harness) { h.g.Unpause(h.now) }, "64.137.54.87", "NL", false},
		{"timer with persistent leak", func(h *harness) { h.step(time.Minute + time.Second) }, "95.24.1.1", "RU", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newDirectLeakHarness(t, func(c *config.Config) { c.NeverClose = false })
			h.probe("64.137.54.87", "NL")
			h.g.Pause(h.now, time.Minute)
			h.probeFull(directLeakProbe(false))
			h.events = nil
			tc.unpause(h)
			h.want(Suspect)
			if !h.p.frozen[directLeakChrome.PID] || h.had(EvFrozen) {
				t.Fatal("unpausing must freeze the browser silently even after a cached direct leak")
			}
			h.step(h.g.cfg.Grace.D() + time.Second)
			h.want(Suspect)
			h.probe(tc.ip, tc.cc)
			notified := false
			for _, e := range h.events {
				notified = notified || e.Kind == EvFrozen && e.Notify
				if e.Kind == EvResumed && e.Notify {
					t.Fatal("silent precaution must not emit a recovery notification")
				}
			}
			if notified != tc.notify || h.p.frozen[directLeakChrome.PID] != tc.notify {
				t.Fatalf("fresh probe: notification=%v, frozen=%v", notified, h.p.frozen[directLeakChrome.PID])
			}
		})
	}
}

func TestFirstRunNeverAutoAllowsGeoBlockedOrPendingOnboarding(t *testing.T) {
	// 1. Geo-blocked countries and unknown country must never be auto-allowed on first run.
	for _, cc := range []string{"RU", "BY", "CN", "HK", "IR", ""} {
		h := newHarness(t)
		h.step(0)
		h.probe("95.24.1.1", cc)
		h.want(Suspect)
		if !h.g.Snapshot(h.now).Config.Allow.IsEmpty() || h.had(EvAutoAllowed) {
			t.Fatalf("first run auto-allowed restricted/unknown country %q", cc)
		}
		if !h.p.frozen[claude.PID] {
			t.Fatalf("claude unfrozen on first run for country %q", cc)
		}
	}

	// 2. Even for NL, while GUI onboarding window awaits user confirmation, stay frozen.
	h := newHarness(t)
	c := h.g.cfg.Clone()
	c.NeverClose = false
	c.Grace = config.Duration(5 * time.Second)
	h.g.SetConfig(h.now, c)
	pending := true
	h.g.SetAwaitOnboarding(func() bool { return pending })

	h.step(0)
	h.probe("64.137.54.87", "NL")
	h.want(Suspect)
	if !h.g.Snapshot(h.now).Config.Allow.IsEmpty() || !h.p.frozen[claude.PID] {
		t.Fatal("first run auto-allowed IP before user answered onboarding prompt")
	}
	// Grace timer must not kill apps while waiting for onboarding answer.
	h.step(10 * time.Second)
	if h.p.closed[claude.PID] || h.g.Snapshot(h.now).Status == Blocked {
		t.Fatal("apps were closed while waiting for first-run onboarding confirmation")
	}
	// User clicks "Yes, this is my VPN" in onboarding window -> AllowCurrentIP unfreezes immediately.
	if err := h.g.AllowCurrentIPErr(h.now); err != nil {
		t.Fatalf("AllowCurrentIPErr failed: %v", err)
	}
	pending = false
	h.want(OK)
	if h.p.frozen[claude.PID] {
		t.Fatal("claude still frozen after user confirmed VPN IP in onboarding")
	}
}

func TestKnownBadIPBeforeUnpauseStaysFrozenOnProbeError(t *testing.T) {
	for _, block := range []bool{false, true} {
		h := newHarness(t, "64.137.54.87")
		c := h.g.cfg.Clone()
		c.BlockWhenOffline = block
		c.RouteCheck = false
		c.NeverClose = false
		c.Grace = config.Duration(5 * time.Second)
		h.g.SetConfig(h.now, c)

		h.step(0)
		h.probe("64.137.54.87", "NL")
		h.g.Pause(h.now, 15*time.Minute)
		// VPN drops to foreign IP while paused.
		h.probe("95.24.1.1", "RU")
		h.g.Unpause(h.now)
		h.step(500 * time.Millisecond)
		if !h.p.frozen[claude.PID] {
			t.Fatalf("block_when_offline=%v: expected claude frozen immediately on unpause", block)
		}
		// Post-pause probe fails (offline / timeout): must NEVER thaw apps over a known foreign IP.
		h.offline()
		h.step(500 * time.Millisecond)
		if !h.p.frozen[claude.PID] || h.status() != Suspect {
			t.Fatalf("block_when_offline=%v: app thawed after failed probe despite known foreign IP", block)
		}
		// Grace countdown must also resume rather than hanging forever in awaitingProbe.
		h.step(5 * time.Second)
		if h.status() != Blocked || !h.p.closed[claude.PID] {
			t.Fatalf("block_when_offline=%v: expected grace to expire to Blocked after failed post-pause probe, got %v", block, h.status())
		}
	}

	// Contrast: when the IP during pause was allowed (routine NetChanged precaution) and
	// BlockWhenOffline is false, a post-pause offline probe still releases the precaution cleanly.
	hOK := newHarness(t, "64.137.54.87")
	cOK := hOK.g.cfg.Clone()
	cOK.BlockWhenOffline = false
	cOK.RouteCheck = false
	hOK.g.SetConfig(hOK.now, cOK)
	hOK.step(0)
	hOK.probe("64.137.54.87", "NL")
	hOK.g.Pause(hOK.now, 15*time.Minute)
	hOK.g.Unpause(hOK.now)
	if !hOK.p.frozen[claude.PID] {
		t.Fatal("expected precautionary freeze immediately on unpause")
	}
	hOK.offline()
	hOK.want(OK)
	if hOK.p.frozen[claude.PID] {
		t.Fatal("expected routine post-pause precaution to release on offline when BlockWhenOffline=false and no bad IP was seen")
	}
}

func TestKnownDirectLeakStaysFrozenAcrossDirectTimeouts(t *testing.T) {
	// 1. Confirmed direct leak followed by empty DirectIP timeouts must stay frozen.
	h := newDirectLeakHarness(t, nil)
	r := ProbeResult{
		IP: "64.137.54.87", Country: "NL", Votes: 2,
		Proxy:    "http://127.0.0.1:7890",
		DirectIP: "95.24.1.1", DirectCountry: "RU",
	}
	h.probeFull(r)
	if !h.p.frozen[claude.PID] || h.p.frozen[directLeakChrome.PID] {
		t.Fatalf("expected claude frozen and chrome running on direct leak, got claude=%v chrome=%v",
			h.p.frozen[claude.PID], h.p.frozen[directLeakChrome.PID])
	}

	h.step(2 * time.Second)
	r.DirectIP, r.DirectCountry = "", ""
	h.probeFull(r)
	h.step(500 * time.Millisecond)
	if !h.p.frozen[claude.PID] || h.status() != Suspect {
		t.Fatal("terminal app thawed on single empty direct probe while proxy leak remained unresolved")
	}
	if s := h.g.Snapshot(h.now); s.DirectIP != "95.24.1.1" || s.Reason != DirectLeak {
		t.Fatalf("expected sticky DirectIP=95.24.1.1 and Reason=DirectLeak, got ip=%q reason=%v", s.DirectIP, s.Reason)
	}

	// 2. Resolving via an allowed direct IP clears the leak, and a later empty direct probe does not re-freeze.
	h.step(2 * time.Second)
	r.DirectIP, r.DirectCountry = "64.137.54.87", "NL"
	h.probeFull(r)
	h.want(OK)
	if h.p.frozen[claude.PID] {
		t.Fatal("expected claude to resume once direct IP became allowed")
	}
	h.step(5 * time.Second)
	r.DirectIP, r.DirectCountry = "", ""
	h.probeFull(r)
	h.want(OK)
	if h.p.frozen[claude.PID] {
		t.Fatal("empty direct probe after allowed direct IP must not falsely freeze")
	}

	// 3. Re-trigger leak, then network change clears the latched direct leak so an unreachable direct path on the new network is OK.
	r.DirectIP, r.DirectCountry = "95.24.1.1", "RU"
	h.probeFull(r)
	h.want(Suspect)
	h.fp = "en0=192.168.88.10"
	h.step(500 * time.Millisecond)
	r.DirectIP, r.DirectCountry = "", ""
	h.probeFull(r)
	h.want(OK)
	if h.p.frozen[claude.PID] {
		t.Fatal("network change must clear previous network's latched direct leak")
	}
}

func TestTrustRequiresConfirmedPhysicalExit(t *testing.T) {
	good := ProbeResult{IP: "203.0.113.7", Country: "NL", Votes: 2, NetID: "router"}
	for _, tc := range []struct {
		name, reason string
		change       func(*ProbeResult)
	}{
		{"tunnel", "vpn_active", func(r *ProbeResult) { r.Tunnel = true }},
		{"proxy", "vpn_active", func(r *ProbeResult) { r.Proxy = "http://localhost" }},
		{"pac", "vpn_active", func(r *ProbeResult) { r.PAC = "wpad" }},
		{"country", "geo_blocked", func(r *ProbeResult) { r.Country = "CN" }},
		{"ipv6", "geo_blocked", func(r *ProbeResult) { r.IP6 = "2001:db8::1"; r.Country6 = "RU" }},
		{"route", "geo_blocked", func(r *ProbeResult) {
			r.Routes = []RouteResult{{Service: "Claude", IP: "183.12.106.139", Country: "CN"}}
		}},
		{"unknown", "unverified_ip", func(r *ProbeResult) { r.Country = "" }},
		{"disagreement", "unverified_ip", func(r *ProbeResult) { r.Others = []string{"203.0.113.8"} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, "192.0.2.1")
			h.step(0)
			bad := good
			tc.change(&bad)
			h.probeFull(bad)
			if h.g.TrustCurrentNetwork(h.now, "home") {
				t.Fatal("unsafe trust saved")
			}
			h.probeFull(good)
			if h.g.TrustNetwork(h.now, "old-router", "home") || !h.g.TrustNetwork(h.now, good.NetID, "home") {
				t.Fatal("router identity")
			}
			h.want(OK)
			h.probeFull(bad)
			s := h.g.Snapshot(h.now)
			if s.TrustBlock != tc.reason || s.Network != "" || s.CanTrust || s.TrustedSuppressed != "home" {
				t.Fatalf("bad trust status: %q %q", s.Network, s.TrustBlock)
			}
			h.want(Suspect)
			h.probeFull(good)
			h.want(OK)
		})
	}
}

func TestOrphanDuringFreeze(t *testing.T) {
	for _, action := range []string{"ok", "pause", "shutdown", "removed", "reused", "retry", "blocked", "blocked_reused"} {
		t.Run(action, func(t *testing.T) {
			h := newHarness(t, "192.0.2.1")
			const pid = 321
			h.p.procs = append(h.p.procs, procs.Proc{PID: pid, PPID: claude.PID, Start: 42, Name: "git", StopKnown: true})
			h.step(0)
			h.probe("203.0.113.7", "CN")
			h.p.remove(claude.PID)
			child := &h.p.procs[len(h.p.procs)-1]
			child.PPID = 1
			h.step(time.Second)
			if s := h.g.Snapshot(h.now); s.Frozen != 1 || len(s.FrozenPIDs) != 1 || !child.Stopped {
				t.Fatal("lost orphan")
			}
			h.events = nil
			before := h.p.resumes[pid]
			switch action {
			case "pause":
				h.g.Pause(h.now, time.Minute)
			case "shutdown":
				h.g.Shutdown()
			case "removed":
				if err := h.g.ToggleApp(h.now, "claude"); err != nil {
					t.Fatal(err)
				}
			case "blocked":
				h.g.cfg.NeverClose = false
				h.step(h.g.cfg.Grace.D() + time.Second)
				if !h.p.closed[pid] {
					t.Fatal("orphan not closed")
				}
				// Orphan ignores SIGTERM and stays alive past close_timeout -> must be killed.
				h.step(h.g.cfg.CloseTimeout.D() + time.Second)
				if !h.p.killed[pid] {
					t.Fatal("surviving orphan not killed after close_timeout")
				}
				return
			case "blocked_reused":
				h.g.cfg.NeverClose = false
				h.step(h.g.cfg.Grace.D() + time.Second)
				if !h.p.closed[pid] {
					t.Fatal("orphan not closed")
				}
				// PID gets reused by another process before close_timeout -> must not kill it.
				child.Start++
				h.step(h.g.cfg.CloseTimeout.D() + time.Second)
				if h.p.killed[pid] {
					t.Fatal("reused PID was killed after close_timeout")
				}
				return
			case "reused":
				child.Start++
				h.step(time.Second)
				h.probe("192.0.2.1", "US")
				if h.p.resumes[pid] != before || h.g.Snapshot(h.now).Frozen != 0 {
					t.Fatal("reused PID")
				}
				return
			case "retry":
				h.p.resumeErr = errors.New("temporary")
				h.probe("192.0.2.1", "US")
				if h.had(EvResumed) || h.g.Snapshot(h.now).Frozen != 1 {
					t.Fatal("reported success before resume")
				}
				h.p.resumeErr = nil
				h.step(time.Second)
			default:
				h.probe("192.0.2.1", "US")
			}
			if child.Stopped || h.p.resumes[pid] != before+1 || h.g.Snapshot(h.now).Frozen != 0 {
				t.Fatal("orphan not released exactly once")
			}
		})
	}
}

func TestUntrackedOwnedStopRecovery(t *testing.T) {
	for _, reuse := range []bool{false, true} {
		h := newHarness(t, "192.0.2.1")
		h.step(0)
		h.probe("192.0.2.1", "US")
		h.p.procs = append(h.p.procs, procs.Proc{PID: 321, Start: 42, PPID: 1, Name: "git", StopKnown: true, Stopped: true})
		h.g.ownedStops[321] = 42
		h.p.resumeErr = errors.New("retry")
		h.step(time.Second)
		if s := h.g.Snapshot(h.now); s.Frozen != 1 || s.EnforceErr == "" || len(h.g.pendingResume) != 1 {
			t.Fatal("untracked stop missing from retry queue")
		}
		h.p.resumeErr = nil
		if reuse {
			h.p.procs[2].Start++
		}
		h.step(time.Second)
		if (h.p.resumes[321] > 0) == reuse || h.g.Snapshot(h.now).Frozen != 0 || len(h.g.pendingResume) != 0 {
			t.Fatalf("incorrect recovery, reused=%v", reuse)
		}
	}

	t.Run("recovers orphan stop while another app group is frozen", func(t *testing.T) {
		h := newHarness(t, "192.0.2.1")
		h.g.cfg.Apps = []string{"claude", "cursor"}
		h.g.cfg.AppRules = map[string]config.Allow{
			"cursor": {Countries: []string{"DE"}},
		}
		h.g.setConfig(h.g.cfg)
		h.step(0)
		// Shared group (claude) is OK on 192.0.2.1/US, cursor group is Suspect (needs DE).
		h.probe("192.0.2.1", "US")
		h.p.procs = append(h.p.procs, procs.Proc{PID: 555, Start: 77, PPID: 1, Name: "git", StopKnown: true, Stopped: true})
		h.g.ownedStops[555] = 77
		h.step(time.Second)
		if h.p.resumes[555] != 1 {
			t.Fatalf("expected untracked ownedStop to be resumed even while cursor group is frozen, got %d", h.p.resumes[555])
		}
		if _, left := h.g.ownedStops[555]; left {
			t.Fatal("untracked ownedStop remained tracked after resume")
		}
	})
}
