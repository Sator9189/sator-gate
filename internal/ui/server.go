package ui

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sator/sator-gate/internal/app"
	"github.com/sator/sator-gate/internal/config"
	"github.com/sator/sator-gate/internal/guard"
	"github.com/sator/sator-gate/internal/procs"
)

//go:embed panel
var panelFiles embed.FS

// Server is the local API behind the SATOR Gate panel. It listens on 127.0.0.1 only,
// and every request needs the random token from panel.json (readable by the user
// only), so neither another site in a browser nor another user can reach it.
type Server struct {
	G       *guard.Guard
	Stats   *app.Stats
	Version string
	Procs   procs.Controller // optional override for /api/procs; defaults to procs.New()
	// Optional hooks the tray provides.
	UpdateAvailable func() string
	UpdateInfo      func() UpdateInfo
	InstallUpdate   func()
	OpenPanel       func(page string)
	ExportDir       string             // optional override for .mobileconfig export; defaults to ~/Downloads
	RevealFunc      func(string) error // optional override for Reveal; defaults to app.Reveal

	news *whatsNew

	tgWaiting bool // a link was opened in Telegram, waiting for the user to press Start

	extLastSeen atomic.Int64 // unix nanoseconds of the latest GET /ext/v1/state

	scanMu     sync.Mutex
	scanAt     time.Time
	scanCounts map[string]int
	scanNames  map[string][]string

	leakMu      sync.Mutex
	leakRunning bool
	leakReport  *app.LeakReport
	first       *onboarding
	token       string
	addr        string
}

// ExtActive reports whether the browser extension polled /ext/v1/state within the last 90 seconds.
func (s *Server) ExtActive(now time.Time) bool {
	ns := s.extLastSeen.Load()
	if ns == 0 {
		return false
	}
	return now.Sub(time.Unix(0, ns)) < 90*time.Second
}

const tokenHeader = "X-Sator-Token"

// OnboardingPending: a fresh install that hasn't been through the first setup.
func (s *Server) OnboardingPending() bool { return s.first != nil && s.first.isPending() }

// PanelInfo is what `sator-gate panel` reads to find the server.
type PanelInfo struct {
	URL   string `json:"url"`
	Token string `json:"token"`
}

func panelInfoPath() string { return filepath.Join(app.Dir(), "panel.json") }

// ReadPanelInfo returns the address of the running SATOR Gate's panel.
func ReadPanelInfo() (PanelInfo, error) {
	var p PanelInfo
	b, err := os.ReadFile(panelInfoPath())
	if err != nil {
		return p, err
	}
	return p, json.Unmarshal(b, &p)
}

// Start listens on a random local port and serves until ctx ends.
func (s *Server) Start(ctx context.Context) error {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return err
	}
	s.token = hex.EncodeToString(b)
	s.news = newWhatsNew(s.Version)
	s.first = newOnboarding()
	s.addr = ln.Addr().String()
	info, _ := json.Marshal(PanelInfo{URL: "http://" + s.addr + "/", Token: s.token})
	if err := os.WriteFile(panelInfoPath(), info, 0o600); err != nil {
		ln.Close()
		return err
	}

	mux := http.NewServeMux()
	static, _ := fs.Sub(panelFiles, "panel")
	mux.Handle("GET /", http.FileServer(http.FS(static)))
	mux.HandleFunc("GET /api/state", s.state)
	mux.HandleFunc("GET /api/procs", s.procsList)
	mux.HandleFunc("GET /api/countries", func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, countryList()) })
	mux.HandleFunc("POST /api/do", s.do)

	srv := &http.Server{Handler: s.guardRequest(mux), ReadHeaderTimeout: 5 * time.Second}
	go func() {
		<-ctx.Done()
		_ = os.Remove(panelInfoPath())
		_ = srv.Close()
	}()
	go func() { _ = srv.Serve(ln) }()
	return nil
}

// guardRequest checks the Host (against DNS rebinding), the port-isolated
// X-Sator-Token header for /api/* (stored in sessionStorage instead of a
// host-wide 127.0.0.1 cookie), and Origin for POSTs.
func (s *Server) guardRequest(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != s.addr {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if t := r.URL.Query().Get("t"); t != "" && !s.tokenOK(t) {
			http.Error(w, "Откройте панель из меню SATOR Gate. Open the panel from the SATOR Gate menu.", http.StatusUnauthorized)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			if !s.tokenOK(r.Header.Get(tokenHeader)) {
				http.Error(w, "Откройте панель из меню SATOR Gate. Open the panel from the SATOR Gate menu.", http.StatusUnauthorized)
				return
			}
			if r.Method == http.MethodPost && r.Header.Get("Origin") != "http://"+s.addr {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:")
		w.Header().Set("X-Frame-Options", "DENY")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) tokenOK(t string) bool {
	return subtle.ConstantTimeCompare([]byte(t), []byte(s.token)) == 1
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(v)
}

// ---- state ----

type countryJSON struct {
	Code string `json:"code"`
	Name string `json:"name"`
	Flag string `json:"flag"`
}

func countryOf(cc string) *countryJSON {
	if cc == "" {
		return nil
	}
	return &countryJSON{Code: cc, Name: CountryName(cc), Flag: Flag(cc)}
}

type ruleJSON struct {
	IPs       []string      `json:"ips"`
	Countries []countryJSON `json:"countries"`
}

func ruleOf(a config.Allow) ruleJSON {
	r := ruleJSON{IPs: append([]string{}, a.IPs...), Countries: []countryJSON{}}
	for _, cc := range a.Countries {
		r.Countries = append(r.Countries, *countryOf(cc))
	}
	return r
}

type appJSON struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Custom    bool      `json:"custom"`
	Browser   bool      `json:"browser"`
	Match     []string  `json:"match,omitempty"`
	Enabled   bool      `json:"enabled"`
	Running   bool      `json:"running"`
	ProcCount int       `json:"procCount"`
	Procs     []string  `json:"procs,omitempty"`
	Status    string    `json:"status"`
	Rule      *ruleJSON `json:"rule"`
}

type procCandidate struct {
	Name  string `json:"name"`
	Match string `json:"match"`
}

func isSystemProcPath(normPath string) bool {
	if normPath == "" {
		return false
	}
	for _, pfx := range []string{"/System/", "/Library/Apple/", "/usr/libexec/", "/sbin/", "/usr/sbin/"} {
		if strings.HasPrefix(normPath, pfx) {
			return true
		}
	}
	lower := strings.ToLower(normPath)
	return strings.HasPrefix(lower, "c:/windows/")
}

func isSatorSelfProc(p procs.Proc, selfPID int) bool {
	if p.PID <= 1 || p.PID == selfPID {
		return true
	}
	base := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(p.Name), ".exe"))
	if base == "sator-gate" {
		return true
	}
	lp := strings.ToLower(filepath.ToSlash(p.Path))
	return strings.Contains(lp, "/sator gate.app/") || strings.Contains(lp, "/sator-gate/")
}

func candidateFromProc(p procs.Proc) (procCandidate, bool) {
	norm := filepath.ToSlash(strings.TrimSpace(p.Path))
	if isSystemProcPath(norm) {
		return procCandidate{}, false
	}
	lower := strings.ToLower(norm)
	if idx := strings.Index(lower, ".app/"); idx > 0 {
		if slash := strings.LastIndexByte(norm[:idx], '/'); slash >= 0 && slash+1 < idx {
			bundleName := strings.TrimSpace(norm[slash+1 : idx])
			bundleMatch := norm[slash : idx+len(".app/")]
			if bundleName != "" {
				return procCandidate{Name: bundleName, Match: bundleMatch}, true
			}
		}
	}
	exe := strings.TrimSpace(p.Name)
	if exe == "" && norm != "" {
		exe = filepath.Base(norm)
	}
	if exe == "" {
		return procCandidate{}, false
	}
	name := exe
	if strings.HasSuffix(strings.ToLower(name), ".exe") {
		name = name[:len(name)-4]
	}
	return procCandidate{Name: name, Match: exe}, true
}

func (s *Server) procsList(w http.ResponseWriter, _ *http.Request) {
	ctrl := s.Procs
	if ctrl == nil {
		ctrl = procs.New()
	}
	all, err := ctrl.List()
	if err != nil {
		writeJSON(w, []procCandidate{})
		return
	}
	selfPID := os.Getpid()
	cfg := s.G.Snapshot(time.Now()).Config
	targets := procs.Targets(cfg)
	protected := map[int]bool{}
	for _, p := range procs.Filter(all, targets, selfPID) {
		protected[p.PID] = true
	}
	seenMatch := map[string]bool{}
	seenName := map[string]bool{}
	out := []procCandidate{}
	for _, p := range all {
		if protected[p.PID] || isSatorSelfProc(p, selfPID) {
			continue
		}
		if s.Procs == nil && (runtime.GOOS == "darwin" || runtime.GOOS == "linux") && strings.TrimSpace(p.Path) == "" {
			continue
		}
		cand, ok := candidateFromProc(p)
		if !ok {
			continue
		}
		alreadyProtected := false
		for _, t := range targets {
			if strings.EqualFold(t.Name, cand.Name) || t.Rule.Match(procs.Proc{Name: cand.Name, Path: cand.Match}) {
				alreadyProtected = true
				break
			}
		}
		if alreadyProtected {
			continue
		}
		mk := strings.ToLower(cand.Match)
		nk := strings.ToLower(cand.Name)
		if seenMatch[mk] || seenName[nk] {
			continue
		}
		seenMatch[mk] = true
		seenName[nk] = true
		out = append(out, cand)
	}
	sort.Slice(out, func(i, j int) bool {
		li, lj := strings.ToLower(out[i].Name), strings.ToLower(out[j].Name)
		if li != lj {
			return li < lj
		}
		return out[i].Name < out[j].Name
	})
	if len(out) > 40 {
		out = out[:40]
	}
	writeJSON(w, out)
}

func panelStatus(s guard.Snapshot) string {
	if s.Paused() {
		return "paused"
	}
	return [...]string{"starting", "ok", "frozen", "blocked"}[s.Status]
}

// scanDisabledPresets detects running built-in presets that are not yet enabled in config,
// cached briefly so 1-second UI polling stays cheap.
func (s *Server) scanDisabledPresets(now time.Time, enabled []string) (map[string]int, map[string][]string) {
	s.scanMu.Lock()
	defer s.scanMu.Unlock()
	if now.Sub(s.scanAt) < 2*time.Second && s.scanCounts != nil {
		return s.scanCounts, s.scanNames
	}
	ctrl := s.Procs
	if ctrl == nil {
		ctrl = procs.New()
	}
	all, err := ctrl.List()
	counts := map[string]int{}
	names := map[string][]string{}
	if err == nil {
		var targets []procs.Target
		for _, p := range procs.Presets {
			if !slices.Contains(enabled, p.ID) {
				targets = append(targets, procs.Target{ID: p.ID, Name: p.Name, Rule: p.Rule()})
			}
		}
		if len(targets) > 0 {
			seen := map[string]map[string]bool{}
			for _, pr := range procs.Filter(all, targets, os.Getpid()) {
				counts[pr.AppID]++
				if nm := strings.TrimSpace(pr.Name); nm != "" {
					if seen[pr.AppID] == nil {
						seen[pr.AppID] = map[string]bool{}
					}
					if !seen[pr.AppID][nm] && len(names[pr.AppID]) < 6 {
						seen[pr.AppID][nm] = true
						names[pr.AppID] = append(names[pr.AppID], nm)
					}
				}
			}
		}
	}
	s.scanAt = now
	s.scanCounts = counts
	s.scanNames = names
	return counts, names
}

func (s *Server) state(w http.ResponseWriter, _ *http.Request) {
	now := time.Now()
	snap := s.G.Snapshot(now)
	cfg := snap.Config
	running := map[string]bool{}
	procCount := map[string]int{}
	procNames := map[string][]string{}
	procSeen := map[string]map[string]bool{}
	for _, p := range snap.Running {
		running[p.AppID] = true
		procCount[p.AppID]++
		if name := strings.TrimSpace(p.Name); name != "" {
			if procSeen[p.AppID] == nil {
				procSeen[p.AppID] = map[string]bool{}
			}
			if !procSeen[p.AppID][name] && len(procNames[p.AppID]) < 6 {
				procSeen[p.AppID][name] = true
				procNames[p.AppID] = append(procNames[p.AppID], name)
			}
		}
	}
	if disCounts, disNames := s.scanDisabledPresets(now, cfg.Apps); len(disCounts) > 0 {
		for id, cnt := range disCounts {
			if !running[id] && cnt > 0 {
				running[id] = true
				procCount[id] = cnt
				procNames[id] = disNames[id]
			}
		}
	}
	groupStatus := map[string]string{}
	for _, gr := range snap.Groups {
		st := [...]string{"starting", "ok", "frozen", "blocked"}[gr.Status]
		for _, a := range gr.Apps {
			groupStatus[a] = st
		}
	}
	appStatus := func(id, name string, isRunning bool) string {
		st := groupStatus[name]
		if !isRunning {
			return st
		}
		// Any process error for this app takes precedence over partial freeze state.
		if snap.EnforceErrApps[id] != "" {
			return "error"
		}
		if snap.FrozenApps[id] {
			return "frozen"
		}
		if (st == "frozen" || st == "blocked") && snap.EnforceErr != "" {
			return "error"
		}
		if st == "frozen" {
			return "ok" // process is running and not actually frozen yet
		}
		return st
	}
	var apps []appJSON
	presetIDs := map[string]bool{}
	presetNames := map[string]bool{}
	for _, p := range procs.Presets {
		presetIDs[p.ID] = true
		presetNames[strings.ToLower(p.Name)] = true
		a := appJSON{
			ID: p.ID, Name: p.Name, Browser: p.Browser,
			Enabled: slices.Contains(cfg.Apps, p.ID), Running: running[p.ID],
			ProcCount: procCount[p.ID], Procs: procNames[p.ID],
			Status: appStatus(p.ID, p.Name, running[p.ID]),
		}
		if r, ok := cfg.AppRules[p.ID]; ok {
			rj := ruleOf(r)
			a.Rule = &rj
		}
		apps = append(apps, a)
	}
	for _, c := range cfg.CustomApps {
		id := strings.ToLower(strings.TrimSpace(c.Name))
		if presetIDs[id] || presetNames[id] {
			continue
		}
		a := appJSON{
			ID: id, Name: c.Name, Custom: true, Match: c.Match,
			Enabled: true, Running: running[id],
			ProcCount: procCount[id], Procs: procNames[id],
			Status: appStatus(id, c.Name, running[id]),
		}
		if r, ok := cfg.AppRules[id]; ok {
			rj := ruleOf(r)
			a.Rule = &rj
		}
		apps = append(apps, a)
	}
	var hist []map[string]string
	for i := len(snap.History) - 1; i >= 0; i-- {
		e := snap.History[i]
		line := EventLine(e)
		hist = append(hist, map[string]string{"time": e.At.Local().Format("15:04:05"), "date": e.At.Local().Format("02.01"),
			"text": strings.TrimSpace(line[strings.Index(line, " ")+1:]), "kind": eventKind(e.Kind)})
	}
	var trusted []map[string]any
	for _, n := range cfg.TrustedNetworks {
		trusted = append(trusted, map[string]any{
			"name":       n.Name,
			"id":         n.ID,
			"current":    n.ID == snap.NetID && snap.Network != "",
			"suppressed": n.ID == snap.NetID && snap.Network == "",
		})
	}
	update := ""
	if s.UpdateAvailable != nil {
		update = s.UpdateAvailable()
	}
	var upd UpdateInfo
	if s.UpdateInfo != nil {
		upd = s.UpdateInfo()
	}
	newsVer, newsNotes := s.news.get()
	pausedUntil := ""
	if snap.Paused() {
		if snap.PausedUntil.Sub(now) > 24*time.Hour {
			pausedUntil = "forever"
		} else {
			pausedUntil = snap.PausedUntil.Format("15:04")
		}
	}
	tgLinked, tgLastErr, tgLastSent := app.TG.Status()
	tgSentStr := ""
	if !tgLastSent.IsZero() {
		tgSentStr = tgLastSent.Local().Format("15:04:05")
	}
	writeJSON(w, map[string]any{
		"lang": Lang, "goos": runtime.GOOS, "version": s.Version, "repoUrl": app.RepoURL, "studioUrl": app.StudioURL, "serverTime": now.Unix(),
		"status": panelStatus(snap), "statusText": StatusLine(snap), "reason": reasonKey(snap.Reason), "reasonText": reasonText(snap.Reason),
		"enforceError": snap.EnforceErr, "configReadOnly": snap.ConfigReadOnly,
		"graceLeft": int(snap.GraceLeft.Seconds()), "paused": snap.Paused(), "pausedUntil": pausedUntil,
		"ip": snap.IP, "country": countryOf(snap.Country), "directIp": snap.DirectIP, "directCountry": countryOf(snap.DirectCountry),
		"proxy": snap.Proxy, "pac": snap.PAC, "directWarning": snap.DirectWarning,
		"directIpChanged": snap.DirectIPChanged, "prevDirectIp": snap.PrevDirectIP,
		"ip6": snap.IP6, "country6": countryOf(snap.Country6), "ip6Failed": snap.IP6Failed,
		"others": snap.Others, "offline": snap.Offline, "allowedNow": snap.AllowedNow,
		"dns": snap.DNS, "dnsCountry": countryOf(snap.DNSCountry), "dnsLeak": snap.DNSLeak,
		"routes": snap.Routes, "intel": snap.Intel, "splitMode": cfg.SplitMode, "extActive": s.ExtActive(now),
		"netId": snap.NetID, "network": snap.Network, "trusted": trusted,
		"canTrust": snap.CanTrust, "trustBlock": snap.TrustBlock, "trustedSuppressed": snap.TrustedSuppressed,
		"apps": apps, "allow": ruleOf(cfg.Allow),
		"settings": map[string]any{
			"grace": int(cfg.Grace.D().Seconds()), "close_timeout": int(cfg.CloseTimeout.D().Seconds()),
			"never_close": cfg.NeverClose, "route_check": cfg.RouteCheck,
			"split_mode": cfg.SplitMode, "ip_intel_check": cfg.IPIntelCheck, "ip_intel_mode": cfg.IPIntelMode,
			"check_interval": int(cfg.CheckInterval.D().Seconds()), "min_agree": cfg.MinAgree,
			"freeze_on_network_change": cfg.FreezeOnNetworkChange, "block_when_offline": cfg.BlockWhenOffline,
			"check_ipv6": cfg.CheckIPv6, "dns_check": cfg.DNSCheck, "direct_check": cfg.DirectCheck, "notifications": cfg.Notifications,
			"sound": cfg.Sound, "telegram_actions": cfg.TelegramActions,
			"menubar": cfg.MenuBar, "update_check": cfg.UpdateCheck, "language": cfg.Language, "usage_ping": cfg.UsagePing,
		},
		"autostart":  app.AutostartEnabled(),
		"stats":      map[string]any{"days": s.Stats.Last(14, now), "total": s.Stats.Total(), "session": snap.Counters},
		"history":    hist,
		"update":     update,
		"updateInfo": upd,
		"whatsNew":   map[string]any{"version": newsVer, "notes": newsNotes},
		"notes":      CurrentNotes(s.Version),
		"onboarding": map[string]any{"pending": s.first.isPending(), "suggest": s.first.suggest(cfg)},
		"usagePing":  cfg.UsagePing,
		"leaks":      s.leaks(),
		"telegram":   map[string]any{"linked": tgLinked, "waiting": s.waitingTG(), "lastErr": tgLastErr, "lastSent": tgSentStr},
		"vpsGroups":  app.VPSDomainGroups(),
		"paths":      map[string]string{"config": app.ConfigPath(), "log": app.LogPath()},
	})
}

// watchTG asks the service every few seconds whether the user pressed Start in the bot.
func (s *Server) watchTG() {
	s.leakMu.Lock()
	if s.tgWaiting {
		s.leakMu.Unlock()
		return
	}
	s.tgWaiting = true
	s.leakMu.Unlock()
	go func() {
		defer func() {
			s.leakMu.Lock()
			s.tgWaiting = false
			s.leakMu.Unlock()
		}()
		for i := 0; i < 60; i++ { // 3 minutes
			time.Sleep(3 * time.Second)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			linked := app.TG.Refresh(ctx)
			cancel()
			if linked {
				app.TG.Send(T("tg.hello"))
				return
			}
		}
	}()
}

func (s *Server) waitingTG() bool {
	s.leakMu.Lock()
	defer s.leakMu.Unlock()
	return s.tgWaiting
}

// checkLeaks runs the deep check in the background; the panel polls the state.
func (s *Server) checkLeaks(cfg *config.Config) {
	s.leakMu.Lock()
	defer s.leakMu.Unlock()
	if s.leakRunning {
		return
	}
	s.leakRunning = true
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
		defer cancel()
		r := app.CheckLeaks(ctx, cfg)
		s.leakMu.Lock()
		s.leakRunning, s.leakReport = false, &r
		s.leakMu.Unlock()
	}()
}

func (s *Server) leaks() map[string]any {
	s.leakMu.Lock()
	defer s.leakMu.Unlock()
	return map[string]any{"running": s.leakRunning, "report": s.leakReport}
}

func reasonKey(r guard.Reason) string {
	return [...]string{"", "net", "ip", "offline", "v6", "unconf", "dns", "route", "intel", "direct"}[r]
}

func eventKind(k guard.EventKind) string {
	switch k {
	case guard.EvFrozen, guard.EvDNSLeak, guard.EvIntelWarn, guard.EvPACWarn, guard.EvDirectWarn:
		return "warn"
	case guard.EvBlocked, guard.EvKilledNew, guard.EvOffline:
		return "bad"
	case guard.EvResumed, guard.EvUnblocked, guard.EvAutoAllowed, guard.EvAllowedIP, guard.EvAllowedCountry, guard.EvTrusted, guard.EvOnline:
		return "good"
	}
	return "info"
}

// ---- actions ----

type action struct {
	Op        string          `json:"op"`
	Value     string          `json:"value"`
	App       string          `json:"app"`
	Preset    string          `json:"preset"`
	ServerURL string          `json:"serverUrl"`
	VPSIP     string          `json:"vpsIp"`
	ClientIP  string          `json:"clientIp"`
	Minutes   int             `json:"minutes"`
	IPs       []string        `json:"ips"`
	Countries []string        `json:"countries"`
	Groups    []string        `json:"groups"`
	Settings  json.RawMessage `json:"settings"`
}

func (s *Server) do(w http.ResponseWriter, r *http.Request) {
	var a action
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&a); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if a.Op == "tg_detect_chat" {
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		defer cancel()
		id, label, err := app.TG.DetectChatID(ctx, a.Value)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			writeJSON(w, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, map[string]any{"ok": true, "chatId": id, "label": label})
		return
	}
	if a.Op == "export_mobileconfig" {
		preset := strings.TrimSpace(a.Preset)
		if preset == "" {
			preset = a.App
		}
		serverURL := strings.TrimSpace(a.ServerURL)
		if serverURL == "" {
			serverURL = a.Value
		}
		path, err := app.SaveMobileConfig(app.MobileConfigOptions{
			Preset:    preset,
			ServerURL: serverURL,
		}, s.ExportDir)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			writeJSON(w, map[string]string{"error": err.Error()})
			return
		}
		reveal := s.RevealFunc
		if reveal == nil {
			reveal = app.Reveal
		}
		_ = reveal(path)
		writeJSON(w, map[string]any{"ok": true, "path": path})
		return
	}
	if a.Op == "export_vps_kit" {
		vpsIP := strings.TrimSpace(a.VPSIP)
		if vpsIP == "" {
			vpsIP = a.Value
		}
		clientIP := strings.TrimSpace(a.ClientIP)
		if clientIP == "" {
			clientIP = a.App
		}
		path, count, err := app.SaveVPSKit(app.VPSKitOptions{
			VPSIP:    vpsIP,
			ClientIP: clientIP,
			Groups:   a.Groups,
			Lang:     Lang,
		}, s.ExportDir)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			writeJSON(w, map[string]string{"error": err.Error()})
			return
		}
		reveal := s.RevealFunc
		if reveal == nil {
			reveal = app.Reveal
		}
		_ = reveal(path)
		writeJSON(w, map[string]any{"ok": true, "path": path, "domains": count})
		return
	}
	if err := s.apply(a); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

func (s *Server) apply(a action) error {
	now := time.Now()
	g := s.G
	switch a.Op {
	case "allow_current_ip":
		return g.AllowCurrentIPErr(now)
	case "allow_current_country":
		return g.AllowCurrentCountryErr(now)
	case "add_ip", "remove_ip", "add_country", "remove_country":
		return s.editAllow(now, a)
	case "toggle_app":
		if err := g.ToggleApp(now, a.App); err != nil {
			return err
		}
		s.first.changed()
	case "set_rule":
		return s.setRule(now, a)
	case "remove_rule":
		return g.Update(now, func(c *config.Config) { delete(c.AppRules, a.App) })
	case "remove_custom":
		return g.Update(now, func(c *config.Config) {
			c.CustomApps = slices.DeleteFunc(c.CustomApps, func(x config.CustomApp) bool { return strings.ToLower(x.Name) == a.App })
			delete(c.AppRules, a.App)
		})
	case "add_custom":
		name := strings.TrimSpace(a.Value)
		var match []string
		for _, m := range a.IPs { // reused field: the match patterns
			if m = strings.TrimSpace(m); m != "" {
				match = append(match, m)
			}
		}
		if name == "" || len(match) == 0 {
			return errors.New(T("panel.err.custom"))
		}
		return g.Update(now, func(c *config.Config) {
			c.CustomApps = append(c.CustomApps, config.CustomApp{Name: name, Match: match})
		})
	case "trust_network":
		if a.App == "" || !g.TrustNetwork(now, a.App, a.Value) {
			switch g.Snapshot(now).TrustBlock {
			case "vpn_active":
				return errors.New(T("panel.err.trust.vpn"))
			case "geo_blocked":
				return errors.New(T("panel.err.trust.geo"))
			case "unverified_ip":
				return errors.New(T("panel.err.trust.unverified"))
			default:
				return errors.New(T("panel.err.trust"))
			}
		}
	case "untrust_network":
		return g.Update(now, func(c *config.Config) {
			c.TrustedNetworks = slices.DeleteFunc(c.TrustedNetworks, func(n config.TrustedNetwork) bool { return n.ID == a.Value })
		})
	case "rename_network":
		return g.Update(now, func(c *config.Config) {
			for i := range c.TrustedNetworks {
				if c.TrustedNetworks[i].ID == a.App && strings.TrimSpace(a.Value) != "" {
					c.TrustedNetworks[i].Name = strings.TrimSpace(a.Value)
				}
			}
		})
	case "pause":
		d := time.Duration(a.Minutes) * time.Minute
		if a.Minutes <= 0 {
			d = guard.Forever
		}
		g.Pause(now, d)
	case "unpause":
		g.Unpause(now)
	case "check_now":
		g.CheckNow(now)
	case "settings":
		return s.settings(now, a.Settings)
	case "restore_last_good":
		lg, err := config.LoadLastGood(app.ConfigPath())
		if err != nil {
			return err
		}
		prevLang, prevComment := Lang, config.CommentLang
		nextLang := app.Language(lg.Language)
		Lang = nextLang
		app.SetActiveLanguage(nextLang)
		config.CommentLang = nextLang
		if err := config.Save(app.ConfigPath(), lg); err != nil {
			Lang = prevLang
			app.SetActiveLanguage(prevLang)
			config.CommentLang = prevComment
			return err
		}
		g.SetConfig(now, lg)
	case "autostart":
		return app.SetAutostart(a.Value == "on")
	case "open_config":
		return app.OpenFile(app.ConfigPath())
	case "open_log":
		return app.OpenFile(app.LogPath())
	case "report":
		p := filepath.Join(app.Dir(), "sator-gate-report.txt")
		if err := os.WriteFile(p, []byte(app.MaskedReport(s.Version)), 0o600); err != nil {
			return err
		}
		return app.OpenFile(p)
	case "open_url":
		if a.Value != "" && (a.Value == app.RepoURL || a.Value == app.StudioURL || (app.TelegramURL != "" && a.Value == app.TelegramURL) || strings.HasPrefix(a.Value, app.RepoURL+"/")) {
			return app.OpenURL(a.Value)
		}
		return errors.New("unknown link")
	case "onboard_not_vpn":
		// First run, the IP that got allowed is the home one: forget it and mark initialized
		// so the guard never auto-allows the rejected IP again.
		return g.Update(now, func(c *config.Config) {
			c.Allow = config.Allow{}
			c.AllowInitialized = true
		})
	case "onboard_done":
		if a.Value == "on" || a.Value == "off" {
			if err := g.Update(now, func(c *config.Config) { c.UsagePing = a.Value }); err != nil {
				return err
			}
		}
		s.first.finish()
	case "usage_ping":
		if a.Value != "on" && a.Value != "off" {
			return errors.New("usage_ping: on or off")
		}
		return g.Update(now, func(c *config.Config) { c.UsagePing = a.Value })
	case "tg_config":
		if err := app.TG.Configure(a.Value, a.App); err != nil {
			return err
		}
		app.TG.Send(T("tg.hello"))
	case "tg_link":
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		u, err := app.TG.Link(ctx)
		if err != nil {
			return errors.New(T("panel.err.tg"))
		}
		s.watchTG()
		return app.OpenURL(u)
	case "tg_unlink":
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		return app.TG.Unlink(ctx)
	case "tg_test":
		app.TG.SendWithActions(T("tg.test"), s.G.Snapshot(now).Config.TelegramActions)
	case "check_leaks":
		s.checkLeaks(s.G.Snapshot(now).Config)
	case "dismiss_whatsnew":
		s.news.dismiss()
	case "open_panel":
		if s.OpenPanel == nil {
			return errors.New("no panel")
		}
		s.OpenPanel(a.Value)
	case "install_update":
		if s.InstallUpdate == nil {
			return errors.New("no update")
		}
		go s.InstallUpdate()
	default:
		return errors.New("unknown op " + a.Op)
	}
	return nil
}

func (s *Server) editAllow(now time.Time, a action) error {
	v := strings.TrimSpace(a.Value)
	switch a.Op {
	case "add_ip":
		if _, err := config.ParseIPOrNet(v); err != nil {
			return err
		}
	case "add_country":
		v = strings.ToUpper(v)
		if len(v) != 2 {
			return errors.New(T("panel.err.country"))
		}
	}
	target := func(c *config.Config) *config.Allow {
		if a.App == "" {
			return &c.Allow
		}
		r := c.AppRules[a.App]
		return &r
	}
	return s.G.Update(now, func(c *config.Config) {
		if a.App != "" && c.AppRules == nil {
			c.AppRules = map[string]config.Allow{}
		}
		al := target(c)
		switch a.Op {
		case "add_ip":
			al.AddIP(v)
		case "remove_ip":
			al.RemoveIP(v)
		case "add_country":
			al.AddCountry(v)
		case "remove_country":
			al.RemoveCountry(v)
		}
		if a.App != "" {
			c.AppRules[a.App] = *al
		} else {
			c.AllowInitialized = true
		}
	})
}

func (s *Server) setRule(now time.Time, a action) error {
	rule := config.Allow{}
	for _, ip := range a.IPs {
		if _, err := config.ParseIPOrNet(ip); err != nil {
			return err
		}
		rule.AddIP(ip)
	}
	for _, cc := range a.Countries {
		rule.AddCountry(cc)
	}
	if rule.IsEmpty() {
		// A rule that allows nothing would keep the app frozen forever; start from the shared list.
		rule = s.G.Snapshot(now).Config.Allow
	}
	return s.G.Update(now, func(c *config.Config) {
		if c.AppRules == nil {
			c.AppRules = map[string]config.Allow{}
		}
		c.AppRules[a.App] = rule
	})
}

func (s *Server) settings(now time.Time, raw json.RawMessage) error {
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return err
	}
	// Validate every key and value type before mutating config so invalid compound payloads never partially apply.
	enums := map[string][]string{
		"dns_check":     {"warn", "block", "off"},
		"direct_check":  {"block", "warn", "off"},
		"ip_intel_mode": {"info", "warn", "block"},
		"menubar":       {"ip", "country", "icon"},
		"language":      {"auto", "ru", "en"},
		"usage_ping":    {"ask", "on", "off"},
	}
	numMins := map[string]int{
		"grace":          0,
		"close_timeout":  0,
		"check_interval": 3,
		"min_agree":      1,
	}
	boolKeys := map[string]bool{
		"freeze_on_network_change": true,
		"block_when_offline":       true,
		"never_close":              true,
		"route_check":              true,
		"split_mode":               true,
		"ip_intel_check":           true,
		"check_ipv6":               true,
		"notifications":            true,
		"sound":                    true,
		"telegram_actions":         true,
		"update_check":             true,
	}
	for k, rawVal := range m {
		switch {
		case enums[k] != nil:
			v, ok := rawVal.(string)
			if !ok || !slices.Contains(enums[k], v) {
				return errors.New("bad " + k + ": " + strconv.Quote(v))
			}
		case boolKeys[k]:
			if _, ok := rawVal.(bool); !ok {
				return errors.New("bad boolean for " + k)
			}
		default:
			if _, isNum := numMins[k]; isNum {
				if _, ok := rawVal.(float64); !ok {
					return errors.New("bad number for " + k)
				}
			} else {
				return errors.New("unknown setting: " + k)
			}
		}
	}
	num := func(k string, min int) (int, bool) {
		f, ok := m[k].(float64)
		if !ok {
			return 0, false
		}
		return max(int(f), min), true
	}
	err := s.G.Update(now, func(c *config.Config) {
		if n, ok := num("grace", 0); ok {
			c.Grace = config.Duration(time.Duration(n) * time.Second)
		}
		if n, ok := num("close_timeout", 0); ok {
			c.CloseTimeout = config.Duration(time.Duration(n) * time.Second)
		}
		if n, ok := num("check_interval", 3); ok {
			c.CheckInterval = config.Duration(time.Duration(n) * time.Second)
		}
		if n, ok := num("min_agree", 1); ok {
			c.MinAgree = n
		}
		for k, dst := range map[string]*bool{
			"freeze_on_network_change": &c.FreezeOnNetworkChange, "block_when_offline": &c.BlockWhenOffline,
			"never_close": &c.NeverClose, "route_check": &c.RouteCheck,
			"split_mode": &c.SplitMode, "ip_intel_check": &c.IPIntelCheck,
			"check_ipv6": &c.CheckIPv6, "notifications": &c.Notifications,
			"sound": &c.Sound, "telegram_actions": &c.TelegramActions,
			"update_check": &c.UpdateCheck,
		} {
			if v, ok := m[k].(bool); ok {
				*dst = v
			}
		}
		if v, ok := m["dns_check"].(string); ok {
			c.DNSCheck = v
		}
		if v, ok := m["direct_check"].(string); ok {
			c.DirectCheck = v
		}
		if v, ok := m["ip_intel_mode"].(string); ok {
			c.IPIntelMode = v
		}
		if v, ok := m["menubar"].(string); ok {
			c.MenuBar = v
		}
		if v, ok := m["usage_ping"].(string); ok {
			c.UsagePing = v
		}
		if v, ok := m["language"].(string); ok {
			c.Language = v
		}
	})
	if err != nil {
		return err
	}
	if v, ok := m["language"].(string); ok {
		Lang = app.Language(v)
		app.SetActiveLanguage(Lang)
		config.CommentLang = Lang
	}
	return nil
}
