package ui

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sator/sator-gate/internal/app"
	"github.com/sator/sator-gate/internal/config"
	"github.com/sator/sator-gate/internal/guard"
	"github.com/sator/sator-gate/internal/procs"
)

type noProcs struct{}

func (noProcs) List() ([]procs.Proc, error) { return nil, nil }
func (noProcs) Freeze(procs.Proc) error     { return nil }
func (noProcs) Resume(procs.Proc) error     { return nil }
func (noProcs) Close(procs.Proc) error      { return nil }
func (noProcs) Kill(procs.Proc) error       { return nil }

func startServer(t *testing.T) (*Server, PanelInfo, *guard.Guard) {
	t.Setenv("SATOR_GATE_DIR", t.TempDir())
	cfg := config.Default()
	cfg.Allow.IPs = []string{"64.137.54.87"}
	g := guard.New(cfg, guard.Deps{Fingerprint: func() string { return "x" }, StartProbe: func(uint64, *config.Config) {},
		Procs: noProcs{}, SaveConfig: func(*config.Config) error { return nil }})
	g.Step(time.Now())
	g.HandleProbe(time.Now(), guard.ProbeResult{IP: "64.137.54.87", Country: "NL", Votes: 2})
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	s := &Server{G: g, Stats: app.LoadStats(), Version: "0.1.0"}
	if err := s.Start(ctx); err != nil {
		t.Fatal(err)
	}
	info, err := ReadPanelInfo()
	if err != nil {
		t.Fatal(err)
	}
	return s, info, g
}

func TestServerAuth(t *testing.T) {
	_, info, g := startServer(t)
	plain := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	// No token: refused.
	if r, _ := plain.Get(info.URL + "api/state"); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("no token: %d", r.StatusCode)
	}
	// Wrong token: refused.
	if r, _ := plain.Get(info.URL + "?t=nope"); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("bad token: %d", r.StatusCode)
	}
	// DNS rebinding: a foreign Host header is refused even with the token.
	req, _ := http.NewRequest("GET", info.URL+"?t="+info.Token, nil)
	req.Host = "evil.example:80"
	if r, _ := plain.Do(req); r.StatusCode != http.StatusForbidden {
		t.Fatalf("foreign host: %d", r.StatusCode)
	}

	// The real flow: open page (no host-wide Set-Cookie!), then authenticate API via X-Sator-Token.
	c := &http.Client{}
	r, err := c.Get(info.URL + "?t=" + info.Token)
	if err != nil || r.StatusCode != 200 {
		t.Fatalf("open panel: %v %d", err, r.StatusCode)
	}
	if len(r.Cookies()) > 0 {
		t.Fatalf("panel must not issue host-wide cookies on 127.0.0.1, got %v", r.Cookies())
	}
	reqState, _ := http.NewRequest("GET", info.URL+"api/state", nil)
	reqState.Header.Set(tokenHeader, info.Token)
	r, err = c.Do(reqState)
	if err != nil || r.StatusCode != 200 {
		t.Fatalf("api/state with token header: %v %d", err, r.StatusCode)
	}
	var st map[string]any
	_ = json.NewDecoder(r.Body).Decode(&st)
	if st["status"] != "ok" || st["ip"] != "64.137.54.87" {
		t.Fatalf("state: %v", st)
	}

	// A POST from another origin (a site the user visits) is refused even with the token.
	post := func(origin, body string) int {
		req, _ := http.NewRequest("POST", info.URL+"api/do", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(tokenHeader, info.Token)
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		r, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return r.StatusCode
	}
	if code := post("https://evil.example", `{"op":"pause","minutes":0}`); code != http.StatusForbidden {
		t.Fatalf("cross-site post: %d", code)
	}
	if g.Snapshot(time.Now()).Paused() {
		t.Fatal("cross-site post paused protection")
	}
	// From the panel itself it works.
	if code := post(strings.TrimSuffix(info.URL, "/"), `{"op":"add_country","value":"de"}`); code != 200 {
		t.Fatalf("panel post: %d", code)
	}
	if got := g.Snapshot(time.Now()).Config.Allow.Countries; len(got) != 1 || got[0] != "DE" {
		t.Fatalf("countries %v", got)
	}
	if code := post(strings.TrimSuffix(info.URL, "/"), `{"op":"add_ip","value":"not an ip"}`); code != http.StatusBadRequest {
		t.Fatalf("bad ip accepted: %d", code)
	}
	// Compound settings with one invalid enum or wrong field type must fail atomically.
	if code := post(strings.TrimSuffix(info.URL, "/"), `{"op":"settings","settings":{"split_mode":true,"dns_check":"bogus"}}`); code != http.StatusBadRequest {
		t.Fatalf("invalid compound settings accepted: %d", code)
	}
	if code := post(strings.TrimSuffix(info.URL, "/"), `{"op":"settings","settings":{"split_mode":true,"grace":"not-a-number"}}`); code != http.StatusBadRequest {
		t.Fatalf("wrong type in compound settings accepted: %d", code)
	}
	if g.Snapshot(time.Now()).Config.SplitMode {
		t.Fatal("split_mode mutated on invalid compound settings request")
	}
	// Rejecting first-run IP marks AllowInitialized so it cannot auto-allow again.
	if code := post(strings.TrimSuffix(info.URL, "/"), `{"op":"onboard_not_vpn"}`); code != 200 {
		t.Fatalf("onboard_not_vpn failed: %d", code)
	}
	if cfg := g.Snapshot(time.Now()).Config; !cfg.Allow.IsEmpty() || !cfg.AllowInitialized {
		t.Fatalf("expected empty initialized allow after onboard_not_vpn: %+v", cfg)
	}
}

func TestLanguageSettingRollsBackOnSaveError(t *testing.T) {
	t.Setenv("SATOR_GATE_DIR", t.TempDir())
	cfg := config.Default()
	g := guard.New(cfg, guard.Deps{
		Fingerprint: func() string { return "x" },
		StartProbe:  func(uint64, *config.Config) {},
		Procs:       noProcs{},
		SaveConfig:  func(*config.Config) error { return context.DeadlineExceeded },
	})
	s := &Server{G: g, Stats: app.LoadStats(), Version: "0.2.2"}
	Lang = "ru"
	config.CommentLang = "ru"
	if err := s.settings(time.Now(), json.RawMessage(`{"language":"en"}`)); err == nil {
		t.Fatal("expected error when SaveConfig fails")
	}
	if Lang != "ru" || config.CommentLang != "ru" {
		t.Fatalf("Lang mutated despite save failure: Lang=%q CommentLang=%q", Lang, config.CommentLang)
	}
}

func TestExtGuard(t *testing.T) {
	h := extGuard(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok")) }))
	try := func(host, origin string) (int, string) {
		r := httptest.NewRequest("GET", "/ext/v1/state", nil)
		r.Host = host
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code, w.Header().Get("Access-Control-Allow-Origin")
	}
	if c, cors := try("127.0.0.1:"+ExtPort, "chrome-extension://abc"); c != 200 || cors != "chrome-extension://abc" {
		t.Fatalf("extension: %d %q", c, cors)
	}
	if c, _ := try("127.0.0.1:"+ExtPort, "https://evil.example"); c != 403 {
		t.Fatalf("website origin: %d", c)
	}
	if c, _ := try("evil.example:"+ExtPort, ""); c != 403 {
		t.Fatalf("rebinding host: %d", c)
	}
}

type failingFreezeProcs struct {
	p procs.Proc
}

func (f failingFreezeProcs) List() ([]procs.Proc, error) { return []procs.Proc{f.p}, nil }
func (failingFreezeProcs) Freeze(procs.Proc) error       { return context.DeadlineExceeded }
func (failingFreezeProcs) Resume(procs.Proc) error       { return nil }
func (failingFreezeProcs) Close(procs.Proc) error        { return nil }
func (failingFreezeProcs) Kill(procs.Proc) error         { return nil }

func TestAppStatusReflectsActualFreezeFailure(t *testing.T) {
	t.Setenv("SATOR_GATE_DIR", t.TempDir())
	cfg := config.Default()
	cfg.Allow.IPs = []string{"64.137.54.87"}
	cfg.AllowInitialized = true
	claude := procs.Proc{PID: 4242, Name: "Claude", Path: "/Applications/Claude.app/Contents/MacOS/Claude"}
	g := guard.New(cfg, guard.Deps{
		Fingerprint: func() string { return "x" },
		StartProbe:  func(uint64, *config.Config) {},
		Procs:       failingFreezeProcs{p: claude},
		SaveConfig:  func(*config.Config) error { return nil },
	})
	now := time.Now()
	g.Step(now)
	g.HandleProbe(now, guard.ProbeResult{IP: "95.24.1.1", Country: "RU", Votes: 2})

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	s := &Server{G: g, Stats: app.LoadStats(), Version: "0.2.0"}
	if err := s.Start(ctx); err != nil {
		t.Fatal(err)
	}
	info, err := ReadPanelInfo()
	if err != nil {
		t.Fatal(err)
	}
	c := &http.Client{}
	req, _ := http.NewRequest("GET", info.URL+"api/state", nil)
	req.Header.Set(tokenHeader, info.Token)
	r, err := c.Do(req)
	if err != nil || r.StatusCode != 200 {
		t.Fatalf("api/state: %v %d", err, r.StatusCode)
	}
	var st struct {
		EnforceError string `json:"enforceError"`
		Apps         []struct {
			ID      string `json:"id"`
			Running bool   `json:"running"`
			Status  string `json:"status"`
		} `json:"apps"`
	}
	if err := json.NewDecoder(r.Body).Decode(&st); err != nil {
		t.Fatal(err)
	}
	if st.EnforceError == "" {
		t.Fatal("expected enforceError in /api/state")
	}
	for _, a := range st.Apps {
		if a.ID == "claude" {
			if !a.Running || a.Status != "error" {
				t.Fatalf("expected running claude with status=error when Freeze fails, got running=%v status=%q", a.Running, a.Status)
			}
			return
		}
	}
	t.Fatal("claude not found in /api/state apps")
}

type staticProcs struct {
	list []procs.Proc
}

func (s staticProcs) List() ([]procs.Proc, error) { return s.list, nil }
func (staticProcs) Freeze(procs.Proc) error       { return nil }
func (staticProcs) Resume(procs.Proc) error       { return nil }
func (staticProcs) Close(procs.Proc) error        { return nil }
func (staticProcs) Kill(procs.Proc) error         { return nil }

func TestExtActiveProcsEndpointAndRestoreLastGood(t *testing.T) {
	t.Setenv("SATOR_GATE_DIR", t.TempDir())

	// Prepare a valid config + config.yaml.last-good on disk, then simulate damaged read-only startup.
	Lang = "ru"
	config.CommentLang = "ru"
	good := config.Default()
	good.Language = "en"
	good.Apps = []string{"claude", "kimi"}
	good.Allow.IPs = []string{"64.137.54.87"}
	good.AllowInitialized = true
	good.IPIntelMode = "warn"
	good.Sound = true
	good.TelegramActions = true
	if err := config.Save(app.ConfigPath(), good); err != nil {
		t.Fatal(err)
	}

	mockProcs := staticProcs{list: []procs.Proc{
		{PID: 10, PPID: 1, Name: "sator-gate", Path: "/Applications/SATOR Gate.app/Contents/MacOS/sator-gate"},
		{PID: 20, PPID: 1, Name: "launchd", Path: "/sbin/launchd"},
		{PID: 21, PPID: 1, Name: "trustd", Path: "/usr/libexec/trustd"},
		{PID: 22, PPID: 1, Name: "Finder", Path: "/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder"},
		{PID: 30, PPID: 1, Name: "Claude", Path: "/Applications/Claude.app/Contents/MacOS/Claude"},
		{PID: 31, PPID: 30, Name: "Claude Helper", Path: "/Applications/Claude.app/Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper"},
		{PID: 40, PPID: 1, Name: "Obsidian", Path: "/Applications/Obsidian.app/Contents/MacOS/Obsidian"},
		{PID: 41, PPID: 40, Name: "Obsidian Helper", Path: "/Applications/Obsidian.app/Contents/Frameworks/Obsidian Helper.app/Contents/MacOS/Obsidian Helper"},
		{PID: 50, PPID: 1, Name: "ollama", Path: "/opt/homebrew/bin/ollama"},
	}}

	damagedCfg := good.Clone()
	g := guard.New(damagedCfg, guard.Deps{
		Fingerprint:    func() string { return "x" },
		StartProbe:     func(uint64, *config.Config) {},
		Procs:          mockProcs,
		SaveConfig:     func(c *config.Config) error { return config.Save(app.ConfigPath(), c) },
		ConfigReadOnly: true,
	})
	now := time.Now()
	g.Step(now)
	g.HandleProbe(now, guard.ProbeResult{IP: "64.137.54.87", Country: "NL", Votes: 2})

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	s := &Server{G: g, Stats: app.LoadStats(), Version: "0.3.0", Procs: mockProcs}
	if err := s.Start(ctx); err != nil {
		t.Fatal(err)
	}
	info, err := ReadPanelInfo()
	if err != nil {
		t.Fatal(err)
	}
	c := &http.Client{}

	getJSON := func(path string, dst any) {
		t.Helper()
		req, _ := http.NewRequest("GET", info.URL+path, nil)
		req.Header.Set(tokenHeader, info.Token)
		r, err := c.Do(req)
		if err != nil || r.StatusCode != 200 {
			t.Fatalf("GET %s: err=%v status=%d", path, err, r.StatusCode)
		}
		defer r.Body.Close()
		if err := json.NewDecoder(r.Body).Decode(dst); err != nil {
			t.Fatalf("decode %s: %v", path, err)
		}
	}

	// 1. Before /ext/v1/state poll, extActive must be false, configReadOnly true, and Claude procCount=2.
	var st1 struct {
		ExtActive      bool `json:"extActive"`
		ConfigReadOnly bool `json:"configReadOnly"`
		Apps           []struct {
			ID        string   `json:"id"`
			ProcCount int      `json:"procCount"`
			Procs     []string `json:"procs"`
		} `json:"apps"`
	}
	getJSON("api/state", &st1)
	if st1.ExtActive {
		t.Fatal("expected extActive=false before extension poll")
	}
	if !st1.ConfigReadOnly {
		t.Fatal("expected configReadOnly=true in damaged mode")
	}
	foundClaude := false
	for _, a := range st1.Apps {
		if a.ID == "claude" {
			foundClaude = true
			if a.ProcCount != 2 || len(a.Procs) != 2 {
				t.Fatalf("expected claude procCount=2 procs=2, got %+v", a)
			}
		}
	}
	if !foundClaude {
		t.Fatal("claude missing in apps")
	}

	// 2. Simulate extension polling extState -> extActive becomes true, and expires after 90s.
	wExt := httptest.NewRecorder()
	s.extState(wExt, httptest.NewRequest("GET", "/ext/v1/state", nil))
	if !s.ExtActive(time.Now()) {
		t.Fatal("expected ExtActive=true right after extState")
	}
	if s.ExtActive(time.Now().Add(91 * time.Second)) {
		t.Fatal("expected ExtActive=false after >90s")
	}
	getJSON("api/state", &st1)
	if !st1.ExtActive {
		t.Fatal("expected extActive=true in /api/state")
	}

	// 3. GET /api/procs excludes system paths, self, and protected Claude, and groups Obsidian.app + ollama.
	var cands []procCandidate
	getJSON("api/procs", &cands)
	if len(cands) != 2 || cands[0].Name != "Obsidian" || cands[0].Match != "/Obsidian.app/" || cands[1].Name != "ollama" || cands[1].Match != "ollama" {
		t.Fatalf("unexpected /api/procs candidates: %+v", cands)
	}

	// 4. POST restore_last_good repairs config.yaml, lifts configReadOnly, and restores settings + comment language.
	Lang = "ru"
	config.CommentLang = "ru"
	reqRestore, _ := http.NewRequest("POST", info.URL+"api/do", strings.NewReader(`{"op":"restore_last_good"}`))
	reqRestore.Header.Set("Content-Type", "application/json")
	reqRestore.Header.Set(tokenHeader, info.Token)
	reqRestore.Header.Set("Origin", strings.TrimSuffix(info.URL, "/"))
	rRestore, err := c.Do(reqRestore)
	if err != nil || rRestore.StatusCode != 200 {
		t.Fatalf("restore_last_good failed: err=%v status=%d", err, rRestore.StatusCode)
	}
	rRestore.Body.Close()
	if Lang != "en" || config.CommentLang != "en" {
		t.Fatalf("expected Lang/CommentLang updated before Save in restore_last_good, got Lang=%q CommentLang=%q", Lang, config.CommentLang)
	}

	var st2 struct {
		Status         string         `json:"status"`
		ConfigReadOnly bool           `json:"configReadOnly"`
		Settings       map[string]any `json:"settings"`
	}
	getJSON("api/state", &st2)
	if st2.ConfigReadOnly || st2.Status != "ok" {
		t.Fatalf("expected configReadOnly=false and status=ok after restore_last_good, got %+v", st2)
	}
	if st2.Settings["ip_intel_mode"] != "warn" || st2.Settings["sound"] != true || st2.Settings["telegram_actions"] != true {
		t.Fatalf("expected restored settings ip_intel_mode/sound/telegram_actions, got %+v", st2.Settings)
	}

	// 5. Update new settings via POST /api/do (settings).
	reqSet, _ := http.NewRequest("POST", info.URL+"api/do", strings.NewReader(`{"op":"settings","settings":{"ip_intel_mode":"block","sound":false,"telegram_actions":false}}`))
	reqSet.Header.Set("Content-Type", "application/json")
	reqSet.Header.Set(tokenHeader, info.Token)
	reqSet.Header.Set("Origin", strings.TrimSuffix(info.URL, "/"))
	rSet, err := c.Do(reqSet)
	if err != nil || rSet.StatusCode != 200 {
		t.Fatalf("settings update failed: err=%v status=%d", err, rSet.StatusCode)
	}
	rSet.Body.Close()
	if snap := g.Snapshot(time.Now()); snap.Config.IPIntelMode != "block" || snap.Config.Sound || snap.Config.TelegramActions {
		t.Fatalf("new settings not persisted: %+v", snap.Config)
	}
	Lang, config.CommentLang = "ru", "ru"
}

func TestServerExportMobileConfigAndDirectIPChangedState(t *testing.T) {
	s, info, g := startServer(t)
	exportDir := t.TempDir()
	var revealed string
	s.ExportDir = exportDir
	s.RevealFunc = func(p string) error {
		revealed = p
		return nil
	}

	c := &http.Client{}
	post := func(body string) (*http.Response, map[string]any) {
		req, _ := http.NewRequest("POST", info.URL+"api/do", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(tokenHeader, info.Token)
		req.Header.Set("Origin", strings.TrimSuffix(info.URL, "/"))
		r, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Body.Close()
		var m map[string]any
		_ = json.NewDecoder(r.Body).Decode(&m)
		return r, m
	}

	// 1. Explicit fields (`preset`, `serverUrl`) and legacy fallback (`app`, `value`) both work.
	r, m := post(`{"op":"export_mobileconfig","preset":"cloudflare","serverUrl":""}`)
	if r.StatusCode != 200 || m["ok"] != true || revealed == "" || m["path"] != revealed {
		t.Fatalf("export_mobileconfig explicit fields failed: status=%d resp=%+v revealed=%q", r.StatusCode, m, revealed)
	}
	revealed = ""
	rLegacy, mLegacy := post(`{"op":"export_mobileconfig","app":"quad9","value":""}`)
	if rLegacy.StatusCode != 200 || mLegacy["ok"] != true || revealed == "" {
		t.Fatalf("export_mobileconfig legacy fallback failed: status=%d resp=%+v", rLegacy.StatusCode, mLegacy)
	}

	// 2. Invalid custom URL rejected with 400.
	rBad, _ := post(`{"op":"export_mobileconfig","preset":"custom","serverUrl":"http://plain.example"}`)
	if rBad.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for plain http DoH, got %d", rBad.StatusCode)
	}

	// 3. Switch to split_mode and trigger DirectIP change -> /api/state exposes directIpChanged.
	now := time.Now()
	_ = g.Update(now, func(cfg *config.Config) { cfg.SplitMode = true })
	g.HandleProbe(now, guard.ProbeResult{
		IP: "64.137.54.87", Country: "NL", Votes: 2,
		DirectIP: "95.165.10.1", DirectCountry: "RU",
		Routes: []guard.RouteResult{{Service: "Claude", IP: "64.137.54.87", Country: "NL"}},
	})
	g.HandleProbe(now.Add(time.Second), guard.ProbeResult{
		IP: "95.165.99.2", Country: "RU", Votes: 2,
		DirectIP: "95.165.99.2", DirectCountry: "RU",
		Routes: []guard.RouteResult{{Service: "Claude", IP: "95.165.99.2", Country: "RU"}},
	})

	reqState, _ := http.NewRequest("GET", info.URL+"api/state", nil)
	reqState.Header.Set(tokenHeader, info.Token)
	rs, err := c.Do(reqState)
	if err != nil {
		t.Fatal(err)
	}
	defer rs.Body.Close()
	var st map[string]any
	_ = json.NewDecoder(rs.Body).Decode(&st)
	if st["directIpChanged"] != true || st["prevDirectIp"] != "95.165.10.1" || st["directIp"] != "95.165.99.2" {
		t.Fatalf("expected directIpChanged in /api/state, got changed=%v prev=%v cur=%v", st["directIpChanged"], st["prevDirectIp"], st["directIp"])
	}
	if groups, ok := st["vpsGroups"].([]any); !ok || len(groups) != 8 {
		t.Fatalf("expected 8 vpsGroups in /api/state, got %#v", st["vpsGroups"])
	}

	// 4. export_vps_kit supports explicit (`vpsIp`, `clientIp`) and legacy (`value`, `app`) fields; missing client IP is rejected with 400.
	revealed = ""
	rVPSBad, _ := post(`{"op":"export_vps_kit","vpsIp":"203.0.113.10","clientIp":"","groups":["claude"]}`)
	if rVPSBad.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 when client IP missing for VPS firewall, got %d", rVPSBad.StatusCode)
	}
	rVPS, mVPS := post(`{"op":"export_vps_kit","vpsIp":"203.0.113.10","clientIp":"95.165.12.44","groups":["claude","cursor","google_ai"]}`)
	if rVPS.StatusCode != 200 || mVPS["ok"] != true || revealed == "" || mVPS["path"] != revealed {
		t.Fatalf("export_vps_kit explicit fields failed: status=%d resp=%+v revealed=%q", rVPS.StatusCode, mVPS, revealed)
	}
	revealed = ""
	rVPSLegacy, mVPSLegacy := post(`{"op":"export_vps_kit","value":"203.0.113.10","app":"95.165.12.44","groups":["claude"]}`)
	if rVPSLegacy.StatusCode != 200 || mVPSLegacy["ok"] != true || revealed == "" {
		t.Fatalf("export_vps_kit legacy fallback failed: status=%d resp=%+v", rVPSLegacy.StatusCode, mVPSLegacy)
	}
}

func TestExtStateUnderSystemProxyDirectLeakAndPAC(t *testing.T) {
	t.Setenv("SATOR_GATE_DIR", t.TempDir())
	cfg := config.Default()
	cfg.Apps = []string{"claude"}
	cfg.RouteCheck = false
	cfg.DirectCheck = "block"
	cfg.Allow.IPs = []string{"64.137.54.87"}
	cfg.AllowInitialized = true

	fp := "x"
	g := guard.New(cfg, guard.Deps{
		Fingerprint: func() string { return fp },
		StartProbe:  func(uint64, *config.Config) {},
		Procs:       noProcs{},
		SaveConfig:  func(*config.Config) error { return nil },
	})
	now := time.Now()
	g.Step(now)
	// Static proxy is NL (allowed), direct path is RU (not allowed): terminal freezes, Chrome extension stays unpaused.
	g.HandleProbe(now, guard.ProbeResult{
		IP: "64.137.54.87", Country: "NL", Votes: 2,
		Proxy:    "http://127.0.0.1:7890",
		DirectIP: "95.24.1.1", DirectCountry: "RU",
	})

	s := &Server{G: g, Stats: app.LoadStats(), Version: "0.3.4"}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "http://127.0.0.1:47843/ext/v1/state", nil)
	s.extState(rec, req)
	var m map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	if m["pause"] != false || m["status"] != "ok" {
		t.Fatalf("expected Chrome extension to stay unpaused under valid static proxy, got %+v", m)
	}
	fp = "new network"
	g.Step(now.Add(time.Second))
	networkRec := httptest.NewRecorder()
	s.extState(networkRec, req)
	var networkState map[string]any
	if err := json.Unmarshal(networkRec.Body.Bytes(), &networkState); err != nil {
		t.Fatal(err)
	}
	if networkState["pause"] != true || networkState["status"] != "frozen" {
		t.Fatalf("extension must pause tabs during the first check on a new network: %+v", networkState)
	}

	// When PAC is also active alongside unallowed direct IP, browser traffic may be routed DIRECT -> extension pauses.
	g.HandleProbe(now.Add(2*time.Second), guard.ProbeResult{
		IP: "64.137.54.87", Country: "NL", Votes: 2,
		Proxy:    "http://127.0.0.1:7890",
		PAC:      "http://127.0.0.1:7890/pac",
		DirectIP: "95.24.1.1", DirectCountry: "RU",
	})
	rec2 := httptest.NewRecorder()
	s.extState(rec2, req)
	var m2 map[string]any
	if err := json.Unmarshal(rec2.Body.Bytes(), &m2); err != nil {
		t.Fatal(err)
	}
	if m2["pause"] != true {
		t.Fatalf("expected Chrome extension to pause when PAC + unallowed direct IP are active, got %+v", m2)
	}
	if err := g.Update(now.Add(3*time.Second), func(c *config.Config) { c.CheckIPv6 = !c.CheckIPv6 }); err != nil {
		t.Fatal(err)
	}
	if snap := g.Snapshot(now.Add(3 * time.Second)); snap.PAC != "" {
		t.Fatal("expected a cleared PAC measurement")
	}
	rec3 := httptest.NewRecorder()
	s.extState(rec3, req)
	var m3 map[string]any
	if err := json.Unmarshal(rec3.Body.Bytes(), &m3); err != nil {
		t.Fatal(err)
	}
	if m3["pause"] != true {
		t.Fatalf("extension must preserve the full freeze while PAC is being rechecked: %+v", m3)
	}
}

func TestDirectCheckRoundTripsThroughPanelSettings(t *testing.T) {
	t.Setenv("SATOR_GATE_DIR", t.TempDir())
	cfg := config.Default()
	cfg.RouteCheck = false
	cfg.Allow.IPs = []string{"64.137.54.87"}
	cfg.AllowInitialized = true
	g := guard.New(cfg, guard.Deps{
		Fingerprint: func() string { return "x" },
		StartProbe:  func(uint64, *config.Config) {},
		Procs:       noProcs{},
	})
	s := &Server{G: g, Stats: app.LoadStats(), Procs: noProcs{}, first: &onboarding{}, news: &whatsNew{}}
	now := time.Now()
	states := []struct {
		mode, status string
		warning      bool
	}{{"warn", "ok", true}, {"off", "ok", false}, {"block", "frozen", false}}
	for _, want := range states {
		if err := s.settings(now, json.RawMessage(`{"direct_check":"`+want.mode+`"}`)); err != nil {
			t.Fatal(err)
		}
		g.HandleProbe(now, guard.ProbeResult{IP: "64.137.54.87", Country: "NL", Votes: 2,
			Proxy: "http://127.0.0.1:7890", DirectIP: "95.24.1.1", DirectCountry: "RU"})
		rec := httptest.NewRecorder()
		s.state(rec, httptest.NewRequest("GET", "/api/state", nil))
		var got struct {
			Status        string
			DirectWarning bool
			Settings      map[string]any
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if got.Settings["direct_check"] != want.mode || got.Status != want.status || got.DirectWarning != want.warning {
			t.Fatalf("expected %+v, got %+v", want, got)
		}
	}
	if err := s.settings(now, json.RawMessage(`{"direct_check":"unexpected"}`)); err == nil {
		t.Fatal("panel accepted an unsupported direct_check value")
	}
}

func TestTrustActionChecksCurrentRouter(t *testing.T) {
	t.Setenv("SATOR_GATE_DIR", t.TempDir())
	cfg := config.Default()
	cfg.AllowInitialized = true
	cfg.Allow.Countries = []string{"US"}
	g := guard.New(cfg, guard.Deps{Fingerprint: func() string { return "x" }, StartProbe: func(uint64, *config.Config) {}, Procs: noProcs{}})
	s := &Server{G: g, Stats: app.LoadStats(), Procs: noProcs{}, first: &onboarding{}, news: &whatsNew{}}
	now := time.Now()
	g.Step(now)
	r := guard.ProbeResult{IP: "203.0.113.7", Country: "NL", Votes: 2, NetID: "new", Tunnel: true}
	g.HandleProbe(now, r)
	a := action{Op: "trust_network", App: "new", Value: "home"}
	if s.apply(a) == nil {
		t.Fatal("accepted a tunnel")
	}
	r.Tunnel = false
	g.HandleProbe(now, r)
	for _, id := range []string{"", "old"} {
		a.App = id
		if s.apply(a) == nil {
			t.Fatal("accepted stale router")
		}
	}
	a.App = "new"
	if err := s.apply(a); err != nil || g.Snapshot(now).Network != "home" {
		t.Fatalf("failed to save current router: %v", err)
	}
	readTrusted := func() (current, suppressed bool) {
		rec := httptest.NewRecorder()
		s.state(rec, httptest.NewRequest("GET", "/api/state", nil))
		var got struct {
			Trusted []struct {
				ID         string `json:"id"`
				Current    bool   `json:"current"`
				Suppressed bool   `json:"suppressed"`
			} `json:"trusted"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if len(got.Trusted) != 1 || got.Trusted[0].ID != "new" {
			t.Fatalf("unexpected trusted payload: %+v", got.Trusted)
		}
		return got.Trusted[0].Current, got.Trusted[0].Suppressed
	}
	if cur, sup := readTrusted(); !cur || sup {
		t.Fatalf("expected active router current=true suppressed=false, got %v/%v", cur, sup)
	}
	r.Country = "CN"
	g.HandleProbe(now, r)
	if g.Snapshot(now).AllowedNow {
		t.Fatal("router overrode country restriction")
	}
	if cur, sup := readTrusted(); cur || !sup {
		t.Fatalf("expected suppressed router current=false suppressed=true, got %v/%v", cur, sup)
	}
}
