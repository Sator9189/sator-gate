package app

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sator/sator-gate/internal/config"
	"github.com/sator/sator-gate/internal/guard"
	"github.com/sator/sator-gate/internal/netwatch"
	"github.com/sator/sator-gate/internal/procs"
)

type noopProcs struct{}

func (noopProcs) List() ([]procs.Proc, error) { return nil, nil }
func (noopProcs) Freeze(procs.Proc) error     { return nil }
func (noopProcs) Resume(procs.Proc) error     { return nil }
func (noopProcs) Close(procs.Proc) error      { return nil }
func (noopProcs) Kill(procs.Proc) error       { return nil }

func init() {
	// Never touch real host processes (like Claude or Codex) during unit tests.
	newProcs = func() procs.Controller { return noopProcs{} }
}

func TestMask(t *testing.T) {
	in := "2026-11-03 14:05:33 IP 64.137.54.87 v6 2a02:2698:1:2::5 short 2001:db8::1 local ::1 net 5c:62:8b:c0:3e:c6 allow 10.0.0.0/8"
	got := Mask(in)
	for _, leak := range []string{"64.137", "2a02", "2001:db8", "::1", "5c:62", "10.0.0.0"} {
		if strings.Contains(got, leak) {
			t.Fatalf("%q still in %q", leak, got)
		}
	}
	if !strings.Contains(got, "14:05:33") {
		t.Fatalf("time got masked: %q", got)
	}
}

func TestStats(t *testing.T) {
	t.Setenv("SATOR_GATE_DIR", t.TempDir())
	s := LoadStats()
	day1 := time.Date(2026, 11, 3, 12, 0, 0, 0, time.Local)
	s.Record(guard.Counters{Freezes: 2, Saves: 1, FrozenSeconds: 10}, day1)
	s.Record(guard.Counters{Freezes: 3, Saves: 2, FrozenSeconds: 15}, day1.Add(24*time.Hour))
	last := s.Last(3, day1.Add(24*time.Hour))
	if len(last) != 3 || last[1].Freezes != 2 || last[2].Freezes != 1 || last[2].FrozenSeconds != 5 {
		t.Fatalf("%+v", last)
	}
	// Survives a restart (the guard's counters start from zero again).
	s2 := LoadStats()
	s2.Record(guard.Counters{Freezes: 1}, day1.Add(24*time.Hour))
	if s2.Total().Freezes != 4 {
		t.Fatalf("total %+v", s2.Total())
	}
}

func TestDirectTelegram(t *testing.T) {
	var gotPath string
	var gotBody map[string]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	tg := &Telegram{queue: make(chan tgMsg, 1)}
	if tg.IsLinked() {
		t.Fatal("empty telegram config must not report linked")
	}
	if _, err := tg.Link(context.Background()); !errors.Is(err, errCloudDisabled) {
		t.Fatalf("expected errCloudDisabled, got %v", err)
	}
	tg.BotToken = "123:ABC"
	tg.ChatID = "999"
	tg.apiURL = srv.URL
	if !tg.IsLinked() {
		t.Fatal("expected direct telegram to be linked")
	}
	if err := tg.sendDirect(context.Background(), tg.BotToken, tg.ChatID, "hello"); err != nil {
		t.Fatalf("sendDirect: %v", err)
	}
	if gotPath != "/bot123:ABC/sendMessage" || gotBody["chat_id"] != "999" || gotBody["text"] != "hello" {
		t.Fatalf("unexpected request: path=%q body=%+v", gotPath, gotBody)
	}
}

func TestTelegramErrorAndReportNeverLeakToken(t *testing.T) {
	t.Setenv("SATOR_GATE_DIR", t.TempDir())
	secret := "999888777:AAFakeSecretTokenValue1234567890"
	tg := &Telegram{queue: make(chan tgMsg, 1), apiURL: "http://127.0.0.1:1"}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	err := tg.sendDirect(ctx, secret, "12345", "alert")
	if err == nil {
		t.Fatal("expected network error against closed port")
	}
	if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "AAFakeSecret") {
		t.Fatalf("telegram error leaked token: %q", err.Error())
	}
	Logf("telegram test err: %v", err)
	// Also test Mask directly on raw Go url.Error style string with bot token.
	raw := `Post "https://api.telegram.org/bot` + secret + `/sendMessage": dial tcp 149.154.167.220:443: i/o timeout`
	masked := Mask(raw)
	if strings.Contains(masked, secret) || strings.Contains(masked, "AAFakeSecret") {
		t.Fatalf("Mask failed to redact telegram token: %q", masked)
	}
	rep := MaskedReport("0.2.1")
	if strings.Contains(rep, secret) || strings.Contains(rep, "AAFakeSecret") {
		t.Fatalf("MaskedReport leaked token: %q", rep)
	}
}

func TestHardenProfilePermsAndReloadUpdatesLastGood(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("SATOR_GATE_DIR", dir)
	log1 := LogPath() + ".1"
	if err := os.WriteFile(log1, []byte("rotated log"), 0o644); err != nil {
		t.Fatal(err)
	}
	HardenProfilePerms()
	st, err := os.Stat(log1)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Fatalf("expected sator-gate.log.1 permissions 0600, got %o", st.Mode().Perm())
	}

	r := NewRunner(context.Background(), config.Default(), false)
	if err := os.WriteFile(ConfigPath(), []byte("apps: [claude, cursor]\nallow:\n  countries: [DE]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r.reloadIfEdited(time.Now())
	lg, err := config.LoadLastGood(ConfigPath())
	if err != nil || len(lg.Apps) != 2 || lg.Apps[1] != "cursor" {
		t.Fatalf("reloadIfEdited did not update config.yaml.last-good: err=%v lg=%+v", err, lg)
	}
}

func TestTelegramDetectChatIDAndPollActions(t *testing.T) {
	t.Setenv("SATOR_GATE_DIR", t.TempDir())
	var (
		mu             sync.Mutex
		updatesJSON    string
		answered       []string
		answerText     = map[string]string{}
		sentMarkup     any
		lastAllowedUpd string
		inFlight       int
		maxInFlight    int
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/getUpdates"):
			mu.Lock()
			inFlight++
			if inFlight > maxInFlight {
				maxInFlight = inFlight
			}
			lastAllowedUpd = r.URL.Query().Get("allowed_updates")
			body := updatesJSON
			updatesJSON = `{"ok":true,"result":[]}`
			mu.Unlock()
			select {
			case <-time.After(15 * time.Millisecond):
			case <-r.Context().Done():
			}
			mu.Lock()
			inFlight--
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(body))
		case strings.HasSuffix(r.URL.Path, "/answerCallbackQuery"):
			var p map[string]string
			_ = json.NewDecoder(r.Body).Decode(&p)
			mu.Lock()
			answered = append(answered, p["callback_query_id"])
			answerText[p["callback_query_id"]] = p["text"]
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
		case strings.HasSuffix(r.URL.Path, "/sendMessage"):
			var p map[string]any
			_ = json.NewDecoder(r.Body).Decode(&p)
			mu.Lock()
			sentMarkup = p["reply_markup"]
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	tg := &Telegram{queue: make(chan tgMsg, 4), apiURL: srv.URL, Lang: "ru", pollInterval: 20 * time.Millisecond}

	// 1. Invalid token rejected before HTTP call.
	if _, _, err := tg.DetectChatID(context.Background(), "badtoken"); err == nil {
		t.Fatal("expected invalid token error")
	}

	// 2. Empty updates returns friendly /start instruction.
	mu.Lock()
	updatesJSON = `{"ok":true,"result":[]}`
	mu.Unlock()
	if _, _, err := tg.DetectChatID(context.Background(), "123456:ABCDEF"); err == nil || !strings.Contains(err.Error(), "/start") {
		t.Fatalf("expected /start instruction on empty updates, got %v", err)
	}

	// 3. Detects latest update (my_chat_member after message) with label.
	mu.Lock()
	updatesJSON = `{"ok":true,"result":[
		{"update_id":1,"message":{"chat":{"id":111,"first_name":"Old","username":"olduser"}}},
		{"update_id":2,"my_chat_member":{"chat":{"id":-100555,"title":"Ops Alerts","username":"ops_ch"}}}
	]}`
	mu.Unlock()
	chatID, label, err := tg.DetectChatID(context.Background(), "123456:ABCDEF")
	if err != nil || chatID != "-100555" || label != "Ops Alerts (@ops_ch)" {
		t.Fatalf("DetectChatID = (%q, %q, %v)", chatID, label, err)
	}
	mu.Lock()
	gotAllowed := lastAllowedUpd
	mu.Unlock()
	if gotAllowed != `["message","edited_message","my_chat_member","callback_query"]` {
		t.Fatalf("DetectChatID did not pass explicit allowed_updates, got %q", gotAllowed)
	}

	// 4. SendWithActions attaches safe inline buttons without any allow-IP button.
	tg.BotToken = "123456:ABCDEF"
	tg.ChatID = "777888"
	if err := tg.sendDirect(context.Background(), tg.BotToken, tg.ChatID, "alert", true); err != nil {
		t.Fatalf("sendDirect with actions: %v", err)
	}
	mu.Lock()
	rawMarkup, _ := json.Marshal(sentMarkup)
	mu.Unlock()
	ms := string(rawMarkup)
	if !strings.Contains(ms, "sator:check") || !strings.Contains(ms, "sator:pause15") || strings.Contains(ms, "allow") {
		t.Fatalf("unexpected inline keyboard markup: %s", ms)
	}

	// 5. PollActions drains pre-existing backlog on startup (never firing stale pause15),
	// then dispatches live matching callbacks, ignores foreign/unknown ones, and skips
	// callbacks accumulated across a Mac sleep gap.
	fakeClock := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	tg.now = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return fakeClock
	}
	mu.Lock()
	updatesJSON = `{"ok":true,"result":[
		{"update_id":8,"callback_query":{"id":"cb-stale-pause","data":"sator:pause15","message":{"chat":{"id":777888}}}},
		{"update_id":9,"callback_query":{"id":"cb-stale-foreign","data":"sator:pause15","message":{"chat":{"id":666666}}}}
	]}`
	mu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	gotCmds := make(chan string, 8)
	done1 := make(chan struct{})
	go func() {
		defer close(done1)
		tg.PollActions(ctx, func() bool { return true }, func(cmd string) {
			gotCmds <- cmd
		})
	}()

	// Wait for startup drain to answer cb-stale-pause without emitting any command.
	deadlineDrain := time.After(2 * time.Second)
	for {
		mu.Lock()
		nAns := len(answered)
		mu.Unlock()
		if nAns >= 1 {
			break
		}
		select {
		case c := <-gotCmds:
			t.Fatalf("stale startup callback must not execute command, got %q", c)
		case <-time.After(10 * time.Millisecond):
		case <-deadlineDrain:
			t.Fatal("timed out waiting for startup callback drain")
		}
	}
	select {
	case c := <-gotCmds:
		t.Fatalf("stale startup callback executed command %q", c)
	default:
	}

	// Enqueue live callbacks while PollActions is running normally.
	mu.Lock()
	fakeClock = fakeClock.Add(4 * time.Second)
	updatesJSON = `{"ok":true,"result":[
		{"update_id":10,"callback_query":{"id":"cb-foreign","data":"sator:pause15","message":{"chat":{"id":666666}}}},
		{"update_id":11,"callback_query":{"id":"cb-check","data":"sator:check","message":{"chat":{"id":777888}}}},
		{"update_id":12,"callback_query":{"id":"cb-evil","data":"sator:allow_ip","message":{"chat":{"id":777888}}}},
		{"update_id":13,"callback_query":{"id":"cb-pause","data":"sator:pause15","message":{"chat":{"id":777888}}}}
	]}`
	mu.Unlock()

	var cmds []string
	deadline := time.After(2 * time.Second)
	for len(cmds) < 2 {
		select {
		case c := <-gotCmds:
			cmds = append(cmds, c)
		case <-deadline:
			t.Fatalf("timed out waiting for live PollActions commands, got %v", cmds)
		}
	}
	if cmds[0] != "check" || cmds[1] != "pause15" {
		t.Fatalf("unexpected commands handled: %v", cmds)
	}

	// Simulate Mac sleeping for 2 hours while a user tapped Pause 15m in Telegram:
	// first poll after wake must drain and skip cb-sleep-pause without calling handle.
	mu.Lock()
	fakeClock = fakeClock.Add(2 * time.Hour)
	updatesJSON = `{"ok":true,"result":[
		{"update_id":14,"callback_query":{"id":"cb-sleep-pause","data":"sator:pause15","message":{"chat":{"id":777888}}}}
	]}`
	mu.Unlock()

	deadlineSleep := time.After(2 * time.Second)
	for {
		mu.Lock()
		hasSleepAns := len(answered) >= 4
		mu.Unlock()
		if hasSleepAns {
			break
		}
		select {
		case c := <-gotCmds:
			t.Fatalf("callback accumulated during sleep must not execute, got %q", c)
		case <-time.After(10 * time.Millisecond):
		case <-deadlineSleep:
			t.Fatal("timed out waiting for post-sleep callback drain")
		}
	}
	mu.Lock()
	if maxInFlight > 1 {
		mu.Unlock()
		t.Fatalf("concurrent getUpdates calls overlapped before cancel (maxInFlight=%d)", maxInFlight)
	}
	mu.Unlock()
	cancel()
	<-done1
	deadlineIdle := time.After(time.Second)
	for {
		mu.Lock()
		busy := inFlight
		if busy == 0 {
			maxInFlight = 0
		}
		mu.Unlock()
		if busy == 0 {
			break
		}
		select {
		case <-time.After(2 * time.Millisecond):
		case <-deadlineIdle:
			t.Fatal("timed out waiting for cancelled getUpdates handler to finish")
		}
	}

	mu.Lock()
	ansCopy := append([]string(nil), answered...)
	startupText, sleepText := answerText["cb-stale-pause"], answerText["cb-sleep-pause"]
	checkText, pauseText := answerText["cb-check"], answerText["cb-pause"]
	mu.Unlock()
	if len(ansCopy) != 4 || ansCopy[0] != "cb-stale-pause" || ansCopy[1] != "cb-check" || ansCopy[2] != "cb-pause" || ansCopy[3] != "cb-sleep-pause" {
		t.Fatalf("unexpected answered callback sequence: %v", ansCopy)
	}
	if startupText != "Нажатие устарело, повторите" || sleepText != startupText || checkText != "" || pauseText != "" {
		t.Fatalf("unexpected callback messages: startup=%q sleep=%q check=%q pause=%q", startupText, sleepText, checkText, pauseText)
	}

	// 6. Concurrent PollActions and DetectChatID must serialize getUpdates (maxInFlight == 1).
	ctx2, cancel2 := context.WithCancel(context.Background())
	done2 := make(chan struct{})
	go func() {
		defer close(done2)
		tg.PollActions(ctx2, func() bool { return true }, func(string) {})
	}()
	for i := 0; i < 3; i++ {
		_, _, _ = tg.DetectChatID(context.Background(), "123456:ABCDEF")
	}
	mu.Lock()
	peak := maxInFlight
	mu.Unlock()
	cancel2()
	<-done2
	if peak > 1 {
		t.Fatalf("concurrent getUpdates calls overlapped (maxInFlight=%d), risking 409 Conflict", peak)
	}
}

func TestResolveInitialOwnedStopsMissingAndLegacyMigration(t *testing.T) {
	t.Setenv("SATOR_GATE_DIR", t.TempDir())

	// Missing state.json -> non-nil empty map (never wakes user Ctrl+Z on first launch).
	m := resolveInitialOwnedStops()
	if m == nil || len(m) != 0 {
		t.Fatalf("expected non-nil empty map when state.json does not exist, got %#v", m)
	}

	// Legacy v0.2 state.json (Frozen > 0 without FrozenPIDs) -> nil so one-time legacy recovery runs.
	WriteState(State{Status: "frozen", Frozen: 2})
	if m2 := resolveInitialOwnedStops(); m2 != nil {
		t.Fatalf("expected nil map for legacy v0.2 migration, got %#v", m2)
	}

	// v0.3 state.json with explicit FrozenPIDs -> exact PID->Start map.
	WriteState(State{Status: "frozen", Frozen: 1, FrozenPIDs: []guard.FrozenPID{{PID: 4242, Start: 98765}}})
	m3 := resolveInitialOwnedStops()
	if len(m3) != 1 || m3[4242] != 98765 {
		t.Fatalf("expected exact FrozenPIDs map, got %#v", m3)
	}
}

func TestRunnerProbeMeasuresDirectPathWhenSystemProxyActive(t *testing.T) {
	t.Setenv("SATOR_GATE_DIR", t.TempDir())

	directSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("95.165.12.44\n"))
	}))
	defer directSrv.Close()

	proxyURL, err := url.Parse("http://127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	prevInfo := currentProxyInfo
	currentProxyInfo = func() netwatch.ProxyInfo {
		return netwatch.ProxyInfo{URL: proxyURL, PAC: "http://127.0.0.1:7890/pac"}
	}
	defer func() { currentProxyInfo = prevInfo }()

	cfg := config.Default()
	cfg.IPServices = []string{directSrv.URL}
	cfg.MinAgree = 1
	cfg.CheckIPv6 = false
	cfg.RouteCheck = false
	cfg.DNSCheck = "off"
	cfg.DirectCheck = "block"
	cfg.IPIntelCheck = false
	cfg.Allow.IPs = []string{"64.137.54.87"}
	cfg.AllowInitialized = true

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := NewRunner(ctx, cfg, false)
	r.probe(1, cfg)

	select {
	case res := <-r.results:
		if res.Proxy != proxyURL.String() || res.PAC != "http://127.0.0.1:7890/pac" {
			t.Fatalf("expected proxy and PAC metadata in ProbeResult, got proxy=%q pac=%q", res.Proxy, res.PAC)
		}
		if res.DirectIP != "95.165.12.44" {
			t.Fatalf("expected DirectIP=95.165.12.44 from PublicIPDirect, got %q", res.DirectIP)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("timed out waiting for Runner.probe result")
	}

	t.Run("off skips direct egress", func(t *testing.T) {
		off := cfg.Clone()
		off.DirectCheck = "off"
		r.probe(2, off)
		select {
		case res := <-r.results:
			if res.Proxy != proxyURL.String() || res.PAC == "" || res.DirectIP != "" || res.DirectCountry != "" {
				t.Fatalf("disabled direct check returned unexpected result: %+v", res)
			}
		case <-time.After(4 * time.Second):
			t.Fatal("timed out waiting for probe with direct_check off")
		}
	})
}

func TestIPv4OnlyRouterCanBeTrustedWithCheckIPv6Enabled(t *testing.T) {
	t.Setenv("SATOR_GATE_DIR", t.TempDir())
	prevV6 := currentGlobalIPv6
	defer func() { currentGlobalIPv6 = prevV6 }()

	cfg := config.Default()
	cfg.AllowInitialized = true
	cfg.Allow.Countries = []string{"US"}
	cfg.CheckIPv6 = true
	cfg.SplitMode = false
	cfg.RouteCheck = false

	v4 := netwatch.IPResult{IP: "203.0.113.10", Votes: 2}
	countryOf := func(string) string { return "NL" }
	now := time.Now()

	t.Run("ipv4 only host", func(t *testing.T) {
		currentGlobalIPv6 = func() bool { return false }
		pr := assembleProbeResult(cfg, guard.ProbeResult{NetID: "aa:bb:cc:dd:ee:ff"}, v4, nil, netwatch.IPResult{}, netwatch.ErrOffline, nil, countryOf)
		if pr.IP6Failed {
			t.Fatalf("IPv4-only host must not mark IP6Failed: %+v", pr)
		}
		g := guard.New(cfg, guard.Deps{
			Fingerprint: func() string { return "en0=192.168.1.2" },
			StartProbe:  func(uint64, *config.Config) {},
			Procs:       noopProcs{},
		})
		g.Step(now)
		g.HandleProbe(now, pr)
		s := g.Snapshot(now)
		if !s.CanTrust || s.TrustBlock != "" {
			t.Fatalf("expected IPv4-only router to be trustable, got canTrust=%v block=%q", s.CanTrust, s.TrustBlock)
		}
		if !g.TrustNetwork(now, "aa:bb:cc:dd:ee:ff", "Home") {
			t.Fatal("TrustNetwork rejected confirmed IPv4-only router")
		}
		if got := g.Snapshot(now); got.Network != "Home" || !got.AllowedNow {
			t.Fatalf("expected active trusted network, got %+v", got)
		}
	})

	t.Run("global ipv6 present but probe failed", func(t *testing.T) {
		currentGlobalIPv6 = func() bool { return true }
		pr := assembleProbeResult(cfg, guard.ProbeResult{NetID: "aa:bb:cc:dd:ee:ff"}, v4, nil, netwatch.IPResult{}, netwatch.ErrOffline, nil, countryOf)
		if !pr.IP6Failed {
			t.Fatalf("expected IP6Failed when host has global IPv6 and probe fails: %+v", pr)
		}
		g := guard.New(cfg, guard.Deps{
			Fingerprint: func() string { return "en0=192.168.1.2" },
			StartProbe:  func(uint64, *config.Config) {},
			Procs:       noopProcs{},
		})
		g.Step(now)
		g.HandleProbe(now, pr)
		s := g.Snapshot(now)
		if s.CanTrust || s.TrustBlock != "unverified_ip" {
			t.Fatalf("expected unverified_ip when IPv6 probe failed on IPv6 host, got canTrust=%v block=%q", s.CanTrust, s.TrustBlock)
		}
		if g.TrustNetwork(now, "aa:bb:cc:dd:ee:ff", "Home") {
			t.Fatal("TrustNetwork accepted router with failed IPv6 probe")
		}
	})
}
