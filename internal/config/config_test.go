package config

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestDirectCheckDefaultsAndRoundTrip(t *testing.T) {
	for goos, want := range map[string]string{"linux": "off", "darwin": "block", "windows": "block"} {
		if got := defaultDirectCheck(goos); got != want {
			t.Errorf("%s direct_check default = %q, want %q", goos, got, want)
		}
	}
	legacy, err := Parse([]byte("apps: [claude]\n"))
	if err != nil || legacy.DirectCheck != defaultDirectCheck(runtime.GOOS) {
		t.Fatalf("legacy config: cfg=%+v err=%v", legacy, err)
	}
	for _, mode := range []string{"block", "warn", "off"} {
		c, err := Parse([]byte("direct_check: " + mode + "\n"))
		if err != nil || c.DirectCheck != mode {
			t.Fatalf("parse %q: cfg=%+v err=%v", mode, c, err)
		}
		saved, err := Parse([]byte(Render(c)))
		if err != nil || saved.DirectCheck != mode {
			t.Fatalf("round trip %q: cfg=%+v err=%v", mode, saved, err)
		}
	}
}

func TestRenderParseRoundTrip(t *testing.T) {
	for _, lang := range []string{"ru", "en"} {
		CommentLang = lang
		c := Default()
		c.Apps = []string{"claude", "cursor"}
		c.CustomApps = []CustomApp{{Name: "My App", Match: []string{"/MyApp.app/", "myapp.exe"}}}
		c.Allow.IPs = []string{"64.137.54.87", "10.0.0.0/8"}
		c.Allow.Countries = []string{"NL", "DE"}
		c.Grace = Duration(90 * time.Second)
		c.MenuBar = "country"
		c.AppRules = map[string]Allow{"cursor": {Countries: []string{"DE", "US"}}, "my app": {IPs: []string{"1.2.3.4"}}}
		c.TrustedNetworks = []TrustedNetwork{{Name: "Дом", ID: "aa:bb:cc:dd:ee:ff"}}
		c.DNSCheck = "block"
		got, err := Parse([]byte(Render(c)))
		if err != nil {
			t.Fatalf("%s: %v\n%s", lang, err, Render(c))
		}
		if Render(got) != Render(c) {
			t.Fatalf("%s: round trip differs:\n%s\n---\n%s", lang, Render(c), Render(got))
		}
		if got.Grace.D() != 90*time.Second || got.CustomApps[0].Match[1] != "myapp.exe" {
			t.Fatalf("%s: values lost: %+v", lang, got)
		}
	}
}

func TestDurationString(t *testing.T) {
	for d, want := range map[time.Duration]string{20 * time.Second: "20s", 90 * time.Second: "90s", 2 * time.Minute: "2m", 0: "0s"} {
		if got := Duration(d).String(); got != want {
			t.Errorf("%v -> %q, want %q", d, got, want)
		}
	}
}

func TestParseValidation(t *testing.T) {
	bad := []string{
		"allow:\n  countries: [Netherlands]",
		"allow:\n  ips: [\"not-an-ip\"]",
		"grace: soon",
		"custom_apps:\n  - name: X",
	}
	for _, s := range bad {
		if _, err := Parse([]byte(s)); err == nil {
			t.Errorf("accepted bad config %q", s)
		}
	}
	c, err := Parse([]byte("allow:\n  countries: [nl]\ncheck_interval: 1s\nlanguage: fr\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Allow.Countries[0] != "NL" || c.CheckInterval.D() != 3*time.Second || c.Language != "auto" {
		t.Fatalf("not normalized: %+v", c)
	}
	if !c.FreezeOnNetworkChange || c.Grace.D() != 20*time.Second {
		t.Fatal("missing keys must keep defaults")
	}
}

func TestLoadCreatesFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sub", "config.yaml")
	c, created, err := Load(p)
	if err != nil || !created || c.Apps[0] != "claude" {
		t.Fatalf("first load: %v %v %+v", err, created, c)
	}
	_, created, err = Load(p)
	if err != nil || created {
		t.Fatalf("second load: %v %v", err, created)
	}
}

func TestAllowMatches(t *testing.T) {
	a := Allow{IPs: []string{"64.137.54.87", "10.1.0.0/16"}, Countries: []string{"NL"}}
	cases := []struct {
		ip, cc string
		want   bool
	}{
		{"64.137.54.87", "", true},
		{"64.137.54.88", "", false},
		{"10.1.200.3", "RU", true},
		{"10.2.0.1", "RU", false},
		{"185.1.1.1", "NL", true},
		{"185.1.1.1", "nl", true},
		{"185.1.1.1", "", false},
		{"garbage", "NL", false},
	}
	for _, c := range cases {
		if got := a.Matches(c.ip, c.cc); got != c.want {
			t.Errorf("Matches(%q,%q) = %v", c.ip, c.cc, got)
		}
	}
	if !(Allow{}).IsEmpty() || a.IsEmpty() {
		t.Fatal("IsEmpty")
	}
	if a.AddIP("64.137.54.87") || !a.AddIP("1.1.1.1") || a.AddCountry("nl") || !a.AddCountry("de") {
		t.Fatal("Add dedup")
	}
}

func TestAddIPv6AsNetwork(t *testing.T) {
	var a Allow
	if !a.AddIP("2a02:2698:1:2:aaaa::1") || a.IPs[0] != "2a02:2698:1:2::/64" {
		t.Fatalf("%v", a.IPs)
	}
	if a.AddIP("2a02:2698:1:2:bbbb::2") {
		t.Fatal("same /64 added twice")
	}
	if !a.Matches("2a02:2698:1:2:cccc::3", "") {
		t.Fatal("/64 doesn't match")
	}
	a.IPs = []string{"10.0.0.0/8"}
	if a.AddIP("10.1.2.3") {
		t.Fatal("address inside an allowed subnet added again")
	}
}

func TestFilterKordonTechServices(t *testing.T) {
	raw := "ip_services:\n  - https://ip.kordon.tech\n  - https://api.ipify.org\n"
	c, err := Parse([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.IPServices) != 1 || c.IPServices[0] != "https://api.ipify.org" {
		t.Fatalf("expected kordon.tech filtered out, got %v", c.IPServices)
	}
	only := "ip_services:\n  - https://ip.kordon.tech\n"
	c2, err := Parse([]byte(only))
	if err != nil {
		t.Fatal(err)
	}
	if len(c2.IPServices) != len(DefaultIPServices) {
		t.Fatalf("expected fallback to DefaultIPServices, got %v", c2.IPServices)
	}
	if !c2.NeverClose || !c2.RouteCheck || c2.UpdateCheck || c2.UsagePing != "off" {
		t.Fatalf("unexpected local defaults: %+v", c2)
	}
	full := `
apps: ["claude", "antigravity", "kimi"]
rule_set: "work"
rule_sets:
  - name: "work"
    ips: ["64.49.12.139"]
    countries: ["US"]
never_close: false
route_check: false
geo_services: ["ipinfo", "ipapi"]
ip_watch: true
agent_alerts: false
web_sets: ["ai"]
tray_interface: classic
auto_update: false
auto_update_hour: -1
`
	c3, err := Parse([]byte(full))
	if err != nil {
		t.Fatal(err)
	}
	if c3.NeverClose || c3.RouteCheck || c3.RuleSet != "work" || len(c3.RuleSets) != 1 || c3.AutoUpdateHour != -1 || c3.TrayInterface != "classic" {
		t.Fatalf("compat parse failed: %+v", c3)
	}
	c4, err := Parse([]byte(Render(c3)))
	if err != nil {
		t.Fatal(err)
	}
	if Render(c4) != Render(c3) {
		t.Fatalf("compat round-trip differs:\n%s\n---\n%s", Render(c3), Render(c4))
	}
}

func TestParseRejectsUnknownFields(t *testing.T) {
	if _, err := Parse([]byte("split_mod: true\n")); err == nil {
		t.Fatal("expected error on typo in YAML field name")
	}
}

func TestParseRejectsEmptyCommentOnlyAndMultiDoc(t *testing.T) {
	for _, raw := range []string{"", "   \n\t\n", "# only comments\n# line 2\n", "apps: [claude]\n---\napps: [cursor]\n"} {
		if _, err := Parse([]byte(raw)); err == nil {
			t.Fatalf("expected error for invalid config %q", raw)
		}
	}
}

func TestLoadRejectsExistingEmptyFileAndPreservesLastGood(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.yaml")
	c := Default()
	c.Apps = []string{"claude", "cursor", "antigravity"}
	c.Allow.IPs = []string{"64.137.54.87"}
	if err := Save(p, c); err != nil {
		t.Fatal(err)
	}
	// Truncate config.yaml to zero bytes (corruption).
	if err := os.WriteFile(p, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, created, err := Load(p); err == nil || created {
		t.Fatalf("expected error on empty existing config.yaml, got created=%v err=%v", created, err)
	}
	lg, err := LoadLastGood(p)
	if err != nil {
		t.Fatalf("LoadLastGood: %v", err)
	}
	if len(lg.Apps) != 3 || lg.Apps[2] != "antigravity" {
		t.Fatalf("last-good lost apps: %v", lg.Apps)
	}
}

func TestLoadMissingMainWithLastGoodEntersRecoveryAndUpgradeSavesLastGood(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "config.yaml")
	c := Default()
	c.Apps = []string{"claude", "cursor"}
	c.Allow.IPs = []string{"64.137.54.87"}
	if err := Save(p, c); err != nil {
		t.Fatal(err)
	}
	// Remove config.yaml while keeping config.yaml.last-good: Load must NOT overwrite last-good with defaults.
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if _, created, err := Load(p); err == nil || created {
		t.Fatalf("expected recovery error when config.yaml is missing and last-good exists, got created=%v err=%v", created, err)
	}
	lg, err := LoadLastGood(p)
	if err != nil {
		t.Fatalf("LoadLastGood after missing main: %v", err)
	}
	if len(lg.Apps) != 2 || lg.Apps[1] != "cursor" || !lg.AllowInitialized {
		t.Fatalf("last-good overwritten on missing main: %+v", lg)
	}

	// Simulate upgrade from an older version where config.yaml exists without config.yaml.last-good.
	p2 := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(p2, []byte("apps: [claude, cursor, kimi]\nallow:\n  countries: [US]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, created, err := Load(p2)
	if err != nil || created || len(loaded.Apps) != 3 {
		t.Fatalf("upgrade load failed: created=%v err=%v apps=%v", created, err, loaded)
	}
	lg2, err := LoadLastGood(p2)
	if err != nil || len(lg2.Apps) != 3 || lg2.Apps[2] != "kimi" {
		t.Fatalf("Load did not write last-good on upgrade: err=%v lg=%+v", err, lg2)
	}
}

func TestSaveReturnsErrorWhenLastGoodFails(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "config.yaml")
	// Make config.yaml.last-good a non-empty directory so atomic rename into it fails.
	lgDir := LastGoodPath(p)
	if err := os.MkdirAll(filepath.Join(lgDir, "blocker"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := Save(p, Default()); err == nil {
		t.Fatal("expected Save to return an error when writing config.yaml.last-good fails")
	}
}
