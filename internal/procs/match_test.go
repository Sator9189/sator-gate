package procs

import (
	"fmt"
	"testing"

	"github.com/sator/sator-gate/internal/config"
)

func TestRuleMatch(t *testing.T) {
	mac, _ := PresetByID("claude")
	cases := []struct {
		rule Rule
		p    Proc
		want bool
	}{
		{mac.Darwin, Proc{Name: "Claude", Path: "/Applications/Claude.app/Contents/MacOS/Claude"}, true},
		{mac.Darwin, Proc{Name: "Claude Helper (Renderer)", Path: "/Applications/Claude.app/Contents/Frameworks/Claude Helper (Renderer).app/Contents/MacOS/Claude Helper (Renderer)"}, true},
		{mac.Darwin, Proc{Name: "claude", Path: "/Users/u/.local/share/claude/versions/2.1.3"}, true},
		{mac.Darwin, Proc{Name: "node", Path: "/opt/homebrew/bin/node", Args: "node /opt/homebrew/lib/node_modules/@anthropic-ai/claude-code/cli.js"}, true},
		{mac.Darwin, Proc{Name: "node", Path: "/opt/homebrew/bin/node", Args: "node server.js"}, false},
		{mac.Darwin, Proc{Name: "Safari", Path: "/Applications/Safari.app/Contents/MacOS/Safari"}, false},
		{mac.Windows, Proc{Name: "claude.exe", Path: `C:\Users\u\AppData\Local\AnthropicClaude\app-1.0\claude.exe`}, true},
		{mac.Windows, Proc{Name: "Claude.exe"}, true},
		{mac.Windows, Proc{Name: "claudette.exe"}, false},
		{ParseMatch([]string{"/MyApp.app/", "myapp.exe", "args:my-cli.js"}), Proc{Name: "MyApp.exe"}, true},
		{ParseMatch([]string{"/MyApp.app/"}), Proc{Name: "x", Path: "/Applications/MyApp.app/Contents/MacOS/x"}, true},
		{ParseMatch([]string{"args:my-cli.js"}), Proc{Name: "node", Args: "node /x/my-cli.js --flag"}, true},
		{ParseMatch([]string{`\Tools\`}), Proc{Name: "a.exe", Path: `C:\Tools\a.exe`}, true},
	}
	for i, c := range cases {
		if got := c.rule.Match(c.p); got != c.want {
			t.Errorf("case %d: Match(%+v) = %v", i, c.p, got)
		}
	}
}

func TestFilter(t *testing.T) {
	cfg := config.Default()
	cfg.Apps = []string{"claude", "nonexistent"}
	cfg.CustomApps = []config.CustomApp{{Name: "Tool", Match: []string{"tool"}}}
	all := []Proc{
		{PID: 10, Name: "Claude", Path: "/Applications/Claude.app/Contents/MacOS/Claude"},
		{PID: 11, Name: "tool"},
		{PID: 12, Name: "Safari"},
		{PID: 13, Name: "claude"}, // our own pid below
		{PID: 1, Name: "claude"},  // launchd/init is never touched
	}
	got := Filter(all, Targets(cfg), 13)
	if len(got) != 2 || got[0].PID != 10 || got[1].PID != 11 || got[1].App != "Tool" {
		t.Fatalf("Filter = %+v", got)
	}
	if names := AppNames(got); len(names) != 2 || names[0] != "Claude" {
		t.Fatalf("AppNames = %v", names)
	}
}

func TestPresetsComplete(t *testing.T) {
	seen := map[string]bool{}
	for _, p := range Presets {
		if seen[p.ID] {
			t.Errorf("duplicate preset %s", p.ID)
		}
		seen[p.ID] = true
		for _, r := range []Rule{p.Darwin, p.Windows, p.Linux} {
			if len(r.Names)+len(r.Paths)+len(r.Args) == 0 {
				t.Errorf("preset %s has an empty rule", p.ID)
			}
		}
	}
}

func TestFilterIncludesChildren(t *testing.T) {
	cfg := config.Default()
	all := []Proc{
		{PID: 10, PPID: 1, Name: "Claude", Path: "/Applications/Claude.app/Contents/MacOS/Claude"},
		{PID: 20, PPID: 10, Name: "claude"},
		{PID: 30, PPID: 20, Name: "node", Args: "node mcp-server.js"},
		{PID: 31, PPID: 30, Name: "curl"},
		{PID: 40, PPID: 1, Name: "curl"},   // unrelated curl
		{PID: 50, PPID: 50, Name: "weird"}, // self-parented, must not loop
	}
	got := Filter(all, Targets(cfg), 999)
	var pids []int
	for _, p := range got {
		pids = append(pids, p.PID)
		if p.App != "Claude" {
			t.Errorf("pid %d labelled %q", p.PID, p.App)
		}
	}
	if fmt.Sprint(pids) != "[10 20 30 31]" {
		t.Fatalf("pids = %v", pids)
	}
}

// SATOR Gate's own children (the panel window is Edge on Windows) are never
// frozen, even when that browser is protected.
func TestFilterSkipsOwnChildren(t *testing.T) {
	edge := Rule{Names: []string{"msedge"}}
	all := []Proc{
		{PID: 10, PPID: 1, Name: "sator-gate.exe"},
		{PID: 11, PPID: 10, Name: "msedge.exe"}, // panel window
		{PID: 12, PPID: 11, Name: "msedge.exe"}, // its renderer
		{PID: 20, PPID: 1, Name: "msedge.exe"},  // the user's Edge
		{PID: 21, PPID: 20, Name: "msedge.exe"},
	}
	got := Filter(all, []Target{{ID: "edge", Name: "Edge", Rule: edge}}, 10)
	var pids []int
	for _, p := range got {
		pids = append(pids, p.PID)
	}
	if len(pids) != 2 || pids[0] != 20 || pids[1] != 21 {
		t.Fatalf("frozen %v, want [20 21]", pids)
	}
}

func TestSkipsChromeNativeHostAndMatchesKimiApp(t *testing.T) {
	claude, ok := PresetByID("claude")
	if !ok {
		t.Fatal("claude preset missing")
	}
	if claude.Darwin.Match(Proc{Name: "chrome-native-host", Path: "/Applications/Claude.app/Contents/Helpers/chrome-native-host"}) {
		t.Fatal("chrome-native-host must not match claude preset when Claude.app is closed")
	}
	kimi, ok := PresetByID("kimi")
	if !ok {
		t.Fatal("kimi preset missing")
	}
	if !kimi.Darwin.Match(Proc{Name: "Kimi Code", Path: "/Applications/Kimi Code.app/Contents/MacOS/Kimi Code"}) {
		t.Fatal("kimi preset must match /Applications/Kimi Code.app/")
	}
}

func TestTargetsDeduplicatesPresetsAndCustom(t *testing.T) {
	cfg := config.Default()
	cfg.Apps = []string{"claude", "antigravity", "kimi", "antigravity"}
	cfg.CustomApps = []config.CustomApp{
		{Name: "Antigravity", Match: []string{"/Antigravity.app/"}},
		{Name: "Kimi Code", Match: []string{"kimi"}},
		{Name: "MyTool", Match: []string{"mytool"}},
	}
	ts := Targets(cfg)
	if len(ts) != 4 {
		t.Fatalf("expected 4 deduplicated targets, got %d: %+v", len(ts), ts)
	}
	kimiPreset, ok := PresetByID("kimi")
	if !ok || !kimiPreset.Darwin.Match(Proc{Name: "kimi", Path: "/Users/nik/.kimi-code/bin/kimi"}) {
		t.Fatalf("kimi preset failed to match kimi binary")
	}
	agPreset, ok := PresetByID("antigravity")
	if !ok || !agPreset.Darwin.Match(Proc{Name: "Antigravity", Path: "/Applications/Antigravity.app/Contents/MacOS/Antigravity"}) {
		t.Fatalf("antigravity preset failed to match Antigravity.app")
	}
}
