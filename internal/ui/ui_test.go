package ui

import (
	"bytes"
	"encoding/binary"
	"image/png"
	"strings"
	"testing"
	"time"

	"github.com/sator/sator-gate/internal/config"
	"github.com/sator/sator-gate/internal/guard"
)

func TestMessagesComplete(t *testing.T) {
	for k := range msgs["ru"] {
		if msgs["en"][k] == "" {
			t.Errorf("en is missing %q", k)
		}
	}
	for k := range msgs["en"] {
		if msgs["ru"][k] == "" {
			t.Errorf("ru is missing %q", k)
		}
	}
}

func TestEveryEventHasText(t *testing.T) {
	for _, lang := range []string{"ru", "en"} {
		Lang = lang
		for k := guard.EvAutoAllowed; k <= guard.EvDirectWarn; k++ {
			e := guard.Event{
				At: time.Now(), Kind: k, IP: "1.2.3.4", Country: "NL",
				Apps: []string{"Claude"}, Dur: 20 * time.Second, Notify: true,
				Intel: guard.IntelInfo{Risk: "high", RiskReason: "datacenter", TZMismatch: true},
			}
			line := EventLine(e)
			if len(line) < 12 {
				t.Errorf("%s: empty history line for kind %d", lang, k)
			}
			if title, body, ok := Notification(e); ok && (title == "" || body == "") {
				t.Errorf("%s: empty notification for kind %d", lang, k)
			}
		}
	}
	Lang = "ru"
}

func TestDirectLeakNoticesMentionDesktopPresets(t *testing.T) {
	lang := Lang
	defer func() { Lang = lang }()
	for _, tc := range []struct{ lang, desktop, dur string }{
		{"ru", "окна приложений", "20 с"},
		{"en", "desktop apps", "20s"},
	} {
		Lang = tc.lang
		for _, kind := range []guard.EventKind{guard.EvFrozen, guard.EvBlocked} {
			_, body, ok := Notification(guard.Event{
				Kind: kind, Reason: guard.DirectLeak, DirectIP: "95.24.1.1", Dur: 20 * time.Second, Notify: true,
			})
			if !ok || !strings.Contains(body, tc.desktop) || !strings.Contains(body, "95.24.1.1") {
				t.Fatalf("%s: incomplete notice: %q", tc.lang, body)
			}
			wantDur := kind == guard.EvFrozen
			if strings.Contains(body, tc.dur) != wantDur {
				t.Fatalf("%s kind=%v: expected duration %q present=%v in %q", tc.lang, kind, tc.dur, wantDur, body)
			}
			for _, app := range []string{"Claude", "Codex", "Kimi"} {
				if !strings.Contains(body, app) {
					t.Errorf("%s: missing %s in %q", tc.lang, app, body)
				}
			}
		}
		_, warnBody, ok := Notification(guard.Event{
			Kind: guard.EvDirectWarn, Reason: guard.DirectLeak, DirectIP: "95.24.1.1", Dur: 20 * time.Second, Notify: true,
		})
		if !ok || !strings.Contains(warnBody, "95.24.1.1") || strings.Contains(warnBody, tc.dur) {
			t.Fatalf("%s: EvDirectWarn must include direct IP without close countdown: %q", tc.lang, warnBody)
		}
	}
}

func TestNoDashesInMessagesAndConfigTemplates(t *testing.T) {
	for lang, table := range msgs {
		for k, v := range table {
			if strings.Contains(v, "—") || strings.Contains(v, "–") || strings.Contains(v, " - ") {
				t.Errorf("msgs[%s][%s] contains forbidden dash: %q", lang, k, v)
			}
		}
	}
	for _, lang := range []string{"ru", "en"} {
		config.CommentLang = lang
		c := config.Default()
		c.Language = lang
		rendered := config.Render(c)
		for _, line := range strings.Split(rendered, "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.Contains(line, "—") || strings.Contains(line, "–") {
				t.Errorf("config template (%s) contains em/en dash: %q", lang, line)
			}
			if strings.HasPrefix(trimmed, "#") && !strings.HasPrefix(trimmed, "#   - ") && strings.Contains(trimmed, " - ") {
				t.Errorf("config comment (%s) contains spaced hyphen dash: %q", lang, line)
			}
		}
	}
}

func TestCountry(t *testing.T) {
	Lang = "ru"
	useFlags = true
	if got := Country("NL"); got != "🇳🇱 Нидерланды" {
		t.Errorf("ru: %q", got)
	}
	Lang = "en"
	useFlags = false
	if got := Country("DE"); got != "Germany (DE)" {
		t.Errorf("en/windows: %q", got)
	}
	Lang, useFlags = "ru", true
}

func TestStatusLine(t *testing.T) {
	Lang = "ru"
	cfg := config.Default()
	cfg.NeverClose = false
	s := guard.Snapshot{Status: guard.Suspect, Reason: guard.IPNotAllowed, GraceLeft: 17 * time.Second, Config: cfg}
	if got := StatusLine(s); got != "IP не разрешён: на паузе, закрою через 17 с" {
		t.Errorf("%q", got)
	}
	sBlocked := guard.Snapshot{Status: guard.Blocked, Reason: guard.IPNotAllowed, Config: cfg}
	if got := StatusLine(sBlocked); got != "Закрыто: IP не разрешён" {
		t.Errorf("blocked: %q", got)
	}
	cfgNC := config.Default()
	cfgNC.NeverClose = true
	sNC := guard.Snapshot{Status: guard.Suspect, Reason: guard.IPNotAllowed, GraceLeft: 17 * time.Second, Config: cfgNC}
	if got := StatusLine(sNC); got != "IP не разрешён: на паузе (без закрытия)" {
		t.Errorf("never_close: %q", got)
	}
	sRoute := guard.Snapshot{Status: guard.Suspect, Reason: guard.RouteBypass, Config: cfgNC}
	if got := StatusLine(sRoute); got != "Маршрут к ИИ мимо VPN: на паузе (без закрытия)" {
		t.Errorf("route: %q", got)
	}
	sIntel := guard.Snapshot{Status: guard.Suspect, Reason: guard.IntelRisk, Config: cfgNC}
	if got := StatusLine(sIntel); got != "Риск IP или часового пояса: на паузе (без закрытия)" {
		t.Errorf("intel: %q", got)
	}
	sDirect := guard.Snapshot{Status: guard.Suspect, Reason: guard.DirectLeak, Config: cfgNC}
	if got := StatusLine(sDirect); got != "Терминал идёт мимо прокси VPN: на паузе (без закрытия)" {
		t.Errorf("direct: %q", got)
	}
	resumedLine := EventLine(guard.Event{At: time.Now(), Kind: guard.EvResumed, Apps: []string{"Claude"}})
	if !strings.Contains(resumedLine, "Снова работает: Claude") {
		t.Errorf("resumed line: %q", resumedLine)
	}
}

func TestICO(t *testing.T) {
	ico := ICO(Badge(Green, "NL", 16), Badge(Red, "", 32))
	var hdr [3]uint16
	binary.Read(bytes.NewReader(ico), binary.LittleEndian, &hdr)
	if hdr[1] != 1 || hdr[2] != 2 {
		t.Fatalf("bad ico header %v", hdr)
	}
	off := binary.LittleEndian.Uint32(ico[6+12 : 6+16])
	if _, err := png.Decode(bytes.NewReader(ico[off:])); err != nil {
		t.Fatalf("first image is not a PNG: %v", err)
	}
	if _, err := png.Decode(bytes.NewReader(MenuGlyph(Amber))); err != nil {
		t.Fatal(err)
	}
}

func TestTelegramTextHasNoAddresses(t *testing.T) {
	e := guard.Event{Kind: guard.EvFrozen, Reason: guard.IPNotAllowed, IP: "95.24.1.1", Country: "DE", Apps: []string{"Claude"}, Dur: 20 * time.Second, Notify: true}
	msg, ok := TelegramText(e)
	if !ok || strings.Contains(msg, "95.24") || !strings.HasPrefix(msg, "🟠") {
		t.Fatalf("%q", msg)
	}
	if _, ok := TelegramText(guard.Event{Kind: guard.EvAutoAllowed, IP: "1.2.3.4", Notify: true}); ok {
		t.Fatal("first-run event sent to Telegram")
	}

	// Country-only route bypass (e.g. Antigravity with empty RouteIP) must not format "(, 🇷🇺 Россия)".
	Lang, useFlags = "ru", true
	_, body, ok := Notification(guard.Event{
		Kind: guard.EvFrozen, Reason: guard.RouteBypass,
		IP: "64.49.12.139", Country: "US",
		RouteService: "Antigravity", RouteIP: "", RouteCountry: "RU",
		Apps: []string{"Antigravity"}, Dur: 20 * time.Second, Notify: true,
	})
	if !ok || strings.Contains(body, "(,") || !strings.Contains(body, "Antigravity (🇷🇺 Россия)") {
		t.Fatalf("unexpected country-only RouteBypass notification: %q", body)
	}
}
