package app

import (
	"encoding/xml"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

func TestGenerateMobileConfigPresetsAndCustom(t *testing.T) {
	// 1. Cloudflare preset.
	cf, err := GenerateMobileConfig(MobileConfigOptions{Preset: "cloudflare"})
	if err != nil {
		t.Fatalf("cloudflare preset failed: %v", err)
	}
	s := string(cf)
	for _, want := range []string{
		"com.apple.dnsSettings.managed",
		"<string>HTTPS</string>",
		"<string>https://cloudflare-dns.com/dns-query</string>",
		"<string>1.1.1.1</string>",
		"<key>PayloadRemovalDisallowed</key>\n  <false/>",
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("cloudflare mobileconfig missing %q:\n%s", want, s)
		}
	}
	var parsed any
	if err := xml.Unmarshal(cf, &parsed); err != nil {
		t.Fatalf("cloudflare mobileconfig is not valid XML: %v", err)
	}

	// 2. Quad9 preset.
	q9, err := GenerateMobileConfig(MobileConfigOptions{Preset: "quad9"})
	if err != nil {
		t.Fatalf("quad9 preset failed: %v", err)
	}
	if !strings.Contains(string(q9), "https://dns.quad9.net/dns-query") || !strings.Contains(string(q9), "9.9.9.9") {
		t.Fatalf("unexpected quad9 mobileconfig:\n%s", string(q9))
	}

	// 3. Custom DoH URL with query parameters (XML escaping check).
	doh, err := GenerateMobileConfig(MobileConfigOptions{
		Preset:    "custom",
		ServerURL: "https://dns.pereval.example/dns-query?token=abc&mode=ai",
	})
	if err != nil {
		t.Fatalf("custom DoH failed: %v", err)
	}
	if !strings.Contains(string(doh), "https://dns.pereval.example/dns-query?token=abc&amp;mode=ai") {
		t.Fatalf("custom DoH did not escape ampersand properly:\n%s", string(doh))
	}
	if err := xml.Unmarshal(doh, &parsed); err != nil {
		t.Fatalf("custom DoH XML invalid: %v", err)
	}

	// 4. Custom DoT endpoint.
	dot, err := GenerateMobileConfig(MobileConfigOptions{
		Preset:    "custom",
		ServerURL: "tls://dns.example.net",
	})
	if err != nil {
		t.Fatalf("custom DoT failed: %v", err)
	}
	if !strings.Contains(string(dot), "<string>TLS</string>") || !strings.Contains(string(dot), "<key>ServerName</key>\n        <string>dns.example.net</string>") {
		t.Fatalf("unexpected custom DoT mobileconfig:\n%s", string(dot))
	}

	if runtime.GOOS == "darwin" {
		if plutil, err := exec.LookPath("plutil"); err == nil {
			dir := t.TempDir()
			for i, raw := range [][]byte{cf, q9, doh, dot} {
				p := filepath.Join(dir, filepath.Base(t.Name())+string(rune('a'+i))+".mobileconfig")
				if err := os.WriteFile(p, raw, 0o600); err != nil {
					t.Fatal(err)
				}
				if out, err := exec.Command(plutil, "-lint", p).CombinedOutput(); err != nil {
					t.Fatalf("plutil -lint failed on sample %d: %v\n%s", i, err, string(out))
				}
			}
		}
	}
}

func TestGenerateMobileConfigValidation(t *testing.T) {
	badCases := []MobileConfigOptions{
		{Preset: "unknown"},
		{Preset: "custom", ServerURL: ""},
		{Preset: "custom", ServerURL: "http://insecure.example/dns-query"},
		{Preset: "custom", ServerURL: "https://localhost/dns-query"},
		{Preset: "custom", ServerURL: "https://-bad-.com/dns-query"},
		{Preset: "custom", ServerURL: "https://bad host/dns-query"},
		{Preset: "custom", ServerURL: "https://user:pass@example.com/dns-query"},
		{Preset: "custom", ServerURL: "tls://1.1.1.1"},
		{Preset: "custom", ServerURL: "tls://bad/path"},
		{Preset: "custom", ServerURL: "javascript:alert(1)"},
	}
	for _, tc := range badCases {
		if _, err := GenerateMobileConfig(tc); err == nil {
			t.Fatalf("expected error for invalid options %+v", tc)
		}
	}
}

func TestSaveMobileConfig(t *testing.T) {
	dir := t.TempDir()
	p, err := SaveMobileConfig(MobileConfigOptions{Preset: "cloudflare"}, dir)
	if err != nil {
		t.Fatalf("SaveMobileConfig failed: %v", err)
	}
	if p != filepath.Join(dir, "sator-smart-dns.mobileconfig") {
		t.Fatalf("unexpected saved path: %q", p)
	}
	b, err := os.ReadFile(p)
	if err != nil || !strings.Contains(string(b), "cloudflare-dns.com") {
		t.Fatalf("saved file content unexpected: err=%v len=%d", err, len(b))
	}
	st, err := os.Stat(p)
	if err != nil {
		t.Fatalf("stat saved mobileconfig failed: %v", err)
	}
	if runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 mode on saved mobileconfig, got mode=%o", st.Mode().Perm())
	}

	// Concurrent exports to the same directory must use unique temporary files without racing.
	var wg sync.WaitGroup
	errs := make(chan error, 6)
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			preset := "cloudflare"
			if idx%2 == 1 {
				preset = "quad9"
			}
			if _, err := SaveMobileConfig(MobileConfigOptions{Preset: preset}, dir); err != nil {
				errs <- err
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent SaveMobileConfig failed: %v", err)
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Fatalf("leftover temporary file after concurrent SaveMobileConfig: %s", e.Name())
		}
	}
}
