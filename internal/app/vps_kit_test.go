package app

import (
	"archive/zip"
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVPSDomainGroupsCatalog(t *testing.T) {
	groups := VPSDomainGroups()
	if len(groups) != 8 {
		t.Fatalf("expected 8 curated domain groups, got %d", len(groups))
	}
	wantIDs := map[string]bool{
		"claude": true, "chatgpt": true, "cursor": true, "google_ai": true,
		"perplexity": true, "kimi": true, "grok": true, "design_dev": true,
	}
	for _, g := range groups {
		if !wantIDs[g.ID] || len(g.Domains) == 0 {
			t.Fatalf("unexpected group: %+v", g)
		}
		delete(wantIDs, g.ID)
	}
	if len(wantIDs) != 0 {
		t.Fatalf("missing expected groups: %+v", wantIDs)
	}
}

func TestGenerateVPSKitArchiveContentsAndSecurity(t *testing.T) {
	raw, domCount, err := GenerateVPSKit(VPSKitOptions{
		VPSIP:    "203.0.113.10",
		ClientIP: "95.165.12.44",
		Groups:   []string{"claude", "cursor", "google_ai", "design_dev"},
		Lang:     "ru",
	})
	if err != nil {
		t.Fatalf("GenerateVPSKit failed: %v", err)
	}
	if domCount < 20 {
		t.Fatalf("expected >= 20 domains for 4 groups, got %d", domCount)
	}

	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatalf("zip.NewReader: %v", err)
	}
	files := map[string]string{}
	modes := map[string]os.FileMode{}
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatalf("open %s: %v", f.Name, err)
		}
		b, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			t.Fatalf("read %s: %v", f.Name, err)
		}
		files[f.Name] = string(b)
		modes[f.Name] = f.Mode()
	}

	required := []string{
		"sator-smart-dns/docker-compose.yml",
		"sator-smart-dns/Dockerfile.sniproxy",
		"sator-smart-dns/Dockerfile.dnsmasq",
		"sator-smart-dns/sniproxy.conf",
		"sator-smart-dns/dnsmasq.conf",
		"sator-smart-dns/setup-firewall.sh",
		"sator-smart-dns/README.txt",
	}
	for _, name := range required {
		if _, ok := files[name]; !ok {
			t.Fatalf("missing file %s in ZIP", name)
		}
	}

	// Security checks: host network (no Docker UFW bypass), strict SNI allowlist (no wildcard open proxy), strict UFW client IP.
	if !strings.Contains(files["sator-smart-dns/docker-compose.yml"], "network_mode: host") {
		t.Fatal("docker-compose.yml must use network_mode: host so UFW firewall is never bypassed")
	}
	sni := files["sator-smart-dns/sniproxy.conf"]
	if strings.Contains(sni, ".* *") || !strings.Contains(sni, `(^|\.)claude\.ai$ *`) || !strings.Contains(sni, `(^|\.)antigravity\.google$ *`) || !strings.Contains(sni, `(^|\.)figma\.com$ *`) {
		t.Fatalf("unexpected sniproxy.conf:\n%s", sni)
	}
	dns := files["sator-smart-dns/dnsmasq.conf"]
	if !strings.Contains(dns, "address=/claude.ai/203.0.113.10") || !strings.Contains(dns, "address=/cursor.sh/203.0.113.10") || !strings.Contains(dns, "address=/antigravity.google/203.0.113.10") {
		t.Fatalf("unexpected dnsmasq.conf:\n%s", dns)
	}
	fw := files["sator-smart-dns/setup-firewall.sh"]
	if !strings.Contains(fw, `ALLOWED_IP="${1:-95.165.12.44}"`) || !strings.Contains(fw, "ufw default deny incoming") || !strings.Contains(fw, `ufw allow from "$ALLOWED_IP" to any port 53 proto udp`) {
		t.Fatalf("unexpected setup-firewall.sh:\n%s", fw)
	}
	if modes["sator-smart-dns/setup-firewall.sh"]&0o111 == 0 {
		t.Fatalf("setup-firewall.sh should be executable, got mode %o", modes["sator-smart-dns/setup-firewall.sh"])
	}
	readme := files["sator-smart-dns/README.txt"]
	if strings.ContainsAny(readme, "—–") || !strings.Contains(readme, "203.0.113.10") || !strings.Contains(readme, "95.165.12.44") {
		t.Fatalf("unexpected README.txt:\n%s", readme)
	}

	// Also verify EN README has no long/en dashes.
	rawEN, _, err := GenerateVPSKit(VPSKitOptions{
		VPSIP:    "203.0.113.10",
		ClientIP: "95.165.12.0/24",
		Groups:   []string{"claude"},
		Lang:     "en",
	})
	if err != nil {
		t.Fatalf("GenerateVPSKit EN failed: %v", err)
	}
	zrEN, _ := zip.NewReader(bytes.NewReader(rawEN), int64(len(rawEN)))
	for _, f := range zrEN.File {
		if f.Name == "sator-smart-dns/README.txt" {
			rc, _ := f.Open()
			b, _ := io.ReadAll(rc)
			_ = rc.Close()
			if strings.ContainsAny(string(b), "—–") || !strings.Contains(string(b), "95.165.12.0/24") {
				t.Fatalf("unexpected EN README.txt:\n%s", string(b))
			}
		}
	}
}

func TestGenerateVPSKitValidationRejectsUnsafeInputs(t *testing.T) {
	bad := []VPSKitOptions{
		{VPSIP: "", ClientIP: "95.165.12.44", Groups: []string{"claude"}},
		{VPSIP: "127.0.0.1", ClientIP: "95.165.12.44", Groups: []string{"claude"}},
		{VPSIP: "203.0.113.10; rm -rf /", ClientIP: "95.165.12.44", Groups: []string{"claude"}},
		{VPSIP: "203.0.113.10", ClientIP: "", Groups: []string{"claude"}},             // open proxy forbidden
		{VPSIP: "203.0.113.10", ClientIP: "0.0.0.0/0", Groups: []string{"claude"}},    // open proxy forbidden
		{VPSIP: "203.0.113.10", ClientIP: "95.0.0.0/8", Groups: []string{"claude"}},   // mask too wide
		{VPSIP: "203.0.113.10", ClientIP: "95.165.12.44", Groups: nil},                // no groups
		{VPSIP: "203.0.113.10", ClientIP: "95.165.12.44", Groups: []string{"bogus"}},  // unknown group
	}
	for _, tc := range bad {
		if _, _, err := GenerateVPSKit(tc); err == nil {
			t.Fatalf("expected error for unsafe/invalid options %+v", tc)
		}
	}
}

func TestSaveVPSKit(t *testing.T) {
	dir := t.TempDir()
	p, cnt, err := SaveVPSKit(VPSKitOptions{
		VPSIP:    "203.0.113.10",
		ClientIP: "95.165.12.44",
		Groups:   []string{"claude", "chatgpt"},
		Lang:     "ru",
	}, dir)
	if err != nil {
		t.Fatalf("SaveVPSKit failed: %v", err)
	}
	if p != filepath.Join(dir, "sator-smart-dns-vps.zip") || cnt < 10 {
		t.Fatalf("unexpected SaveVPSKit result: path=%q count=%d", p, cnt)
	}
	if st, err := os.Stat(p); err != nil || st.Size() < 500 {
		t.Fatalf("saved zip file missing or too small: err=%v st=%v", err, st)
	}
}
