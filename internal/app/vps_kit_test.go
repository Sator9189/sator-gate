package app

import (
	"archive/zip"
	"bytes"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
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
	if strings.Contains(sni, ".* *") ||
		!strings.Contains(sni, `(^|\.)claude\.ai$ *`) ||
		!strings.Contains(sni, `(^|\.)cursorapi\.com$ *`) ||
		!strings.Contains(sni, `(^|\.)antigravity\.google$ *`) ||
		!strings.Contains(sni, `(^|\.)figma\.com$ *`) ||
		strings.Contains(sni, `api\.anthropic\.com`) ||
		strings.Contains(sni, `challenges\.cloudflare\.com`) {
		t.Fatalf("unexpected sniproxy.conf:\n%s", sni)
	}
	dns := files["sator-smart-dns/dnsmasq.conf"]
	if !strings.Contains(dns, "except-interface=lo") || !strings.Contains(dns, "local=/claude.ai/\naddress=/claude.ai/203.0.113.10") || !strings.Contains(dns, "local=/cursor.sh/\naddress=/cursor.sh/203.0.113.10") || !strings.Contains(dns, "local=/antigravity.google/\naddress=/antigravity.google/203.0.113.10") {
		t.Fatalf("unexpected dnsmasq.conf:\n%s", dns)
	}
	fw := files["sator-smart-dns/setup-firewall.sh"]
	if !strings.Contains(fw, `DEFAULT_ALLOWED_IP="95.165.12.44"`) ||
		!strings.Contains(fw, "ufw default deny incoming") ||
		!strings.Contains(fw, `ufw allow from "$ALLOWED_IP" to any port 53 proto udp`) ||
		!strings.Contains(fw, `sed -n 's/^\[ *\([0-9][0-9]*\)\].*sator-smart-dns.*/\1/p'`) ||
		strings.Contains(fw, `delete "$num" >/dev/null 2>&1 || true`) ||
		strings.Contains(fw, `delete "$num" >/dev/null || true`) {
		t.Fatalf("unexpected setup-firewall.sh:\n%s", fw)
	}
	if modes["sator-smart-dns/setup-firewall.sh"]&0o111 == 0 {
		t.Fatalf("setup-firewall.sh should be executable, got mode %o", modes["sator-smart-dns/setup-firewall.sh"])
	}
	readme := files["sator-smart-dns/README.txt"]
	if strings.ContainsAny(readme, "—–") ||
		!strings.Contains(readme, "203.0.113.10") ||
		!strings.Contains(readme, "95.165.12.44") ||
		!strings.Contains(readme, "unzip -o sator-smart-dns-vps.zip\n  cd sator-smart-dns") ||
		strings.Contains(readme, "unzip -o sator-smart-dns-vps.zip -d") ||
		strings.Contains(readme, "DNSStubListener=no") ||
		!strings.Contains(readme, "ОГРАНИЧЕНИЯ КОМПЛЕКТА:") {
		t.Fatalf("unexpected README.txt:\n%s", readme)
	}

	// Also verify EN README has no long/en dashes, fixed unzip path, no DNSStubListener=no, and limitations block.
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
			enTxt := string(b)
			if strings.ContainsAny(enTxt, "—–") ||
				!strings.Contains(enTxt, "95.165.12.0/24") ||
				!strings.Contains(enTxt, "unzip -o sator-smart-dns-vps.zip\n  cd sator-smart-dns") ||
				strings.Contains(enTxt, "unzip -o sator-smart-dns-vps.zip -d") ||
				strings.Contains(enTxt, "DNSStubListener=no") ||
				!strings.Contains(enTxt, "KIT LIMITATIONS:") {
				t.Fatalf("unexpected EN README.txt:\n%s", enTxt)
			}
		}
	}
}

func TestGenerateVPSKitValidationRejectsUnsafeInputs(t *testing.T) {
	bad := []VPSKitOptions{
		{VPSIP: "", ClientIP: "95.165.12.44", Groups: []string{"claude"}},
		{VPSIP: "127.0.0.1", ClientIP: "95.165.12.44", Groups: []string{"claude"}},
		{VPSIP: "192.168.1.10", ClientIP: "95.165.12.44", Groups: []string{"claude"}}, // private LAN IP
		{VPSIP: "100.64.10.5", ClientIP: "95.165.12.44", Groups: []string{"claude"}},  // CGNAT
		{VPSIP: "203.0.113.10; rm -rf /", ClientIP: "95.165.12.44", Groups: []string{"claude"}},
		{VPSIP: "203.0.113.10", ClientIP: "", Groups: []string{"claude"}},                // open proxy forbidden
		{VPSIP: "203.0.113.10", ClientIP: "0.0.0.0/0", Groups: []string{"claude"}},       // open proxy forbidden
		{VPSIP: "203.0.113.10", ClientIP: "10.0.0.5", Groups: []string{"claude"}},        // private LAN IP
		{VPSIP: "203.0.113.10", ClientIP: "192.168.1.0/24", Groups: []string{"claude"}},  // private LAN CIDR
		{VPSIP: "203.0.113.10", ClientIP: "169.254.1.1", Groups: []string{"claude"}},     // link-local
		{VPSIP: "203.0.113.10", ClientIP: "255.255.255.255", Groups: []string{"claude"}}, // broadcast
		{VPSIP: "203.0.113.10", ClientIP: "95.0.0.0/8", Groups: []string{"claude"}},      // mask too wide
		{VPSIP: "203.0.113.10", ClientIP: "95.165.12.44", Groups: nil},                   // no groups
		{VPSIP: "203.0.113.10", ClientIP: "95.165.12.44", Groups: []string{"bogus"}},     // unknown group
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
	if p != filepath.Join(dir, "sator-smart-dns-vps.zip") || cnt < 8 {
		t.Fatalf("unexpected SaveVPSKit result: path=%q count=%d", p, cnt)
	}
	st, err := os.Stat(p)
	if err != nil || st.Size() < 500 {
		t.Fatalf("saved zip file unexpected: err=%v st=%v", err, st)
	}
	if runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 mode on saved zip, got %o", st.Mode().Perm())
	}
}

func TestFirewallScriptSSHSafetyPortsAndForceFlags(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("bash firewall script test runs on Unix")
	}
	bashPath, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not installed")
	}

	dir := t.TempDir()
	scriptPath := filepath.Join(dir, "setup-firewall.sh")
	if err := os.WriteFile(scriptPath, []byte(renderFirewallScript("95.165.12.44")), 0o755); err != nil {
		t.Fatal(err)
	}

	// Syntax check via bash -n.
	if out, err := exec.Command(bashPath, "-n", scriptPath).CombinedOutput(); err != nil {
		t.Fatalf("bash -n failed: %v\n%s", err, string(out))
	}

	binDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeMock := func(name, body string) {
		p := filepath.Join(binDir, name)
		if err := os.WriteFile(p, []byte("#!/usr/bin/env bash\nset -e\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	ufwLog := filepath.Join(dir, "ufw.log")
	ufwState := filepath.Join(dir, "ufw.state")

	writeMock("sshd", `if [[ "${1:-}" == "-T" ]]; then printf 'port %s\n' "${MOCK_SSHD_PORT:-}"; fi`)
	writeMock("docker", `echo ""`)
	writeMock("ss", `
if [[ "$*" == *"ltnp"* ]]; then
  printf '%s' "${MOCK_SS_TCP:-}"
elif [[ "$*" == *"lunp"* ]]; then
  printf '%s' "${MOCK_SS_UDP:-}"
fi
`)
	writeMock("ufw", `
echo "$*" >> "`+ufwLog+`"
if [[ "${1:-}" == "status" && "${2:-}" == "numbered" ]]; then
  if [[ -f "`+ufwState+`" ]]; then
    nl -ba -w2 -s'] ' "`+ufwState+`" | sed 's/^/[/'
  fi
  exit 0
fi
if [[ "${1:-}" == "status" ]]; then
  echo "Status: active"
  if [[ -f "`+ufwState+`" ]]; then cat "`+ufwState+`"; fi
  exit 0
fi
if [[ "${1:-}" == "--force" && "${2:-}" == "delete" ]]; then
  if [[ "${MOCK_UFW_FAIL_DELETE:-}" == "1" ]]; then exit 1; fi
  num="${3:-}"
  if [[ -f "`+ufwState+`" ]]; then
    sed "${num}d" "`+ufwState+`" > "`+ufwState+`.tmp" && mv "`+ufwState+`.tmp" "`+ufwState+`"
  fi
  exit 0
fi
if [[ "${1:-}" == "allow" && "${2:-}" == "from" ]]; then
  ip="$3"; port="$6"; proto="$8"
  echo "${port}/${proto} ALLOW IN ${ip} # sator-smart-dns" >> "`+ufwState+`"
  exit 0
fi
if [[ "${1:-}" == "allow" ]]; then
  echo "${2} ALLOW IN Anywhere" >> "`+ufwState+`"
  exit 0
fi
`)

	runFW := func(extraEnv []string, args ...string) (string, error) {
		_ = os.Remove(ufwLog)
		cmd := exec.Command(bashPath, append([]string{scriptPath}, args...)...)
		env := []string{
			"PATH=" + binDir + ":/usr/bin:/bin",
			"HOME=" + dir,
		}
		cmd.Env = append(env, extraEnv...)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	// 1. No SSH port discoverable -> fails BEFORE touching UFW!
	_ = os.Remove(ufwState)
	out, err := runFW([]string{"SSHD_BIN=", "SSH_CONNECTION="})
	if err == nil || !strings.Contains(out, "could not detect active SSH port") {
		t.Fatalf("expected error when SSH port cannot be detected, got err=%v out=%s", err, out)
	}
	if _, statErr := os.Stat(ufwLog); !os.IsNotExist(statErr) {
		t.Fatal("ufw must not be invoked when SSH port detection fails")
	}

	// 2. Non-standard SSH ports (2222 from sshd -T and 22022 from SSH_CONNECTION), loopback 127.0.0.53:53 ignored -> opens both SSH ports and allows home IP.
	_ = os.WriteFile(ufwState, []byte("53/udp ALLOW IN 91.1.1.1 # sator-smart-dns\n"), 0o600)
	out, err = runFW([]string{
		"SSHD_BIN=" + filepath.Join(binDir, "sshd"),
		"MOCK_SSHD_PORT=2222",
		"SSH_CONNECTION=95.165.12.44 54321 203.0.113.10 22022",
		"MOCK_SS_TCP=LISTEN 0 128 0.0.0.0:2222 0.0.0.0:* users:((\"sshd\",pid=10,fd=3))\n",
		"MOCK_SS_UDP=UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:* users:((\"systemd-resolve\",pid=9,fd=12))\n",
	})
	if err != nil {
		t.Fatalf("expected success on non-standard SSH ports, got err=%v\n%s", err, out)
	}
	logBytes, _ := os.ReadFile(ufwLog)
	logStr := string(logBytes)
	if !strings.Contains(logStr, "allow 2222/tcp") || !strings.Contains(logStr, "allow 22022/tcp") || !strings.Contains(logStr, "--force delete 1") {
		t.Fatalf("expected both SSH ports allowed and old rule deleted, ufw log:\n%s", logStr)
	}

	// 3. Port 443 occupied by nginx -> must abort before modifying UFW.
	_ = os.Remove(ufwState)
	out, err = runFW([]string{
		"SSHD_BIN=" + filepath.Join(binDir, "sshd"),
		"MOCK_SSHD_PORT=22",
		"MOCK_SS_TCP=LISTEN 0 511 0.0.0.0:443 0.0.0.0:* users:((\"nginx\",pid=42,fd=6))\n",
	})
	if err == nil || !strings.Contains(out, "443 is already occupied") {
		t.Fatalf("expected port 443 nginx conflict error, got err=%v out=%s", err, out)
	}

	// 4. Other external port (WireGuard 51820/udp): stops without --force, succeeds with `--force 95.165.99.1` and `95.165.99.2 --force`.
	wgEnv := []string{
		"SSHD_BIN=" + filepath.Join(binDir, "sshd"),
		"MOCK_SSHD_PORT=22",
		"MOCK_SS_UDP=UNCONN 0 0 0.0.0.0:51820 0.0.0.0:*\n",
	}
	out, err = runFW(wgEnv, "95.165.99.1")
	if err == nil || !strings.Contains(out, "51820") {
		t.Fatalf("expected warning & exit without --force when WireGuard 51820 listens, got err=%v out=%s", err, out)
	}
	out, err = runFW(wgEnv, "--force", "95.165.99.1")
	if err != nil {
		t.Fatalf("expected `--force 95.165.99.1` to succeed, got err=%v\n%s", err, out)
	}
	out, err = runFW(wgEnv, "95.165.99.2", "--force")
	if err != nil {
		t.Fatalf("expected `95.165.99.2 --force` to succeed, got err=%v\n%s", err, out)
	}

	// 5. Existing wide Anywhere rule on 443 blocks without --force, and wide rule on 53 fails final verification even with --force.
	_ = os.WriteFile(ufwState, []byte("443/tcp ALLOW Anywhere\n"), 0o600)
	out, err = runFW([]string{"SSHD_BIN=" + filepath.Join(binDir, "sshd"), "MOCK_SSHD_PORT=22"})
	if err == nil || !strings.Contains(out, "wide public access") {
		t.Fatalf("expected wide 443 rule to block without --force, got err=%v out=%s", err, out)
	}
	_ = os.WriteFile(ufwState, []byte("53/udp ALLOW Anywhere\n"), 0o600)
	out, err = runFW([]string{"SSHD_BIN=" + filepath.Join(binDir, "sshd"), "MOCK_SSHD_PORT=22"}, "--force")
	if err == nil || !strings.Contains(out, "port 53 is still open to the world") {
		t.Fatalf("expected post-verification to reject open port 53 Anywhere even with --force, got err=%v out=%s", err, out)
	}

	// 6. Failure deleting an old sator-smart-dns rule is NOT suppressed.
	_ = os.WriteFile(ufwState, []byte("53/udp ALLOW IN 91.1.1.1 # sator-smart-dns\n"), 0o600)
	out, err = runFW([]string{
		"SSHD_BIN=" + filepath.Join(binDir, "sshd"),
		"MOCK_SSHD_PORT=22",
		"MOCK_UFW_FAIL_DELETE=1",
	})
	if err == nil {
		t.Fatalf("expected error when ufw delete fails, got success:\n%s", out)
	}
}
