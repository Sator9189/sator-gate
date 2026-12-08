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
	ufwAdded := filepath.Join(dir, "ufw.added")

	writeMock("sshd", `if [[ "${1:-}" == "-T" ]]; then
  if [[ -n "${MOCK_SSHD_RAW:-}" ]]; then
    printf '%s' "$MOCK_SSHD_RAW"
  else
    printf 'port %s\n' "${MOCK_SSHD_PORT:-}"
  fi
fi`)
	writeMock("docker", `echo ""`)
	writeMock("ss", `
if [[ "${MOCK_SS_FAIL:-}" == "1" ]]; then
  echo "ss: netlink error" >&2
  exit 1
fi
if [[ "$*" == *"ltnp"* ]]; then
  printf '%s' "${MOCK_SS_TCP:-}"
elif [[ "$*" == *"lunp"* ]]; then
  printf '%s' "${MOCK_SS_UDP:-}"
elif [[ "$*" == *"tnp"* ]]; then
  printf '%s' "${MOCK_SS_ESTAB:-}"
fi
`)
	writeMock("ufw", `
echo "$*" >> "`+ufwLog+`"
if [[ "${1:-}" == "show" && "${2:-}" == "added" ]]; then
  echo "Added user rules (see 'ufw status' for running firewall):"
  if [[ -f "`+ufwAdded+`" ]]; then cat "`+ufwAdded+`"; fi
  exit 0
fi
if [[ "${1:-}" == "status" && "${2:-}" == "numbered" ]]; then
  if [[ "${MOCK_UFW_INACTIVE:-}" == "1" ]]; then
    echo "Status: inactive"
    exit 0
  fi
  if [[ -f "`+ufwState+`" ]]; then
    nl -ba -w2 -s'] ' "`+ufwState+`" | sed 's/^/[/'
  fi
  exit 0
fi
if [[ "${1:-}" == "status" ]]; then
  if [[ "${MOCK_UFW_INACTIVE:-}" == "1" ]]; then
    echo "Status: inactive"
    exit 0
  fi
  echo "Status: active"
  if [[ -f "`+ufwState+`" ]]; then cat "`+ufwState+`"; fi
  exit 0
fi
if [[ "${1:-}" == "--force" && "${2:-}" == "enable" ]]; then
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
  ip="$3"; port="$7"; proto="$9"
  if [[ -n "${MOCK_UFW_WRITE_IP_OVERRIDE:-}" ]]; then ip="$MOCK_UFW_WRITE_IP_OVERRIDE"; fi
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
			"SATOR_SKIP_ROOT_CHECK=1",
		}
		cmd.Env = append(env, extraEnv...)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	// 0. Non-root check fails cleanly before touching UFW.
	if os.Geteuid() != 0 {
		cmdNonRoot := exec.Command(bashPath, scriptPath)
		cmdNonRoot.Env = []string{"PATH=" + binDir + ":/usr/bin:/bin", "HOME=" + dir}
		outNR, errNR := cmdNonRoot.CombinedOutput()
		if errNR == nil || !strings.Contains(string(outNR), "must be run as root") {
			t.Fatalf("expected non-root error, got err=%v out=%s", errNR, string(outNR))
		}
	}

	// 0b. Broken or missing 'ss' aborts before touching UFW.
	_ = os.Remove(ufwState)
	_ = os.Remove(ufwAdded)
	out, err := runFW([]string{"MOCK_SS_FAIL=1", "SSHD_BIN=" + filepath.Join(binDir, "sshd"), "MOCK_SSHD_PORT=22"})
	if err == nil || !strings.Contains(out, "failed to inspect") {
		t.Fatalf("expected error when ss fails, got err=%v out=%s", err, out)
	}
	if _, statErr := os.Stat(ufwLog); !os.IsNotExist(statErr) {
		t.Fatal("ufw must not be invoked when ss fails")
	}

	// 1. No SSH port discoverable -> fails BEFORE touching UFW!
	out, err = runFW([]string{"SSHD_BIN=", "SSH_CONNECTION="})
	if err == nil || !strings.Contains(out, "could not detect active SSH port") {
		t.Fatalf("expected error when SSH port cannot be detected, got err=%v out=%s", err, out)
	}
	if _, statErr := os.Stat(ufwLog); !os.IsNotExist(statErr) {
		t.Fatal("ufw must not be invoked when SSH port detection fails")
	}

	// 2. Non-standard SSH ports: ListenAddress 0.0.0.0:2222 (even when sshd -T also prints default port 22)
	//    + established sshd session on 22022 under sudo (empty SSH_CONNECTION); loopback 127.0.0.53:53 ignored.
	_ = os.WriteFile(ufwState, []byte("53/udp ALLOW IN 91.1.1.1 # sator-smart-dns\n"), 0o600)
	out, err = runFW([]string{
		"SSHD_BIN=" + filepath.Join(binDir, "sshd"),
		"MOCK_SSHD_RAW=port 22\nlistenaddress 0.0.0.0:2222\n",
		"SSH_CONNECTION=",
		"MOCK_SS_TCP=LISTEN 0 128 0.0.0.0:2222 0.0.0.0:* users:((\"sshd\",pid=10,fd=3))\n",
		"MOCK_SS_ESTAB=ESTAB 0 0 203.0.113.10:22022 95.165.12.44:54321 users:((\"sshd\",pid=88,fd=4))\n",
		"MOCK_SS_UDP=UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:* users:((\"systemd-resolve\",pid=9,fd=12))\n",
	})
	if err != nil {
		t.Fatalf("expected success on ListenAddress + established SSH ports, got err=%v\n%s", err, out)
	}
	logBytes, _ := os.ReadFile(ufwLog)
	logStr := string(logBytes)
	if !strings.Contains(logStr, "allow 2222/tcp") || !strings.Contains(logStr, "allow 22022/tcp") || strings.Contains(logStr, "allow 22/tcp") || !strings.Contains(logStr, "--force delete 1") {
		t.Fatalf("expected 2222 & 22022 opened (without dead 22) and old rule deleted, ufw log:\n%s", logStr)
	}

	// 2b. Existing restricted SSH rule (admin IP only) is PRESERVED and NOT widened to Anywhere!
	_ = os.WriteFile(ufwState, []byte("2222/tcp ALLOW IN 198.51.100.10\n"), 0o600)
	out, err = runFW([]string{
		"SSHD_BIN=" + filepath.Join(binDir, "sshd"),
		"MOCK_SSHD_PORT=2222",
	})
	if err != nil {
		t.Fatalf("expected success when preserving restricted SSH rule, got err=%v\n%s", err, out)
	}
	logBytes, _ = os.ReadFile(ufwLog)
	if strings.Contains(string(logBytes), "allow 2222/tcp") || !strings.Contains(out, "Preserving existing UFW allow rule for SSH port 2222/tcp") {
		t.Fatalf("restricted SSH rule was widened to Anywhere! log:\n%s\nout:\n%s", string(logBytes), out)
	}

	// 3. External port 53 occupied by named / port 443 occupied by nginx -> both abort before modifying UFW.
	_ = os.Remove(ufwState)
	out, err = runFW([]string{
		"SSHD_BIN=" + filepath.Join(binDir, "sshd"),
		"MOCK_SSHD_PORT=22",
		"MOCK_SS_UDP=UNCONN 0 0 0.0.0.0:53 0.0.0.0:* users:((\"named\",pid=55,fd=20))\n",
	})
	if err == nil || !strings.Contains(out, "external port 53 is already occupied") {
		t.Fatalf("expected external port 53 conflict error, got err=%v out=%s", err, out)
	}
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

	// 5. Inactive UFW (`Status: inactive`) with pre-added `ufw allow 80` in `ufw show added` MUST fail!
	_ = os.Remove(ufwState)
	_ = os.WriteFile(ufwAdded, []byte("ufw allow OpenSSH\nufw allow 80\n"), 0o600)
	out, err = runFW([]string{"SSHD_BIN=" + filepath.Join(binDir, "sshd"), "MOCK_SSHD_PORT=22", "MOCK_UFW_INACTIVE=1"})
	if err == nil || !strings.Contains(out, "ufw allow 80") {
		t.Fatalf("expected inactive UFW with 'ufw allow 80' in show added to abort, got err=%v out=%s", err, out)
	}
	_ = os.Remove(ufwAdded)

	// 5b. Wide rules on 443, port ranges covering 53 (1:1000/udp), and general Anywhere ALLOW Anywhere all abort EVEN WITH --force!
	for _, wideRule := range []string{
		"443/tcp ALLOW Anywhere\n",
		"1:1000/udp ALLOW Anywhere\n",
		"Anywhere ALLOW Anywhere\n",
	} {
		_ = os.WriteFile(ufwState, []byte(wideRule), 0o600)
		out, err = runFW([]string{"SSHD_BIN=" + filepath.Join(binDir, "sshd"), "MOCK_SSHD_PORT=22"}, "--force")
		if err == nil || strings.Contains(out, "Firewall updated") {
			t.Fatalf("expected wide rule %q to fail even with --force, got err=%v out=%s", strings.TrimSpace(wideRule), err, out)
		}
	}

	// 5c. Substring IP mismatch in post-verification (95.165.12.4 vs 95.165.12.44) must fail exact token check!
	_ = os.Remove(ufwState)
	out, err = runFW([]string{
		"SSHD_BIN=" + filepath.Join(binDir, "sshd"),
		"MOCK_SSHD_PORT=22",
		"MOCK_UFW_WRITE_IP_OVERRIDE=95.165.12.44",
	}, "95.165.12.4")
	if err == nil || !strings.Contains(out, "UFW verification failed") {
		t.Fatalf("expected substring IP mismatch (95.165.12.4 vs 95.165.12.44) to fail post-verification, got err=%v out=%s", err, out)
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
