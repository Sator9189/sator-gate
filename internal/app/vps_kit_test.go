package app

import (
	"archive/zip"
	"bytes"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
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
		!strings.Contains(fw, "delete_numbered_sator_rules") ||
		strings.Contains(fw, "%!") ||
		strings.Contains(fw, `delete "$num" >/dev/null 2>&1 || true`) ||
		strings.Contains(fw, `delete "$num" >/dev/null || true`) {
		t.Fatalf("unexpected setup-firewall.sh:\n%s", fw)
	}
	if modes["sator-smart-dns/setup-firewall.sh"]&0o111 == 0 {
		t.Fatalf("setup-firewall.sh should be executable, got mode %o", modes["sator-smart-dns/setup-firewall.sh"])
	}
	readme := files["sator-smart-dns/README.txt"]
	if strings.ContainsAny(readme, "\u2014\u2013") ||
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
			if strings.ContainsAny(enTxt, "\u2014\u2013") ||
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
	ufwRules := filepath.Join(dir, "ufw.rules")     // TSV: "<added_cmd>\t<status_line>"
	ufwEnabled := filepath.Join(dir, "ufw.enabled") // "1" = active, "0" = inactive

	setUFW := func(active bool, entries ...[2]string) {
		flag := "0"
		if active {
			flag = "1"
		}
		if err := os.WriteFile(ufwEnabled, []byte(flag), 0o600); err != nil {
			t.Fatal(err)
		}
		var sb strings.Builder
		for _, e := range entries {
			sb.WriteString(e[0])
			sb.WriteByte('\t')
			sb.WriteString(e[1])
			sb.WriteByte('\n')
		}
		if err := os.WriteFile(ufwRules, []byte(sb.String()), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	writeMock("sshd", `if [[ "${1:-}" == "-T" ]]; then
  if [[ -n "${MOCK_SSHD_RAW:-}" ]]; then
    printf '%s' "$MOCK_SSHD_RAW"
  else
    printf 'port %s\n' "${MOCK_SSHD_PORT:-}"
  fi
fi`)
	writeMock("systemctl", `
if [[ "${1:-}" == "is-active" ]]; then
  [[ -n "${MOCK_SYSTEMCTL_SSH_LISTEN:-}" ]] && exit 0
  exit 1
fi
if [[ "${1:-}" == "show" ]]; then
  printf '%s\n' "${MOCK_SYSTEMCTL_SSH_LISTEN:-}"
  exit 0
fi
exit 1
`)
	writeMock("docker", `
if [[ "${1:-}" == "ps" ]]; then
  printf '%s' "${MOCK_DOCKER_NAMES:-}"
  exit 0
fi
if [[ "${1:-}" == "inspect" ]]; then
  cname=""
  for cname in "$@"; do :; done
  if [[ "$cname" == "sator-dnsmasq" ]]; then
    printf '%s\n' "${MOCK_DNSMASQ_PID:-}"
  elif [[ "$cname" == "sator-sniproxy" ]]; then
    printf '%s\n' "${MOCK_SNIPROXY_PID:-}"
  fi
  exit 0
fi
`)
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
	// Stateful UFW simulator: inactive UFW hides rules from 'ufw status' / 'ufw status numbered',
	// exposes them in 'ufw show added', and activates all remaining rules upon 'ufw --force enable'.
	writeMock("ufw", `
echo "$*" >> "`+ufwLog+`"
RULES_FILE="`+ufwRules+`"
EN_FILE="`+ufwEnabled+`"
touch "$RULES_FILE"
[[ -f "$EN_FILE" ]] || printf '1' > "$EN_FILE"
IS_ACTIVE="$(cat "$EN_FILE")"

if [[ "${1:-}" == "app" && "${2:-}" == "info" ]]; then
  prof="${3:-}"
  prof_lc="$(tr '[:upper:]' '[:lower:]' <<< "$prof")"
  if [[ "$prof_lc" == "openssh" || "$prof_lc" == "ssh" ]]; then
    printf 'Profile: %s\nTitle: SSH\nDescription: OpenSSH server\n\nPort:\n  22/tcp\n' "$prof"
    exit 0
  fi
  if [[ -n "${MOCK_UFW_APPS:-}" ]]; then
    found_ports="$(awk -F'=' -v want="$prof_lc" 'tolower($1) == want { print $2; exit }' <<< "$MOCK_UFW_APPS")"
    if [[ -n "$found_ports" ]]; then
      if [[ "$found_ports" == *"|"* || "$found_ports" == *","* ]]; then
        hdr="Ports:"
      else
        hdr="Port:"
      fi
      printf 'Profile: %s\nTitle: Custom\nDescription: Custom UFW profile\n\n%s\n' "$prof" "$hdr"
      IFS='|' read -r -a p_arr <<< "$found_ports"
      for p_item in "${p_arr[@]}"; do
        printf '  %s\n' "$p_item"
      done
      exit 0
    fi
  fi
  echo "ERROR: Could not find profile '$prof'" >&2
  exit 1
fi
if [[ "${1:-}" == "show" && "${2:-}" == "added" ]]; then
  if [[ "${MOCK_UFW_ADDED_FAIL:-}" == "1" ]]; then
    echo "ERROR: problem reading user.rules" >&2
    exit 1
  fi
  if [[ "${MOCK_UFW_ADDED_BAD_HDR:-}" == "1" ]]; then
    echo "Unexpected output without header"
    exit 0
  fi
  echo "Added user rules (see 'ufw status' for running firewall):"
  awk -F'\t' 'NF >= 1 && $1 != "" { print $1 }' "$RULES_FILE"
  exit 0
fi
if [[ "${1:-}" == "status" && "${2:-}" == "numbered" ]]; then
  if [[ "${MOCK_UFW_STATUS_FAIL:-}" == "1" || "${MOCK_UFW_NUMBERED_FAIL:-}" == "1" ]]; then
    echo "ERROR: problem running ufw" >&2
    exit 1
  fi
  if [[ "$IS_ACTIVE" != "1" ]]; then
    echo "Status: inactive"
    exit 0
  fi
  echo "Status: active"
  awk -F'\t' 'NF >= 2 && $2 != "" { n++; printf "[%2d] %s\n", n, $2 }' "$RULES_FILE"
  exit 0
fi
if [[ "${1:-}" == "status" ]]; then
  if [[ "${MOCK_UFW_STATUS_FAIL:-}" == "1" ]]; then
    echo "ERROR: problem running ufw" >&2
    exit 1
  fi
  if [[ "${MOCK_UFW_STATUS_BAD_HDR:-}" == "1" ]]; then
    echo "Firewall state unknown"
    exit 0
  fi
  if [[ "$IS_ACTIVE" != "1" ]]; then
    echo "Status: inactive"
    exit 0
  fi
  echo "Status: active"
  awk -F'\t' 'NF >= 2 && $2 != "" { print $2 }' "$RULES_FILE"
  exit 0
fi
if [[ "${1:-}" == "--force" && "${2:-}" == "enable" ]]; then
  printf '1' > "$EN_FILE"
  exit 0
fi
if [[ "${1:-}" == "default" ]]; then
  exit 0
fi
if [[ "${1:-}" == "--force" && "${2:-}" == "delete" ]]; then
  if [[ "${MOCK_UFW_FAIL_DELETE:-}" == "1" ]]; then exit 1; fi
  arg3="${3:-}"
  if [[ "$arg3" =~ ^[0-9]+$ ]]; then
    if [[ "$IS_ACTIVE" != "1" ]]; then
      echo "ERROR: Firewall is inactive" >&2
      exit 1
    fi
    sed "${arg3}d" "$RULES_FILE" > "${RULES_FILE}.tmp" && mv "${RULES_FILE}.tmp" "$RULES_FILE"
    exit 0
  fi
  shift 2
  spec="$*"
  awk -F'\t' -v sp="$spec" '
    {
      cmd = $1
      sub(/^ufw[[:space:]]+/, "", cmd)
      gsub(/[[:space:]]+comment[[:space:]]+\x27[^\x27]*\x27/, "", cmd)
      gsub(/[[:space:]]+comment[[:space:]]+"[^"]*"/, "", cmd)
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", cmd)
      if (cmd == sp) next
      print $0
    }
  ' "$RULES_FILE" > "${RULES_FILE}.tmp" && mv "${RULES_FILE}.tmp" "$RULES_FILE"
  exit 0
fi
if [[ "${1:-}" == "allow" && "${2:-}" == "from" ]]; then
  ip="$3"; port="$7"; proto="$9"
  if [[ -n "${MOCK_UFW_WRITE_IP_OVERRIDE:-}" ]]; then ip="$MOCK_UFW_WRITE_IP_OVERRIDE"; fi
  printf "ufw allow from %s to any port %s proto %s comment 'sator-smart-dns'\t%s/%s ALLOW IN %s # sator-smart-dns\n" "$ip" "$port" "$proto" "$port" "$proto" "$ip" >> "$RULES_FILE"
  exit 0
fi
if [[ "${1:-}" == "allow" ]]; then
  printf "ufw allow %s\t%s ALLOW IN Anywhere\n" "$2" "$2" >> "$RULES_FILE"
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
	setUFW(true)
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

	// 2. Non-standard SSH ports: ListenAddress 0.0.0.0:2222 + OpenSSH 9.8+ 'sshd-session' on 22022 under sudo;
	//    loopback 127.0.0.53:53 ignored.
	setUFW(true, [2]string{
		"ufw allow from 91.1.1.1 to any port 53 proto udp comment 'sator-smart-dns'",
		"53/udp ALLOW IN 91.1.1.1 # sator-smart-dns",
	})
	out, err = runFW([]string{
		"SSHD_BIN=" + filepath.Join(binDir, "sshd"),
		"MOCK_SSHD_RAW=port 22\nlistenaddress 0.0.0.0:2222\n",
		"SSH_CONNECTION=",
		"MOCK_SS_TCP=LISTEN 0 128 0.0.0.0:2222 0.0.0.0:* users:((\"sshd\",pid=10,fd=3))\n",
		"MOCK_SS_ESTAB=ESTAB 0 0 203.0.113.10:22022 95.165.12.44:54321 users:((\"sshd-session\",pid=88,fd=4))\n",
		"MOCK_SS_UDP=UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:* users:((\"systemd-resolve\",pid=9,fd=12))\n",
	})
	if err != nil {
		t.Fatalf("expected success on ListenAddress + sshd-session SSH ports, got err=%v\n%s", err, out)
	}
	logBytes, _ := os.ReadFile(ufwLog)
	logStr := string(logBytes)
	if !strings.Contains(logStr, "allow 2222/tcp") || !strings.Contains(logStr, "allow 22022/tcp") || strings.Contains(logStr, "allow 22/tcp") {
		t.Fatalf("expected 2222 & 22022 opened (without dead 22), ufw log:\n%s", logStr)
	}

	// 2b. Codex 1.1 + Claude 3.2: UFW is INACTIVE (Status: inactive) with saved SATOR rules for old IP A (91.1.1.1)
	//     PLUS owner's custom rule with 'https' in comment (`ufw allow 8443/tcp comment 'admin https panel'`).
	//     Switching to new IP B (95.165.12.44) must remove old IP A, preserve custom 8443 rule, and leave ONLY B on 53/80/443!
	setUFW(false,
		[2]string{"ufw allow 22/tcp", "22/tcp ALLOW IN Anywhere"},
		[2]string{"ufw allow 8443/tcp comment 'admin https panel'", "8443/tcp ALLOW IN Anywhere # admin https panel"},
		[2]string{"ufw allow from 91.1.1.1 to any port 53 proto udp comment 'sator-smart-dns'", "53/udp ALLOW IN 91.1.1.1 # sator-smart-dns"},
		[2]string{"ufw allow from 91.1.1.1 to any port 53 proto tcp comment 'sator-smart-dns'", "53/tcp ALLOW IN 91.1.1.1 # sator-smart-dns"},
		[2]string{"ufw allow from 91.1.1.1 to any port 80 proto tcp comment 'sator-smart-dns'", "80/tcp ALLOW IN 91.1.1.1 # sator-smart-dns"},
		[2]string{"ufw allow from 91.1.1.1 to any port 443 proto tcp comment 'sator-smart-dns'", "443/tcp ALLOW IN 91.1.1.1 # sator-smart-dns"},
	)
	out, err = runFW([]string{
		"SSHD_BIN=" + filepath.Join(binDir, "sshd"),
		"MOCK_SSHD_PORT=22",
	}, "95.165.12.44")
	if err != nil {
		t.Fatalf("expected inactive UFW IP rotation A->B with 'https' comment on 8443 to succeed, got err=%v\n%s", err, out)
	}
	finalRulesBytes, _ := os.ReadFile(ufwRules)
	finalRulesStr := string(finalRulesBytes)
	if strings.Contains(finalRulesStr, "91.1.1.1") {
		t.Fatalf("old home IP A (91.1.1.1) survived inactive UFW rotation!\nrules:\n%s", finalRulesStr)
	}
	if !strings.Contains(finalRulesStr, "8443/tcp") || !strings.Contains(finalRulesStr, "95.165.12.44") {
		t.Fatalf("expected custom 8443 rule preserved and new IP B (95.165.12.44) active, got:\n%s", finalRulesStr)
	}

	// 2c. Codex 1.2: Existing SSH LIMIT rule restricted to admin IP (198.51.100.10) is PRESERVED and NOT widened to Anywhere!
	setUFW(true, [2]string{
		"ufw limit from 198.51.100.10 to any port 2222 proto tcp",
		"2222/tcp LIMIT IN 198.51.100.10",
	})
	out, err = runFW([]string{
		"SSHD_BIN=" + filepath.Join(binDir, "sshd"),
		"MOCK_SSHD_PORT=2222",
		"MOCK_SS_ESTAB=ESTAB 0 0 203.0.113.10:2222 198.51.100.10:51234 users:((\"sshd-session\",pid=77,fd=4))\n",
	})
	if err != nil {
		t.Fatalf("expected SSH LIMIT rule for current admin IP to succeed, got err=%v\n%s", err, out)
	}
	logBytes, _ = os.ReadFile(ufwLog)
	finalRulesBytes, _ = os.ReadFile(ufwRules)
	if strings.Contains(string(logBytes), "allow 2222/tcp") || strings.Contains(string(finalRulesBytes), "2222/tcp ALLOW IN Anywhere") {
		t.Fatalf("SSH LIMIT rule for admin IP was widened to Anywhere!\nlog:\n%s\nrules:\n%s", string(logBytes), string(finalRulesBytes))
	}

	// 2d. Claude 3.1: Inactive UFW has stale SSH allow rule for old IP (1.2.3.4), while owner is connected from 5.6.7.8 under sudo.
	//     Must ABORT before 'ufw --force enable' so owner is never locked out!
	setUFW(false, [2]string{
		"ufw allow from 1.2.3.4 to any port 22 proto tcp",
		"22/tcp ALLOW IN 1.2.3.4",
	})
	out, err = runFW([]string{
		"SSHD_BIN=" + filepath.Join(binDir, "sshd"),
		"MOCK_SSHD_PORT=22",
		"SSH_CONNECTION=",
		"MOCK_SS_ESTAB=ESTAB 0 0 203.0.113.10:22 5.6.7.8:60111 users:((\"sshd-session\",pid=99,fd=4))\n",
	})
	enBytes, _ := os.ReadFile(ufwEnabled)
	if err == nil || string(enBytes) != "0" || !strings.Contains(out, "5.6.7.8") {
		t.Fatalf("expected abort before enabling UFW when stale SSH rule excludes 5.6.7.8, got err=%v enabled=%q out=%s", err, string(enBytes), out)
	}

	// 2e. Codex 1.2: Unparseable/interface-scoped SSH rule aborts safely before modifying UFW.
	setUFW(true, [2]string{
		"ufw limit in on eth9 to any port 22 proto tcp",
		"22/tcp on eth9 LIMIT IN Anywhere",
	})
	out, err = runFW([]string{
		"SSHD_BIN=" + filepath.Join(binDir, "sshd"),
		"MOCK_SSHD_PORT=22",
	})
	if err == nil || strings.Contains(out, "Firewall updated") {
		t.Fatalf("expected unparseable interface-bound SSH rule to abort safely, got err=%v out=%s", err, out)
	}

	// 3. Codex 1.3: Host-installed system 'dnsmasq' on external port 53 (when sator-dnsmasq container is NOT running
	//    or has a different PID) MUST abort; running sator-dnsmasq container (matching PID) MUST succeed!
	setUFW(true)
	out, err = runFW([]string{
		"SSHD_BIN=" + filepath.Join(binDir, "sshd"),
		"MOCK_SSHD_PORT=22",
		"MOCK_DOCKER_NAMES=",
		"MOCK_SS_UDP=UNCONN 0 0 0.0.0.0:53 0.0.0.0:* users:((\"dnsmasq\",pid=412,fd=4))\n",
	})
	if err == nil || !strings.Contains(out, "external port 53 is already occupied") {
		t.Fatalf("expected host-installed dnsmasq (with stopped container) to fail conflict check, got err=%v out=%s", err, out)
	}
	// Host dnsmasq (pid=412) even when sator-dnsmasq (pid=1850) is running -> still detected as conflict!
	out, err = runFW([]string{
		"SSHD_BIN=" + filepath.Join(binDir, "sshd"),
		"MOCK_SSHD_PORT=22",
		"MOCK_DOCKER_NAMES=sator-dnsmasq\n",
		"MOCK_DNSMASQ_PID=1850",
		"MOCK_SS_UDP=UNCONN 0 0 0.0.0.0:53 0.0.0.0:* users:((\"dnsmasq\",pid=412,fd=4))\n",
	})
	if err == nil || !strings.Contains(out, "external port 53 is already occupied") {
		t.Fatalf("expected host dnsmasq PID mismatch (412 != 1850) to fail conflict check, got err=%v out=%s", err, out)
	}
	// Running sator-dnsmasq (pid=1850) and sator-sniproxy (pid=1890) matching container PIDs -> recognized and succeeds!
	out, err = runFW([]string{
		"SSHD_BIN=" + filepath.Join(binDir, "sshd"),
		"MOCK_SSHD_PORT=22",
		"MOCK_DOCKER_NAMES=sator-dnsmasq\nsator-sniproxy\n",
		"MOCK_DNSMASQ_PID=1850",
		"MOCK_SNIPROXY_PID=1890",
		"MOCK_SS_UDP=UNCONN 0 0 0.0.0.0:53 0.0.0.0:* users:((\"dnsmasq\",pid=1850,fd=4))\n",
		"MOCK_SS_TCP=LISTEN 0 511 0.0.0.0:443 0.0.0.0:* users:((\"sniproxy\",pid=1890,fd=6))\n",
	})
	if err != nil {
		t.Fatalf("expected running SATOR containers (matching PIDs) to pass re-install check, got err=%v\n%s", err, out)
	}
	// External port 443 occupied by nginx -> aborts before modifying UFW.
	setUFW(true)
	out, err = runFW([]string{
		"SSHD_BIN=" + filepath.Join(binDir, "sshd"),
		"MOCK_SSHD_PORT=22",
		"MOCK_SS_TCP=LISTEN 0 511 0.0.0.0:443 0.0.0.0:* users:((\"nginx\",pid=42,fd=6))\n",
	})
	if err == nil || !strings.Contains(out, "443 is already occupied") {
		t.Fatalf("expected port 443 nginx conflict error, got err=%v out=%s", err, out)
	}

	// 4. Other external port (WireGuard 51820/udp): stops without --force, succeeds with `--force 95.165.99.1` and `95.165.99.2 --force`.
	setUFW(true)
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
	setUFW(false,
		[2]string{"ufw allow OpenSSH", "OpenSSH ALLOW IN Anywhere"},
		[2]string{"ufw allow 80", "80 ALLOW IN Anywhere"},
	)
	out, err = runFW([]string{"SSHD_BIN=" + filepath.Join(binDir, "sshd"), "MOCK_SSHD_PORT=22"})
	if err == nil || !strings.Contains(out, "ufw allow 80") {
		t.Fatalf("expected inactive UFW with 'ufw allow 80' in show added to abort, got err=%v out=%s", err, out)
	}

	// 5b. Wide rules on 443, port ranges covering 53 (1:1000/udp), and general Anywhere ALLOW Anywhere all abort EVEN WITH --force!
	for _, wideEntry := range [][2]string{
		{"ufw allow 443/tcp", "443/tcp ALLOW Anywhere"},
		{"ufw allow 1:1000/udp", "1:1000/udp ALLOW Anywhere"},
		{"ufw allow from any", "Anywhere ALLOW Anywhere"},
	} {
		setUFW(true, wideEntry)
		out, err = runFW([]string{"SSHD_BIN=" + filepath.Join(binDir, "sshd"), "MOCK_SSHD_PORT=22"}, "--force")
		if err == nil || strings.Contains(out, "Firewall updated") {
			t.Fatalf("expected wide rule %q to fail even with --force, got err=%v out=%s", wideEntry[1], err, out)
		}
	}

	// 5c. Substring IP mismatch in post-verification (95.165.12.4 vs 95.165.12.44) must fail exact token check!
	setUFW(true)
	out, err = runFW([]string{
		"SSHD_BIN=" + filepath.Join(binDir, "sshd"),
		"MOCK_SSHD_PORT=22",
		"MOCK_UFW_WRITE_IP_OVERRIDE=95.165.12.44",
	}, "95.165.12.4")
	if err == nil || !strings.Contains(out, "UFW verification failed") {
		t.Fatalf("expected substring IP mismatch (95.165.12.4 vs 95.165.12.44) to fail post-verification, got err=%v out=%s", err, out)
	}

	// 6. Failure deleting an old sator-smart-dns rule is NOT suppressed.
	setUFW(true, [2]string{
		"ufw allow from 91.1.1.1 to any port 53 proto udp comment 'sator-smart-dns'",
		"53/udp ALLOW IN 91.1.1.1 # sator-smart-dns",
	})
	out, err = runFW([]string{
		"SSHD_BIN=" + filepath.Join(binDir, "sshd"),
		"MOCK_SSHD_PORT=22",
		"MOCK_UFW_FAIL_DELETE=1",
	})
	if err == nil {
		t.Fatalf("expected error when ufw delete fails, got success:\n%s", out)
	}

	// 7. CIDR canonicalization (/32 stripped to bare IP; unaligned /24 masked to network address)
	//    and dual-stack IPv4-mapped SSH peer [::ffff:5.6.7.8]:60111 matching CIDR SSH rule 5.6.7.0/24.
	setUFW(false, [2]string{
		"ufw limit from 5.6.7.0/24 to any port 22 proto tcp",
		"22/tcp LIMIT IN 5.6.7.0/24",
	})
	out, err = runFW([]string{
		"SSHD_BIN=" + filepath.Join(binDir, "sshd"),
		"MOCK_SSHD_PORT=22",
		"SSH_CONNECTION=",
		"MOCK_SS_ESTAB=ESTAB 0 0 [::ffff:203.0.113.10]:22 [::ffff:5.6.7.8]:60111 users:((\"sshd-session\",pid=99,fd=4))\n",
	}, "95.165.12.44/24")
	if err != nil {
		t.Fatalf("expected unaligned /24 + dual-stack ::ffff: SSH peer to succeed, got err=%v\n%s", err, out)
	}
	finalRulesBytes, _ = os.ReadFile(ufwRules)
	if !strings.Contains(string(finalRulesBytes), "95.165.12.0/24") || strings.Contains(string(finalRulesBytes), "95.165.12.44/24") {
		t.Fatalf("expected canonical 95.165.12.0/24 in UFW rules, got:\n%s", string(finalRulesBytes))
	}
	out, err = runFW([]string{
		"SSHD_BIN=" + filepath.Join(binDir, "sshd"),
		"MOCK_SSHD_PORT=22",
		"MOCK_SS_ESTAB=ESTAB 0 0 [::ffff:203.0.113.10]:22 [::ffff:5.6.7.8]:60111 users:((\"sshd-session\",pid=99,fd=4))\n",
	}, "95.165.12.44/32")
	if err != nil {
		t.Fatalf("expected /32 canonicalization to bare IPv4 to succeed, got err=%v\n%s", err, out)
	}
	finalRulesBytes, _ = os.ReadFile(ufwRules)
	if !strings.Contains(string(finalRulesBytes), "53/udp ALLOW IN 95.165.12.44 #") || strings.Contains(string(finalRulesBytes), "95.165.12.44/32") {
		t.Fatalf("expected /32 stripped to bare 95.165.12.44 in UFW rules, got:\n%s", string(finalRulesBytes))
	}

	// 8. Top-to-bottom UFW rule order: an earlier DENY rule on SSH (or on port 53/443) shadowing a later ALLOW must abort!
	setUFW(true,
		[2]string{"ufw deny from 5.6.7.8 to any port 22 proto tcp", "22/tcp DENY IN 5.6.7.8"},
		[2]string{"ufw allow 22/tcp", "22/tcp ALLOW IN Anywhere"},
	)
	out, err = runFW([]string{
		"SSHD_BIN=" + filepath.Join(binDir, "sshd"),
		"MOCK_SSHD_PORT=22",
		"MOCK_SS_ESTAB=ESTAB 0 0 203.0.113.10:22 5.6.7.8:60111 users:((\"sshd-session\",pid=99,fd=4))\n",
	})
	if err == nil || strings.Contains(out, "Firewall updated") {
		t.Fatalf("expected earlier SSH DENY rule shadowing ALLOW to abort, got err=%v out=%s", err, out)
	}

	setUFW(true, [2]string{"ufw deny 443/tcp", "443/tcp DENY IN Anywhere"})
	out, err = runFW([]string{
		"SSHD_BIN=" + filepath.Join(binDir, "sshd"),
		"MOCK_SSHD_PORT=22",
	}, "--force")
	if err == nil || strings.Contains(out, "Firewall updated") {
		t.Fatalf("expected existing DENY on 443/tcp to abort before modifying UFW, got err=%v out=%s", err, out)
	}

	// 9. Codex 2401b4c #1: Manual SSH rule whose comment mentions 'sator-smart-dns' OR even literally equals 'sator-smart-dns'
	//    MUST NEVER be deleted during A -> B IP rotation (tested in BOTH inactive and active UFW states!).
	for _, sshComment := range []string{"admin ssh for sator-smart-dns", "sator-smart-dns"} {
		for _, startActive := range []bool{false, true} {
			setUFW(startActive,
				[2]string{
					"ufw allow from 198.51.100.10 to any port 22 proto tcp comment '" + sshComment + "'",
					"22/tcp ALLOW IN 198.51.100.10 # " + sshComment,
				},
				[2]string{"ufw allow from 91.1.1.1 to any port 53 proto udp comment 'sator-smart-dns'", "53/udp ALLOW IN 91.1.1.1 # sator-smart-dns"},
				[2]string{"ufw allow from 91.1.1.1 to any port 53 proto tcp comment 'sator-smart-dns'", "53/tcp ALLOW IN 91.1.1.1 # sator-smart-dns"},
				[2]string{"ufw allow from 91.1.1.1 to any port 80 proto tcp comment 'sator-smart-dns'", "80/tcp ALLOW IN 91.1.1.1 # sator-smart-dns"},
				[2]string{"ufw allow from 91.1.1.1 to any port 443 proto tcp comment 'sator-smart-dns'", "443/tcp ALLOW IN 91.1.1.1 # sator-smart-dns"},
			)
			out, err = runFW([]string{
				"SSHD_BIN=" + filepath.Join(binDir, "sshd"),
				"MOCK_SSHD_PORT=22",
				"MOCK_SS_ESTAB=ESTAB 0 0 203.0.113.10:22 198.51.100.10:51234 users:((\"sshd-session\",pid=77,fd=4))\n",
			}, "95.165.12.44")
			if err != nil {
				t.Fatalf("expected A->B rotation (startActive=%v, comment=%q) to succeed, got err=%v\n%s", startActive, sshComment, err, out)
			}
			finalRulesBytes, _ = os.ReadFile(ufwRules)
			finalRulesStr := string(finalRulesBytes)
			if !strings.Contains(finalRulesStr, "22/tcp ALLOW IN 198.51.100.10 # "+sshComment) {
				t.Fatalf("manual SSH rule with comment=%q was deleted (startActive=%v)!\nrules:\n%s", sshComment, startActive, finalRulesStr)
			}
			if strings.Contains(finalRulesStr, "91.1.1.1") || strings.Contains(finalRulesStr, "22/tcp ALLOW IN Anywhere") {
				t.Fatalf("unexpected stale A or widened SSH rule (startActive=%v, comment=%q):\n%s", startActive, sshComment, finalRulesStr)
			}
		}
	}

	// 10. Codex 2401b4c #2: Error or malformed header reading 'ufw status' or 'ufw show added' aborts BEFORE adding or deleting any rule,
	//     and failure of 'ufw status numbered' is also never suppressed!
	setUFW(false, [2]string{
		"ufw allow from 198.51.100.10 to any port 22 proto tcp",
		"22/tcp ALLOW IN 198.51.100.10",
	})
	beforeBytes, _ := os.ReadFile(ufwRules)
	for _, failEnv := range []string{
		"MOCK_UFW_STATUS_FAIL=1",
		"MOCK_UFW_ADDED_FAIL=1",
		"MOCK_UFW_STATUS_BAD_HDR=1",
		"MOCK_UFW_ADDED_BAD_HDR=1",
	} {
		out, err = runFW([]string{
			"SSHD_BIN=" + filepath.Join(binDir, "sshd"),
			"MOCK_SSHD_PORT=22",
			failEnv,
		})
		afterBytes, _ := os.ReadFile(ufwRules)
		if err == nil || string(afterBytes) != string(beforeBytes) {
			t.Fatalf("expected clean abort with zero rule mutations on %s, got err=%v\nbefore=%q\nafter=%q\nout=%s",
				failEnv, err, string(beforeBytes), string(afterBytes), out)
		}
	}
	setUFW(true, [2]string{"ufw allow 22/tcp", "22/tcp ALLOW IN Anywhere"})
	out, err = runFW([]string{
		"SSHD_BIN=" + filepath.Join(binDir, "sshd"),
		"MOCK_SSHD_PORT=22",
		"MOCK_UFW_NUMBERED_FAIL=1",
	})
	if err == nil || !strings.Contains(out, "ufw status numbered") {
		t.Fatalf("expected failure of 'ufw status numbered' to abort cleanly, got err=%v out=%s", err, out)
	}

	// 11. Codex 2401b4c #3: Exact IPv6 SSH ALLOW vs DENY vs ambiguous interface rule carry action & family accurately!
	//     11a. Saved IPv6 ALLOW for 2001:db8::5 succeeds for client 2001:db8::5:
	setUFW(false, [2]string{
		"ufw allow from 2001:db8::5 to any port 22 proto tcp",
		"22/tcp (v6) ALLOW IN 2001:db8::5",
	})
	out, err = runFW([]string{
		"SSHD_BIN=" + filepath.Join(binDir, "sshd"),
		"MOCK_SSHD_PORT=22",
		"SSH_CONNECTION=",
		"MOCK_SS_ESTAB=ESTAB 0 0 [2001:db8::1]:22 [2001:0db8:0:0::5]:54321 users:((\"sshd-session\",pid=91,fd=4))\n",
	})
	if err != nil {
		t.Fatalf("expected saved IPv6 ALLOW for matching IPv6 SSH client to succeed, got err=%v\n%s", err, out)
	}
	//     11b. Saved IPv6 DENY for the EXACT same 2001:db8::5 MUST abort before enabling UFW!
	setUFW(false, [2]string{
		"ufw deny from 2001:db8::5 to any port 22 proto tcp",
		"22/tcp (v6) DENY IN 2001:db8::5",
	})
	out, err = runFW([]string{
		"SSHD_BIN=" + filepath.Join(binDir, "sshd"),
		"MOCK_SSHD_PORT=22",
		"SSH_CONNECTION=",
		"MOCK_SS_ESTAB=ESTAB 0 0 [2001:db8::1]:22 [2001:db8::5]:54321 users:((\"sshd-session\",pid=91,fd=4))\n",
	})
	enBytes, _ = os.ReadFile(ufwEnabled)
	if err == nil || string(enBytes) != "0" {
		t.Fatalf("expected saved IPv6 DENY for current IPv6 SSH client to abort before enabling UFW, got err=%v enabled=%q out=%s", err, string(enBytes), out)
	}
	//     11c. Ambiguous interface-bound IPv6 SSH rule aborts before enabling UFW:
	setUFW(false, [2]string{
		"ufw allow in on eth0 from 2001:db8::5 to any port 22 proto tcp",
		"22/tcp (v6) on eth0 ALLOW IN 2001:db8::5",
	})
	out, err = runFW([]string{
		"SSHD_BIN=" + filepath.Join(binDir, "sshd"),
		"MOCK_SSHD_PORT=22",
		"MOCK_SS_ESTAB=ESTAB 0 0 [2001:db8::1]:22 [2001:db8::5]:54321 users:((\"sshd-session\",pid=91,fd=4))\n",
	})
	enBytes, _ = os.ReadFile(ufwEnabled)
	if err == nil || string(enBytes) != "0" {
		t.Fatalf("expected ambiguous interface-bound IPv6 SSH rule to abort before enabling UFW, got err=%v enabled=%q out=%s", err, string(enBytes), out)
	}

	// 12. Codex 2401b4c #4 + e4ec7b5: UFW 0.36.2 prints singular 'Port:' for single-port profiles
	//     and plural 'Ports:' for comma-separated or multi-line ('|') profiles:
	//     * OpenSSH alone (Port: 22/tcp)               -> succeeds!
	//     * CustomNodeExporter (Port: 9100/tcp)        -> succeeds!
	//     * CustomSingleHTTPS (Port: 443/tcp)          -> aborts as conflict!
	//     * CustomEdgeGateway (Ports: 80,443/tcp)      -> aborts as conflict!
	//     * CustomSplitWeb (Ports: 80/tcp + 443/tcp)   -> aborts as conflict!
	//     * MysteryUnregisteredApp (app info fails)    -> aborts fail-closed!
	customAppsEnv := "MOCK_UFW_APPS=CustomEdgeGateway=80,443/tcp\nCustomSingleHTTPS=443/tcp\nCustomSplitWeb=80/tcp|443/tcp\nCustomNodeExporter=9100/tcp"

	setUFW(false,
		[2]string{"ufw allow OpenSSH", "OpenSSH ALLOW IN Anywhere"},
	)
	out, err = runFW([]string{"SSHD_BIN=" + filepath.Join(binDir, "sshd"), "MOCK_SSHD_PORT=22", customAppsEnv})
	if err != nil {
		t.Fatalf("expected single-port OpenSSH profile ('Port: 22/tcp') to succeed, got err=%v\n%s", err, out)
	}

	setUFW(false,
		[2]string{"ufw allow OpenSSH", "OpenSSH ALLOW IN Anywhere"},
		[2]string{"ufw allow CustomNodeExporter", "CustomNodeExporter ALLOW IN Anywhere"},
	)
	out, err = runFW([]string{"SSHD_BIN=" + filepath.Join(binDir, "sshd"), "MOCK_SSHD_PORT=22", customAppsEnv})
	if err != nil {
		t.Fatalf("expected single-port custom UFW profile on 9100/tcp ('Port:') to succeed, got err=%v\n%s", err, out)
	}

	setUFW(false,
		[2]string{"ufw allow OpenSSH", "OpenSSH ALLOW IN Anywhere"},
		[2]string{"ufw allow CustomSingleHTTPS", "CustomSingleHTTPS ALLOW IN Anywhere"},
	)
	out, err = runFW([]string{"SSHD_BIN=" + filepath.Join(binDir, "sshd"), "MOCK_SSHD_PORT=22", customAppsEnv})
	if err == nil || strings.Contains(out, "Firewall updated") {
		t.Fatalf("expected single-port custom UFW profile on 443/tcp ('Port:') to abort as conflict, got err=%v out=%s", err, out)
	}

	setUFW(false,
		[2]string{"ufw allow OpenSSH", "OpenSSH ALLOW IN Anywhere"},
		[2]string{"ufw allow CustomEdgeGateway", "CustomEdgeGateway ALLOW IN Anywhere"},
	)
	out, err = runFW([]string{"SSHD_BIN=" + filepath.Join(binDir, "sshd"), "MOCK_SSHD_PORT=22", customAppsEnv})
	if err == nil || strings.Contains(out, "Firewall updated") {
		t.Fatalf("expected multi-port custom UFW profile on 80,443/tcp ('Ports:') to abort as conflict, got err=%v out=%s", err, out)
	}

	setUFW(false,
		[2]string{"ufw allow OpenSSH", "OpenSSH ALLOW IN Anywhere"},
		[2]string{"ufw allow CustomSplitWeb", "CustomSplitWeb ALLOW IN Anywhere"},
	)
	out, err = runFW([]string{"SSHD_BIN=" + filepath.Join(binDir, "sshd"), "MOCK_SSHD_PORT=22", customAppsEnv})
	if err == nil || strings.Contains(out, "Firewall updated") {
		t.Fatalf("expected multi-line custom UFW profile on 80/tcp|443/tcp ('Ports:') to abort as conflict, got err=%v out=%s", err, out)
	}

	setUFW(false,
		[2]string{"ufw allow OpenSSH", "OpenSSH ALLOW IN Anywhere"},
		[2]string{"ufw allow MysteryUnregisteredApp", "MysteryUnregisteredApp ALLOW IN Anywhere"},
	)
	out, err = runFW([]string{"SSHD_BIN=" + filepath.Join(binDir, "sshd"), "MOCK_SSHD_PORT=22", customAppsEnv})
	if err == nil || !strings.Contains(out, "ufw app info") {
		t.Fatalf("expected unknown UFW profile to fail-closed when 'ufw app info' fails, got err=%v out=%s", err, out)
	}

	// 13. Debian 12 / Ubuntu 22.04 mawk compatibility:
	//     * No awk regex may use interval quantifiers ({m,n}), which older mawk (1.3.4-20200120) rejects.
	//     * If default awk fails the compatibility probe, setup-firewall.sh falls back to gawk;
	//       if neither works (and apt-get is unavailable), it aborts fail-closed before touching UFW.
	rawScriptBytes, readErr := os.ReadFile(scriptPath)
	if readErr != nil {
		t.Fatalf("read generated setup-firewall.sh: %v", readErr)
	}
	braceQuant := regexp.MustCompile(`\{[0-9]+,[0-9]*\}`)
	for idx, line := range strings.Split(string(rawScriptBytes), "\n") {
		if strings.Contains(line, "=~") {
			continue // Bash ERE supports {m,n} natively
		}
		if braceQuant.MatchString(line) {
			t.Fatalf("generated setup-firewall.sh line %d contains awk-incompatible interval quantifier {m,n}: %s", idx+1, line)
		}
	}

	realAwk, err := exec.LookPath("awk")
	if err != nil {
		t.Fatalf("locate system awk: %v", err)
	}
	awkFallbackDir := filepath.Join(dir, "awk-fallback-bin")
	if err := os.MkdirAll(awkFallbackDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// Stub awk rejects POSIX character classes / hex escapes (simulates an incompatible awk binary),
	// while still allowing unrelated simple awk calls inside the test's mock ufw helper.
	stubBadAwk := "#!/bin/sh\ncase \"$*\" in\n  *\"[[:space:]]\"*|*\"\\x27\"*) exit 1 ;;\nesac\nexec " + realAwk + " \"$@\"\n"
	if err := os.WriteFile(filepath.Join(awkFallbackDir, "awk"), []byte(stubBadAwk), 0o755); err != nil {
		t.Fatal(err)
	}
	// Stub gawk delegates to the real system awk.
	if err := os.WriteFile(filepath.Join(awkFallbackDir, "gawk"), []byte("#!/bin/sh\nexec "+realAwk+" \"$@\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	setUFW(true,
		[2]string{"ufw allow 22/tcp", "22/tcp ALLOW IN Anywhere"},
		[2]string{"ufw allow from 91.1.1.1 to any port 443 proto tcp comment 'sator-smart-dns'", "443/tcp ALLOW IN 91.1.1.1 # sator-smart-dns"},
	)
	out, err = runFW([]string{
		"PATH=" + awkFallbackDir + ":" + binDir + ":/usr/bin:/bin",
		"SSHD_BIN=" + filepath.Join(binDir, "sshd"),
		"MOCK_SSHD_PORT=22",
	}, "95.165.12.44")
	if err != nil {
		t.Fatalf("expected fallback from incompatible awk to gawk to succeed on IP rotation, got err=%v\n%s", err, out)
	}

	// Without gawk and without apt-get, incompatible awk must abort fail-closed before touching UFW.
	awkFailOnlyDir := filepath.Join(dir, "awk-fail-only-bin")
	if err := os.MkdirAll(awkFailOnlyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(awkFailOnlyDir, "awk"), []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(awkFailOnlyDir, "gawk"), []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(awkFailOnlyDir, "apt-get"), []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	setUFW(false, [2]string{"ufw allow 22/tcp", "22/tcp ALLOW IN Anywhere"})
	out, err = runFW([]string{
		"PATH=" + awkFailOnlyDir + ":" + binDir + ":/usr/bin:/bin",
		"SSHD_BIN=" + filepath.Join(binDir, "sshd"),
		"MOCK_SSHD_PORT=22",
	})
	enBytes, _ = os.ReadFile(ufwEnabled)
	if err == nil || string(enBytes) != "0" || !strings.Contains(out, "install gawk") {
		t.Fatalf("expected incompatible awk without gawk to abort fail-closed before enabling UFW, got err=%v enabled=%q out=%s", err, string(enBytes), out)
	}
}
