package app

import (
	"archive/zip"
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"
)

//go:embed vps_domains.json
var vpsDomainsRaw []byte

// VPSDomainGroup is one curated group of AI or productivity domains for the
// personal Smart DNS / SNI-proxy VPS deployment kit.
type VPSDomainGroup struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Default bool     `json:"default"`
	Domains []string `json:"domains"`
}

// VPSKitOptions configures local generation of a self-hosted Smart DNS + SNI-proxy kit.
type VPSKitOptions struct {
	VPSIP    string   // public IPv4 of the user's VPS
	ClientIP string   // user's home IPv4 or IPv4/CIDR allowed through the VPS firewall
	Groups   []string // selected VPSDomainGroup IDs
	Lang     string   // "ru" or "en"
}

var parsedVPSGroups []VPSDomainGroup

func init() {
	if err := json.Unmarshal(vpsDomainsRaw, &parsedVPSGroups); err != nil {
		panic("invalid embedded vps_domains.json: " + err.Error())
	}
}

// VPSDomainGroups returns a defensive copy of the curated domain catalog.
func VPSDomainGroups() []VPSDomainGroup {
	out := make([]VPSDomainGroup, len(parsedVPSGroups))
	for i, g := range parsedVPSGroups {
		out[i] = VPSDomainGroup{
			ID:      g.ID,
			Name:    g.Name,
			Default: g.Default,
			Domains: append([]string(nil), g.Domains...),
		}
	}
	return out
}

func isPublicIPv4(addr netip.Addr) bool {
	if !addr.IsValid() || !addr.Is4() {
		return false
	}
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
		return false
	}
	b := addr.As4()
	if b[0] == 0 || b[0] >= 240 {
		return false
	}
	if b[0] == 100 && b[1] >= 64 && b[1] <= 127 { // CGNAT 100.64.0.0/10
		return false
	}
	return true
}

func validateVPSIPv4(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	addr, err := netip.ParseAddr(s)
	if err != nil || !isPublicIPv4(addr) {
		return "", errors.New("укажите корректный внешний публичный IPv4-адрес вашего VPS (например, 203.0.113.10)")
	}
	return addr.String(), nil
}

func validateClientIPOrCIDR(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("укажите ваш домашний IPv4 (или подсеть /24) для файрвола VPS: открытый прокси запрещён")
	}
	if strings.Contains(s, "/") {
		pfx, err := netip.ParsePrefix(s)
		if err != nil || pfx.Bits() < 16 || !isPublicIPv4(pfx.Masked().Addr()) {
			return "", errors.New("некорректная подсеть домашнего IP: нужен внешний публичный IPv4 и маска от /16 до /32")
		}
		if pfx.Bits() == 32 {
			return pfx.Addr().String(), nil
		}
		return pfx.Masked().String(), nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil || !isPublicIPv4(addr) {
		return "", errors.New("укажите корректный внешний домашний IPv4-адрес (не локальный адрес роутера)")
	}
	return addr.String(), nil
}

func resolveSelectedDomains(groupIDs []string) ([]string, []string, error) {
	if len(groupIDs) == 0 {
		return nil, nil, errors.New("выберите хотя бы одну группу доменов")
	}
	byID := make(map[string]VPSDomainGroup, len(parsedVPSGroups))
	for _, g := range parsedVPSGroups {
		byID[g.ID] = g
	}
	seenGroup := map[string]bool{}
	seenDom := map[string]bool{}
	var groupNames []string
	var domains []string
	for _, rawID := range groupIDs {
		id := strings.ToLower(strings.TrimSpace(rawID))
		if seenGroup[id] {
			continue
		}
		g, ok := byID[id]
		if !ok {
			return nil, nil, fmt.Errorf("неизвестная группа доменов: %s", id)
		}
		seenGroup[id] = true
		groupNames = append(groupNames, g.Name)
		for _, d := range g.Domains {
			d = strings.ToLower(strings.TrimSpace(d))
			if d != "" && !seenDom[d] {
				seenDom[d] = true
				domains = append(domains, d)
			}
		}
	}
	if len(domains) == 0 {
		return nil, nil, errors.New("выберите хотя бы одну группу доменов")
	}
	return domains, groupNames, nil
}

func renderSNIProxyConf(domains []string) string {
	var b strings.Builder
	b.WriteString("# Generated locally by SATOR Gate (strict domain allowlist, no open proxy).\n")
	b.WriteString("user nobody\n\n")
	b.WriteString("pidfile /tmp/sniproxy.pid\n\n")
	b.WriteString("resolver {\n")
	b.WriteString("    nameserver 1.1.1.1\n")
	b.WriteString("    nameserver 8.8.8.8\n")
	b.WriteString("    mode ipv4_only\n")
	b.WriteString("}\n\n")
	b.WriteString("listen 0.0.0.0:80 {\n")
	b.WriteString("    proto http\n")
	b.WriteString("    table ai_hosts\n")
	b.WriteString("}\n\n")
	b.WriteString("listen 0.0.0.0:443 {\n")
	b.WriteString("    proto tls\n")
	b.WriteString("    table ai_hosts\n")
	b.WriteString("}\n\n")
	b.WriteString("table ai_hosts {\n")
	for _, d := range domains {
		escaped := regexp.QuoteMeta(d)
		fmt.Fprintf(&b, "    (^|\\.)%s$ *\n", escaped)
	}
	b.WriteString("}\n")
	return b.String()
}

func renderDNSMasqConf(vpsIP string, domains []string) string {
	var b strings.Builder
	b.WriteString("# Generated locally by SATOR Gate.\n")
	b.WriteString("# IMPORTANT: port 53 must be locked down to your IP by setup-firewall.sh.\n")
	b.WriteString("port=53\n")
	b.WriteString("bind-interfaces\n")
	b.WriteString("except-interface=lo\n")
	b.WriteString("no-resolv\n")
	b.WriteString("no-hosts\n")
	b.WriteString("domain-needed\n")
	b.WriteString("bogus-priv\n")
	b.WriteString("cache-size=2048\n")
	b.WriteString("server=1.1.1.1\n")
	b.WriteString("server=9.9.9.9\n\n")
	b.WriteString("# Selected AI & service domains routed to your VPS SNI-proxy.\n")
	b.WriteString("# local=/domain/ keeps AAAA and HTTPS (SVCB type 65) queries local (NODATA) so IPv6 never bypasses sniproxy:\n")
	for _, d := range domains {
		fmt.Fprintf(&b, "local=/%s/\naddress=/%s/%s\n", d, d, vpsIP)
	}
	return b.String()
}

func renderDockerCompose() string {
	// network_mode: host ensures host firewall rules (UFW/iptables INPUT) are NEVER bypassed by Docker DNAT.
	return `# Generated locally by SATOR Gate.
# network_mode: host is intentional so UFW firewall rules protect ports 53, 80 and 443 without Docker bypass.
services:
  sniproxy:
    build:
      context: .
      dockerfile: Dockerfile.sniproxy
    container_name: sator-sniproxy
    network_mode: host
    restart: unless-stopped
    volumes:
      - ./sniproxy.conf:/etc/sniproxy/sniproxy.conf:ro

  dnsmasq:
    build:
      context: .
      dockerfile: Dockerfile.dnsmasq
    container_name: sator-dnsmasq
    network_mode: host
    restart: unless-stopped
    cap_add:
      - NET_BIND_SERVICE
    volumes:
      - ./dnsmasq.conf:/etc/dnsmasq.conf:ro
`
}

func renderDockerfileSNIProxy() string {
	return `FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends sniproxy ca-certificates \
    && rm -rf /var/lib/apt/lists/*
ENTRYPOINT ["sniproxy", "-f", "-c", "/etc/sniproxy/sniproxy.conf"]
`
}

func renderDockerfileDNSMasq() string {
	return `FROM alpine:3.20
RUN apk add --no-cache dnsmasq
ENTRYPOINT ["dnsmasq", "--no-daemon", "--conf-file=/etc/dnsmasq.conf"]
`
}

func renderFirewallScript(clientIP string) string {
	return fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail

# SATOR Gate VPS Firewall Lock (UFW)
# Restricts DNS (53) and SNI-proxy (80, 443) strictly to your IP address.
# Usage:
#   sudo bash setup-firewall.sh                     # uses initial IP %s
#   sudo bash setup-firewall.sh 1.2.3.4             # updates allowed IP after home IP rotation
#   sudo bash setup-firewall.sh --force             # proceeds past extra-port warning (never overrides wide 53/80/443 rules)
#   sudo bash setup-firewall.sh 1.2.3.4 --force

DEFAULT_ALLOWED_IP="%s"
ALLOWED_IP=""
FORCE=0

for arg in "$@"; do
  case "$arg" in
    --force)
      FORCE=1
      ;;
    -h|--help)
      echo "Usage: sudo bash setup-firewall.sh [HOME_IPV4_OR_CIDR] [--force]"
      exit 0
      ;;
    -*)
      echo "Error: unknown option: $arg" >&2
      exit 1
      ;;
    *)
      if [[ -n "$ALLOWED_IP" ]]; then
        echo "Error: unexpected extra argument: $arg" >&2
        exit 1
      fi
      ALLOWED_IP="$arg"
      ;;
  esac
done

ALLOWED_IP="${ALLOWED_IP:-$DEFAULT_ALLOWED_IP}"

if ! [[ "$ALLOWED_IP" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}(/(1[6-9]|2[0-9]|3[0-2]))?$ ]]; then
  echo "Error: invalid IPv4 or CIDR: $ALLOWED_IP" >&2
  exit 1
fi

BASE_IP="${ALLOWED_IP%%%%/*}"
IFS='.' read -r O1 O2 O3 O4 <<< "$BASE_IP"
for oct in "$O1" "$O2" "$O3" "$O4"; do
  if (( 10#$oct > 255 )); then
    echo "Error: IPv4 octet out of range (0..255): $ALLOWED_IP" >&2
    exit 1
  fi
done
if (( 10#$O1 == 0 || 10#$O1 == 10 || 10#$O1 == 127 || 10#$O1 >= 224 )) \
  || (( 10#$O1 == 169 && 10#$O2 == 254 )) \
  || (( 10#$O1 == 192 && 10#$O2 == 168 )) \
  || (( 10#$O1 == 172 && 10#$O2 >= 16 && 10#$O2 <= 31 )) \
  || (( 10#$O1 == 100 && 10#$O2 >= 64 && 10#$O2 <= 127 )); then
  echo "Error: ALLOWED_IP must be a public IPv4 address (not private/LAN/loopback): $ALLOWED_IP" >&2
  exit 1
fi

# Canonicalize ALLOWED_IP the exact same way UFW does (/32 -> bare IPv4; /16..31 -> masked network CIDR).
if [[ "$ALLOWED_IP" == */* ]]; then
  PFX_LEN="${ALLOWED_IP#*/}"
  if (( 10#$PFX_LEN == 32 )); then
    ALLOWED_IP="$BASE_IP"
  else
    RAW_INT=$(( ( (10#$O1 << 24) | (10#$O2 << 16) | (10#$O3 << 8) | 10#$O4 ) & 0xFFFFFFFF ))
    NET_MASK=$(( (0xFFFFFFFF << (32 - 10#$PFX_LEN)) & 0xFFFFFFFF ))
    NET_INT=$(( RAW_INT & NET_MASK ))
    ALLOWED_IP="$(( (NET_INT >> 24) & 255 )).$(( (NET_INT >> 16) & 255 )).$(( (NET_INT >> 8) & 255 )).$(( NET_INT & 255 ))/${PFX_LEN}"
  fi
fi

if [[ "${SATOR_SKIP_ROOT_CHECK:-0}" != "1" ]] && (( EUID != 0 )); then
  echo "Error: setup-firewall.sh must be run as root (for example: sudo bash setup-firewall.sh $ALLOWED_IP)." >&2
  exit 1
fi

# Ensure awk supports POSIX character classes ([[:space:]]) and hex escapes (\x27) used below.
awk_is_compatible() {
  local bin="$1"
  command -v "$bin" >/dev/null 2>&1 || return 1
  printf "  comment 'sator-smart-dns'\n" | "$bin" '/^[[:space:]]+comment[[:space:]]+\x27sator-smart-dns\x27$/ { ok = 1 } END { exit (ok ? 0 : 1) }' >/dev/null 2>&1
}

AWK_BIN="awk"
if ! awk_is_compatible "$AWK_BIN"; then
  if awk_is_compatible gawk; then
    AWK_BIN="gawk"
  elif command -v apt-get >/dev/null 2>&1; then
    echo "Installing gawk for compatible firewall rule parsing..."
    (apt-get update && apt-get install -y gawk) || true
    AWK_BIN="gawk"
  fi
  if ! awk_is_compatible "$AWK_BIN"; then
    echo "Error: installed awk does not support required POSIX regex features; install gawk and re-run." >&2
    exit 1
  fi
fi
awk() { command "$AWK_BIN" "$@"; }

# 1. Require working 'ss' BEFORE any UFW changes so we never blind-lock ports or miss SSH sockets.
if ! command -v ss >/dev/null 2>&1; then
  echo "Error: 'ss' (iproute2) is required to inspect listening ports before enabling UFW." >&2
  exit 1
fi
if ! TCP_LISTEN="$(LC_ALL=C ss -H -ltnp 2>&1)"; then
  if ! TCP_LISTEN_RAW="$(LC_ALL=C ss -ltnp 2>&1)"; then
    echo "Error: failed to inspect TCP listening sockets with 'ss':" >&2
    echo "$TCP_LISTEN_RAW" >&2
    exit 1
  fi
  TCP_LISTEN="$(tail -n +2 <<< "$TCP_LISTEN_RAW")"
fi
if ! UDP_LISTEN="$(LC_ALL=C ss -H -lunp 2>&1)"; then
  if ! UDP_LISTEN_RAW="$(LC_ALL=C ss -lunp 2>&1)"; then
    echo "Error: failed to inspect UDP listening sockets with 'ss':" >&2
    echo "$UDP_LISTEN_RAW" >&2
    exit 1
  fi
  UDP_LISTEN="$(tail -n +2 <<< "$UDP_LISTEN_RAW")"
fi
TCP_ESTAB="$(LC_ALL=C ss -H -tnp 2>/dev/null || true)"

# 2. Detect active SSH TCP port(s) from sshd -T (ListenAddress + Port), systemd ssh.socket,
#    live sshd listening/established sockets, and SSH_CONNECTION before touching firewall rules.
declare -a SSH_PORTS=()
add_ssh_port() {
  local p="${1:-}"
  if [[ "$p" =~ ^[0-9]+$ ]] && (( 10#$p >= 1 && 10#$p <= 65535 )); then
    local existing
    if (( ${#SSH_PORTS[@]} > 0 )); then
      for existing in "${SSH_PORTS[@]}"; do
        if [[ "$existing" == "$p" ]]; then
          return 0
        fi
      done
    fi
    SSH_PORTS+=("$p")
  fi
}

if [[ -n "${SSH_PORT:-}" ]]; then
  if ! [[ "$SSH_PORT" =~ ^[0-9]+$ ]] || (( 10#$SSH_PORT < 1 || 10#$SSH_PORT > 65535 )); then
    echo "Error: invalid explicit SSH_PORT: $SSH_PORT (expected 1..65535)" >&2
    exit 1
  fi
  add_ssh_port "$SSH_PORT"
fi

if [[ -z "${SSHD_BIN+x}" ]]; then
  SSHD_BIN="$(command -v sshd 2>/dev/null || true)"
  if [[ -z "$SSHD_BIN" && -x /usr/sbin/sshd ]]; then
    SSHD_BIN="/usr/sbin/sshd"
  fi
fi
if [[ -n "${SSHD_BIN:-}" && -x "$SSHD_BIN" ]]; then
  SSHD_T_OUT="$("$SSHD_BIN" -T 2>/dev/null || true)"
  LISTEN_FOUND=0
  while IFS= read -r p; do
    if [[ -n "$p" ]]; then
      add_ssh_port "$p"
      LISTEN_FOUND=1
    fi
  done < <(awk '
    /^listenaddress / {
      addr = $2
      if (addr ~ /:[0-9]+$/) {
        sub(/^.*:/, "", addr)
        if (addr + 0 > 0) print addr
      }
    }
  ' <<< "$SSHD_T_OUT")
  if (( LISTEN_FOUND == 0 )); then
    while IFS= read -r p; do
      add_ssh_port "$p"
    done < <(awk '/^port / { print $2 }' <<< "$SSHD_T_OUT")
  fi
fi

if command -v systemctl >/dev/null 2>&1; then
  for unit in ssh.socket sshd.socket; do
    if systemctl is-active --quiet "$unit" 2>/dev/null; then
      while IFS= read -r p; do
        add_ssh_port "$p"
      done < <(systemctl show "$unit" -p Listen --value 2>/dev/null | awk '{
        for (i = 1; i <= NF; i++) {
          if ($i ~ /:[0-9]+$/) {
            tok = $i
            sub(/^.*:/, "", tok)
            print tok
          }
        }
      }' || true)
    fi
  done
fi

while IFS= read -r p; do
  add_ssh_port "$p"
done < <(awk '/"sshd(-session)?"/ { ep = $4; sub(/^.*:/, "", ep); print ep }' <<< "$TCP_LISTEN")

while IFS= read -r p; do
  add_ssh_port "$p"
done < <(awk '$1 == "ESTAB" && /"sshd(-session)?"/ { ep = $4; sub(/^.*:/, "", ep); print ep }' <<< "$TCP_ESTAB")

if [[ -n "${SSH_CONNECTION:-}" ]]; then
  SESSION_PORT="$(awk '{ print $4 }' <<< "$SSH_CONNECTION")"
  add_ssh_port "$SESSION_PORT"
fi

if (( ${#SSH_PORTS[@]} == 0 )); then
  echo "Error: could not detect active SSH port from 'sshd -T', ssh.socket, 'ss', or SSH_CONNECTION." >&2
  echo "Refusing to enable UFW default-deny to avoid locking you out. Re-run with SSH_PORT=<port>." >&2
  exit 1
fi

is_ssh_port() {
  local needle="$1"
  local p
  for p in "${SSH_PORTS[@]}"; do
    if [[ "$p" == "$needle" ]]; then
      return 0
    fi
  done
  return 1
}

# Detect current SSH client IP(s) from explicit SSH_CLIENT_IP, SSH_CONNECTION, or live ESTAB sockets on SSH ports.
declare -a SSH_CLIENT_IPS=()
add_ssh_client_ip() {
  local raw="${1:-}"
  raw="${raw#[}"
  raw="${raw%%]}"
  raw="${raw%%%%\\%%*}"
  if [[ "$raw" =~ ^::[Ff][Ff][Ff][Ff]:([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)$ ]]; then
    raw="${BASH_REMATCH[1]}"
  fi
  if [[ -z "$raw" || "$raw" == "0.0.0.0" || "$raw" == "::" || "$raw" == "::1" || "$raw" =~ ^127\. ]]; then
    return 0
  fi
  local existing
  if (( ${#SSH_CLIENT_IPS[@]} > 0 )); then
    for existing in "${SSH_CLIENT_IPS[@]}"; do
      if [[ "$existing" == "$raw" ]]; then
        return 0
      fi
    done
  fi
  SSH_CLIENT_IPS+=("$raw")
}

if [[ -n "${SSH_CLIENT_IP:-}" ]]; then
  add_ssh_client_ip "$SSH_CLIENT_IP"
fi
if [[ -n "${SSH_CONNECTION:-}" ]]; then
  add_ssh_client_ip "$(awk '{ print $1 }' <<< "$SSH_CONNECTION")"
fi
while IFS= read -r line; do
  [[ -z "$line" ]] && continue
  state_col="$(awk '{ print $1 }' <<< "$line")"
  [[ "$state_col" != "ESTAB" ]] && continue
  local_ep="$(awk '{ print $4 }' <<< "$line")"
  peer_ep="$(awk '{ print $5 }' <<< "$line")"
  [[ -z "$local_ep" || -z "$peer_ep" ]] && continue
  lport="${local_ep##*:}"
  if [[ "$line" =~ \"sshd(-session)?\" ]] || is_ssh_port "$lport"; then
    peer_host="${peer_ep%%:*}"
    add_ssh_client_ip "$peer_host"
  fi
done <<< "$TCP_ESTAB"

# 3. Pre-flight check on listening sockets (external 53, 80, 443 conflicts and other services that UFW would close).
#    Distinguish running SATOR containers strictly by container PID so a host-installed dnsmasq/sniproxy is never mistaken for ours.
SNIPROXY_RUNNING=0
SNIPROXY_PID=""
DNSMASQ_RUNNING=0
DNSMASQ_PID=""
if command -v docker >/dev/null 2>&1; then
  DOCKER_NAMES="$(docker ps --format '{{.Names}}' 2>/dev/null || true)"
  if grep -qx 'sator-sniproxy' <<< "$DOCKER_NAMES"; then
    SNIPROXY_RUNNING=1
    SNIPROXY_PID="$(docker inspect -f '{{.State.Pid}}' sator-sniproxy 2>/dev/null | tr -d '[:space:]' || true)"
  fi
  if grep -qx 'sator-dnsmasq' <<< "$DOCKER_NAMES"; then
    DNSMASQ_RUNNING=1
    DNSMASQ_PID="$(docker inspect -f '{{.State.Pid}}' sator-dnsmasq 2>/dev/null | tr -d '[:space:]' || true)"
  fi
fi

is_sator_container_listener() {
  local sock_line="$1"
  local running="$2"
  local cpid="$3"
  if (( running == 0 )); then
    return 1
  fi
  if ! [[ "$cpid" =~ ^[1-9][0-9]*$ ]]; then
    return 1
  fi
  local pids p ppid
  pids="$(grep -oE 'pid=[0-9]+' <<< "$sock_line" | cut -d= -f2 || true)"
  if [[ -z "$pids" ]]; then
    return 1
  fi
  for p in $pids; do
    if [[ "$p" == "$cpid" ]]; then
      return 0
    fi
    if [[ -r "/proc/$p/status" ]]; then
      ppid="$(awk '/^PPid:/ { print $2 }' "/proc/$p/status" 2>/dev/null || true)"
      if [[ "$ppid" == "$cpid" ]]; then
        return 0
      fi
    fi
  done
  return 1
}

CONFLICT_DNS=""
CONFLICT_WEB=""
OTHER_LISTEN=""

while IFS= read -r line; do
  [[ -z "$line" ]] && continue
  local_ep="$(awk '{ print $4 }' <<< "$line")"
  [[ -z "$local_ep" ]] && continue
  host_part="${local_ep%%:*}"
  port_part="${local_ep##*:}"
  if [[ "$host_part" =~ ^127\. ]] || [[ "$host_part" == "[::1]"* ]] || [[ "$host_part" == "::1"* ]] || [[ "$host_part" =~ ^\[?fe80: ]]; then
    continue
  fi
  if ! [[ "$port_part" =~ ^[0-9]+$ ]]; then
    continue
  fi
  if is_ssh_port "$port_part"; then
    continue
  fi
  if [[ "$port_part" == "53" ]]; then
    if ! is_sator_container_listener "$line" "$DNSMASQ_RUNNING" "$DNSMASQ_PID"; then
      CONFLICT_DNS+="  [tcp/53] ${line}"$'\n'
    fi
    continue
  fi
  if [[ "$port_part" == "80" || "$port_part" == "443" ]]; then
    if ! is_sator_container_listener "$line" "$SNIPROXY_RUNNING" "$SNIPROXY_PID"; then
      CONFLICT_WEB+="  [tcp/${port_part}] ${line}"$'\n'
    fi
    continue
  fi
  OTHER_LISTEN+="  [tcp/${port_part}] ${line}"$'\n'
done <<< "$TCP_LISTEN"

while IFS= read -r line; do
  [[ -z "$line" ]] && continue
  local_ep="$(awk '{ print $4 }' <<< "$line")"
  [[ -z "$local_ep" ]] && continue
  host_part="${local_ep%%:*}"
  port_part="${local_ep##*:}"
  if [[ "$host_part" =~ ^127\. ]] || [[ "$host_part" == "[::1]"* ]] || [[ "$host_part" == "::1"* ]] || [[ "$host_part" =~ ^\[?fe80: ]]; then
    continue
  fi
  if ! [[ "$port_part" =~ ^[0-9]+$ ]]; then
    continue
  fi
  if [[ "$port_part" == "68" || "$port_part" == "546" ]] || is_ssh_port "$port_part"; then
    continue
  fi
  if [[ "$port_part" == "53" ]]; then
    if ! is_sator_container_listener "$line" "$DNSMASQ_RUNNING" "$DNSMASQ_PID"; then
      CONFLICT_DNS+="  [udp/53] ${line}"$'\n'
    fi
    continue
  fi
  OTHER_LISTEN+="  [udp/${port_part}] ${line}"$'\n'
done <<< "$UDP_LISTEN"

if [[ -n "$CONFLICT_DNS" ]]; then
  echo "Error: external port 53 is already occupied by another DNS service (sator-dnsmasq needs external port 53):" >&2
  printf '%%s' "$CONFLICT_DNS" >&2
  echo "Note: Ubuntu's local stub on 127.0.0.53:53 is fine, only non-loopback port 53 listeners conflict." >&2
  exit 1
fi

if [[ -n "$CONFLICT_WEB" ]]; then
  echo "Error: TCP port 80 or 443 is already occupied by another service (sator-sniproxy needs ports 80 and 443):" >&2
  printf '%%s' "$CONFLICT_WEB" >&2
  echo "Stop or move that service to another port before deploying this Smart DNS kit." >&2
  exit 1
fi

if [[ -n "$OTHER_LISTEN" ]]; then
  echo "Warning: other external listening ports were detected on this VPS:" >&2
  printf '%%s' "$OTHER_LISTEN" >&2
  echo "Enabling UFW default-deny incoming will close ports not explicitly allowed in UFW (only SSH ${SSH_PORTS[*]}, 53, 80, 443 are managed by this script)." >&2
  if (( FORCE == 0 )); then
    echo "Allow needed ports in UFW first or re-run with --force if you want to proceed anyway." >&2
    exit 1
  fi
fi

if ! command -v ufw >/dev/null 2>&1; then
  echo "Installing ufw..."
  apt-get update && apt-get install -y ufw
fi

# Helpers to inspect both 'ufw status' (active firewall) and 'ufw show added' (works even when UFW is inactive).
# Resolve any UFW application profiles via 'ufw app info <profile>' so custom profile names are checked by their actual ports.
discover_ufw_profiles() {
  local status_txt="${1:-}"
  local added_txt="${2:-}"

  {
    awk '
      /(ALLOW|LIMIT|DENY|REJECT)/ && !/(ALLOW|LIMIT|DENY|REJECT)[[:space:]]+(OUT|FWD)/ {
        line = $0
        sub(/#.*$/, "", line)
        sub(/^\[ *[0-9]+\][[:space:]]*/, "", line)
        act_pos = 0
        p1 = index(line, "ALLOW");  if (p1 > 0 && (act_pos == 0 || p1 < act_pos)) act_pos = p1
        p2 = index(line, "LIMIT");  if (p2 > 0 && (act_pos == 0 || p2 < act_pos)) act_pos = p2
        p3 = index(line, "DENY");   if (p3 > 0 && (act_pos == 0 || p3 < act_pos)) act_pos = p3
        p4 = index(line, "REJECT"); if (p4 > 0 && (act_pos == 0 || p4 < act_pos)) act_pos = p4
        if (act_pos == 0) next
        t = substr(line, 1, act_pos - 1)
        gsub(/^[[:space:]]+|[[:space:]]+$/, "", t)
        sub(/[[:space:]]+\(v6\)$/, "", t)
        sub(/[[:space:]]+on[[:space:]]+[^[:space:]]+$/, "", t)
        sub(/[[:space:]]+(IN|FWD)$/, "", t)
        gsub(/^[[:space:]]+|[[:space:]]+$/, "", t)
        tl = tolower(t)
        if (tl == "" || tl == "anywhere" || tl == "any" || tl == "0.0.0.0/0" || tl == "::/0") next
        if (tl ~ /^[0-9,:]+(\/(tcp|udp))?$/) next
        print t
      }
    ' <<< "$status_txt"

    awk '
      function strip_added_comments(s,    out) {
        out = s
        sub(/#.*$/, "", out)
        gsub(/[[:space:]]+comment[[:space:]]+\x27[^\x27]*\x27/, "", out)
        gsub(/[[:space:]]+comment[[:space:]]+"[^"]*"/, "", out)
        gsub(/[[:space:]]+comment[[:space:]]+[^[:space:]]+/, "", out)
        return out
      }
      /^[[:space:]]*ufw[[:space:]]+/ {
        clean = strip_added_comments($0)
        lc = tolower(clean)
        if (lc !~ /^[[:space:]]*ufw[[:space:]]+(route[[:space:]]+)?(allow|limit|deny|reject)([[:space:]]|$)/) next
        if (lc ~ /^[[:space:]]*ufw[[:space:]]+(route[[:space:]]+)?(allow|limit|deny|reject)[[:space:]]+out([[:space:]]|$)/) next
        if (match(lc, /(^|[[:space:]])app[[:space:]]+/)) {
          after = substr(clean, RSTART + RLENGTH)
          gsub(/^[[:space:]]+/, "", after)
          if (substr(after, 1, 1) == "\x27") {
            sub(/^\x27/, "", after); sub(/\x27.*$/, "", after)
          } else if (substr(after, 1, 1) == "\"") {
            sub(/^"/, "", after); sub(/".*$/, "", after)
          } else {
            sub(/[[:space:]].*$/, "", after)
          }
          if (after != "") print after
          next
        }
        if (lc ~ /(^|[[:space:]])(from|to|port)([[:space:]]|$)/) next
        rest = clean
        sub(/^[[:space:]]*ufw[[:space:]]+/, "", rest)
        if (tolower(rest) ~ /^route[[:space:]]+/) sub(/^[Rr][Oo][Uu][Tt][Ee][[:space:]]+/, "", rest)
        sub(/^[A-Za-z]+[[:space:]]+/, "", rest)
        if (tolower(rest) ~ /^in([[:space:]]+|$)/) sub(/^[Ii][Nn]([[:space:]]+|$)/, "", rest)
        if (tolower(rest) ~ /^on([[:space:]]+|$)/) sub(/^[Oo][Nn][[:space:]]+[^[:space:]]+([[:space:]]+|$)/, "", rest)
        if (tolower(rest) ~ /^proto([[:space:]]+|$)/) sub(/^[Pp][Rr][Oo][Tt][Oo][[:space:]]+[^[:space:]]+([[:space:]]+|$)/, "", rest)
        gsub(/^[[:space:]]+|[[:space:]]+$/, "", rest)
        if (substr(rest, 1, 1) == "\x27" && substr(rest, length(rest), 1) == "\x27") {
          rest = substr(rest, 2, length(rest) - 2)
        } else if (substr(rest, 1, 1) == "\"" && substr(rest, length(rest), 1) == "\"") {
          rest = substr(rest, 2, length(rest) - 2)
        }
        rl = tolower(rest)
        if (rl == "" || rl == "anywhere" || rl == "any" || rl == "0.0.0.0/0" || rl == "::/0") next
        if (rl ~ /^[0-9,:]+(\/(tcp|udp))?$/) next
        print rest
      }
    ' <<< "$added_txt"
  } | awk '!seen[tolower($0)]++'
}

resolve_ufw_profiles() {
  local status_txt="${1:-}"
  local added_txt="${2:-}"
  local prof prof_info prof_ports out="" entry
  while IFS= read -r prof; do
    [[ -z "$prof" ]] && continue
    if ! prof_info="$(LC_ALL=C ufw app info "$prof" 2>&1)"; then
      echo "Error: failed to inspect UFW application profile '$prof' via 'ufw app info':" >&2
      echo "$prof_info" >&2
      echo "Refusing to modify firewall because profile port isolation could not be verified." >&2
      return 1
    fi
    prof_ports="$(awk '
      /^(Port|Ports):/ {
        in_p = 1
        sub(/^(Port|Ports):[[:space:]]*/, "")
        if (NF > 0) {
          for (i = 1; i <= NF; i++) printf "%%s ", tolower($i)
        }
        next
      }
      /^[^[:space:]]/ { in_p = 0; next }
      in_p && NF > 0 {
        gsub(/^[[:space:]]+|[[:space:]]+$/, "")
        for (i = 1; i <= NF; i++) printf "%%s ", tolower($i)
      }
    ' <<< "$prof_info" | sed 's/[[:space:]]*$//')"
    if [[ -z "$prof_ports" ]]; then
      echo "Error: 'ufw app info $prof' returned no port definitions; cannot verify firewall isolation safely." >&2
      return 1
    fi
    entry="$(tr '[:upper:]' '[:lower:]' <<< "$prof")=${prof_ports}"
    if [[ -z "$out" ]]; then
      out="$entry"
    else
      out="${out}|${entry}"
    fi
  done < <(discover_ufw_profiles "$status_txt" "$added_txt")
  printf '%%s' "$out"
}

# Any incoming ALLOW, LIMIT, DENY, or REJECT rule touching ports 53, 80, or 443 (single port, list, range, resolved UFW app profile, or all-ports)
# that either blocks traffic or opens access beyond exact owner_ip is flagged.
# When ignore_tag == 1 (pre-flight), ONLY exact SATOR-managed rules (exact comment 'sator-smart-dns' + incoming ALLOW + port in {53/udp, 53/tcp, 80/tcp, 443/tcp} + single IPv4/CIDR source) are ignored.
find_non_owner_kit_ufw_rules() {
  local status_txt="${1:-}"
  local added_txt="${2:-}"
  local ignore_tag="${3:-0}"
  local owner_ip="${4:-}"
  local prof_map="${5:-}"

  awk -v ignore_tag="$ignore_tag" -v owner_ip="$owner_ip" -v prof_map="$prof_map" '
    BEGIN {
      np = split(prof_map, plines, "|")
      for (i = 1; i <= np; i++) {
        eq = index(plines[i], "=")
        if (eq > 0) {
          p_map[substr(plines[i], 1, eq - 1)] = substr(plines[i], eq + 1)
        }
      }
    }
    function port_hits_kit(spec,    clean, n, arr, i, lo, hi, bounds) {
      clean = spec
      sub(/\/(tcp|udp)$/, "", clean)
      n = split(clean, arr, ",")
      for (i = 1; i <= n; i++) {
        if (arr[i] == "53" || arr[i] == "80" || arr[i] == "443") return 1
        if (arr[i] ~ /^[0-9]+:[0-9]+$/) {
          split(arr[i], bounds, ":")
          lo = bounds[1] + 0
          hi = bounds[2] + 0
          if ((53 >= lo && 53 <= hi) || (80 >= lo && 80 <= hi) || (443 >= lo && 443 <= hi)) return 1
        }
      }
      return 0
    }
    function profile_hits_kit(pname,    plc, specs, ns, arr, i) {
      plc = tolower(pname)
      if (!(plc in p_map)) return 1
      specs = p_map[plc]
      ns = split(specs, arr, /[[:space:]]+/)
      for (i = 1; i <= ns; i++) {
        if (port_hits_kit(arr[i])) return 1
      }
      return 0
    }
    function target_hits_kit(t,    tl, nt, toks, i) {
      tl = tolower(t)
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", tl)
      sub(/[[:space:]]+\(v6\)$/, "", tl)
      sub(/[[:space:]]+on[[:space:]]+[^[:space:]]+$/, "", tl)
      sub(/[[:space:]]+(in|fwd)$/, "", tl)
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", tl)
      if (tl == "anywhere" || tl == "any" || tl == "0.0.0.0/0" || tl == "::/0") return 1
      if (tl ~ /^[0-9,:]+(\/(tcp|udp))?$/) return port_hits_kit(tl)
      return profile_hits_kit(tl)
    }
    function is_exact_sator_status(raw_line,    cpos, comm, body, apos, tgt, rst) {
      cpos = index(raw_line, "#")
      if (cpos == 0) return 0
      comm = substr(raw_line, cpos + 1)
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", comm)
      if (comm != "sator-smart-dns") return 0
      body = substr(raw_line, 1, cpos - 1)
      sub(/^\[ *[0-9]+\][[:space:]]*/, "", body)
      if (body ~ /ALLOW[[:space:]]+OUT/) return 0
      apos = index(body, "ALLOW")
      if (apos == 0) return 0
      tgt = substr(body, 1, apos - 1)
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", tgt)
      if (tgt != "53/udp" && tgt != "53/tcp" && tgt != "80/tcp" && tgt != "443/tcp") return 0
      rst = substr(body, apos + 5)
      sub(/^[[:space:]]+IN[[:space:]]+/, " ", rst)
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", rst)
      if (rst !~ /^[0-9][0-9]?[0-9]?\.[0-9][0-9]?[0-9]?\.[0-9][0-9]?[0-9]?\.[0-9][0-9]?[0-9]?(\/[0-9][0-9]?)?$/) return 0
      return 1
    }
    /(ALLOW|LIMIT|DENY|REJECT)/ && !/(ALLOW|LIMIT|DENY|REJECT)[[:space:]]+OUT/ {
      raw = $0
      if (ignore_tag == "1" && is_exact_sator_status(raw)) next
      line = $0
      sub(/#.*$/, "", line)
      act = ""
      act_pos = 0
      act_len = 0
      p1 = index(line, "ALLOW");  if (p1 > 0 && (act_pos == 0 || p1 < act_pos)) { act_pos = p1; act_len = 5; act = "ALLOW" }
      p2 = index(line, "LIMIT");  if (p2 > 0 && (act_pos == 0 || p2 < act_pos)) { act_pos = p2; act_len = 5; act = "LIMIT" }
      p3 = index(line, "DENY");   if (p3 > 0 && (act_pos == 0 || p3 < act_pos)) { act_pos = p3; act_len = 4; act = "DENY" }
      p4 = index(line, "REJECT"); if (p4 > 0 && (act_pos == 0 || p4 < act_pos)) { act_pos = p4; act_len = 6; act = "REJECT" }
      if (act_pos == 0) next
      target = substr(line, 1, act_pos - 1)
      if (!target_hits_kit(target)) next
      rest = substr(line, act_pos + act_len)
      sub(/^[[:space:]]+(IN|FWD)[[:space:]]+/, " ", rest)
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", rest)
      if ((act == "ALLOW" || act == "LIMIT") && owner_ip != "" && rest == owner_ip && target !~ /\(v6\)/ && target !~ /(^|[[:space:]])on[[:space:]]+/) next
      print "  [status] " raw
    }
  ' <<< "$status_txt"

  awk -v ignore_tag="$ignore_tag" -v owner_ip="$owner_ip" -v prof_map="$prof_map" '
    BEGIN {
      np = split(prof_map, plines, "|")
      for (i = 1; i <= np; i++) {
        eq = index(plines[i], "=")
        if (eq > 0) {
          p_map[substr(plines[i], 1, eq - 1)] = substr(plines[i], eq + 1)
        }
      }
    }
    function extract_added_comment(s,    tmp, val) {
      tmp = s
      sub(/#.*$/, "", tmp)
      if (match(tmp, /[[:space:]]+comment[[:space:]]+\x27[^\x27]*\x27/)) {
        val = substr(tmp, RSTART, RLENGTH)
        sub(/^[[:space:]]+comment[[:space:]]+\x27/, "", val)
        sub(/\x27$/, "", val)
        return val
      }
      if (match(tmp, /[[:space:]]+comment[[:space:]]+"[^"]*"/)) {
        val = substr(tmp, RSTART, RLENGTH)
        sub(/^[[:space:]]+comment[[:space:]]+"/, "", val)
        sub(/"$/, "", val)
        return val
      }
      if (match(tmp, /[[:space:]]+comment[[:space:]]+[^[:space:]]+/)) {
        val = substr(tmp, RSTART, RLENGTH)
        sub(/^[[:space:]]+comment[[:space:]]+/, "", val)
        return val
      }
      return ""
    }
    function strip_added_comments(s,    out) {
      out = s
      sub(/#.*$/, "", out)
      gsub(/[[:space:]]+comment[[:space:]]+\x27[^\x27]*\x27/, "", out)
      gsub(/[[:space:]]+comment[[:space:]]+"[^"]*"/, "", out)
      gsub(/[[:space:]]+comment[[:space:]]+[^[:space:]]+/, "", out)
      return out
    }
    function is_exact_sator_added(raw_line,    comm, norm) {
      comm = extract_added_comment(raw_line)
      if (comm != "sator-smart-dns") return 0
      norm = tolower(strip_added_comments(raw_line))
      gsub(/[[:space:]]+/, " ", norm)
      gsub(/^ | $/, "", norm)
      if (norm ~ /^ufw allow from [0-9][0-9]?[0-9]?\.[0-9][0-9]?[0-9]?\.[0-9][0-9]?[0-9]?\.[0-9][0-9]?[0-9]?(\/[0-9][0-9]?)? to any port (53 proto (udp|tcp)|(80|443) proto tcp)$/) return 1
      return 0
    }
    function port_hits_kit(spec,    clean, n, arr, i, lo, hi, bounds) {
      clean = spec
      sub(/\/(tcp|udp)$/, "", clean)
      n = split(clean, arr, ",")
      for (i = 1; i <= n; i++) {
        if (arr[i] == "53" || arr[i] == "80" || arr[i] == "443") return 1
        if (arr[i] ~ /^[0-9]+:[0-9]+$/) {
          split(arr[i], bounds, ":")
          lo = bounds[1] + 0
          hi = bounds[2] + 0
          if ((53 >= lo && 53 <= hi) || (80 >= lo && 80 <= hi) || (443 >= lo && 443 <= hi)) return 1
        }
      }
      return 0
    }
    function profile_hits_kit(pname,    plc, specs, ns, arr, i) {
      plc = tolower(pname)
      if (!(plc in p_map)) return 1
      specs = p_map[plc]
      ns = split(specs, arr, /[[:space:]]+/)
      for (i = 1; i <= ns; i++) {
        if (port_hits_kit(arr[i])) return 1
      }
      return 0
    }
    /^[[:space:]]*ufw[[:space:]]+/ {
      raw = $0
      if (ignore_tag == "1" && is_exact_sator_added(raw)) next
      no_comm = strip_added_comments($0)
      line = tolower(no_comm)
      if (line !~ /ufw[[:space:]]+(route[[:space:]]+)?(allow|limit|deny|reject)([[:space:]]|$)/) next
      if (line ~ /ufw[[:space:]]+(allow|limit|deny|reject)[[:space:]]+out([[:space:]]|$)/) next
      is_deny = (line ~ /ufw[[:space:]]+(route[[:space:]]+)?(deny|reject)([[:space:]]|$)/)
      app_name = ""
      if (match(line, /(^|[[:space:]])app[[:space:]]+/)) {
        after = substr(no_comm, RSTART + RLENGTH)
        gsub(/^[[:space:]]+/, "", after)
        if (substr(after, 1, 1) == "\x27") {
          sub(/^\x27/, "", after); sub(/\x27.*$/, "", after)
        } else if (substr(after, 1, 1) == "\"") {
          sub(/^"/, "", after); sub(/".*$/, "", after)
        } else {
          sub(/[[:space:]].*$/, "", after)
        }
        app_name = tolower(after)
      }
      clean_line = line
      gsub(/["\x27]/, "", clean_line)
      n = split(clean_line, toks, /[[:space:]]+/)
      src_tok = "any"
      has_port_kw = 0
      has_app_kw = (app_name != "")
      has_from_or_to = 0
      has_in_on = (clean_line ~ /(allow|limit|deny|reject)[[:space:]]+in[[:space:]]+on[[:space:]]+/)
      matched = 0
      if (has_app_kw && profile_hits_kit(app_name)) matched = 1
      for (i = 1; i <= n; i++) {
        if (toks[i] == "from" && i < n) {
          src_tok = toks[i + 1]
          has_from_or_to = 1
        } else if (toks[i] == "to") {
          has_from_or_to = 1
        } else if (toks[i] == "port" && i < n) {
          has_port_kw = 1
          if (port_hits_kit(toks[i + 1])) matched = 1
        }
      }
      if (!has_port_kw && !has_app_kw && !has_from_or_to) {
        shorthand = no_comm
        sub(/^[[:space:]]*ufw[[:space:]]+/, "", shorthand)
        if (tolower(shorthand) ~ /^route[[:space:]]+/) sub(/^[Rr][Oo][Uu][Tt][Ee][[:space:]]+/, "", shorthand)
        sub(/^[A-Za-z]+[[:space:]]+/, "", shorthand)
        if (tolower(shorthand) ~ /^in([[:space:]]+|$)/) sub(/^[Ii][Nn]([[:space:]]+|$)/, "", shorthand)
        if (tolower(shorthand) ~ /^on([[:space:]]+|$)/) sub(/^[Oo][Nn][[:space:]]+[^[:space:]]+([[:space:]]+|$)/, "", shorthand)
        if (tolower(shorthand) ~ /^proto([[:space:]]+|$)/) sub(/^[Pp][Rr][Oo][Tt][Oo][[:space:]]+[^[:space:]]+([[:space:]]+|$)/, "", shorthand)
        gsub(/^[[:space:]]+|[[:space:]]+$/, "", shorthand)
        gsub(/^["\x27]|["\x27]$/, "", shorthand)
        sh_lc = tolower(shorthand)
        if (sh_lc == "anywhere" || sh_lc == "any" || sh_lc == "0.0.0.0/0" || sh_lc == "::/0") {
          matched = 1
        } else if (sh_lc ~ /^[0-9,:]+(\/(tcp|udp))?$/) {
          if (port_hits_kit(sh_lc)) matched = 1
        } else if (sh_lc != "") {
          if (profile_hits_kit(sh_lc)) matched = 1
        }
      }
      all_ports_rule = ((has_from_or_to || has_in_on) && !has_port_kw && !has_app_kw)
      if (!matched && !all_ports_rule) next
      if (!is_deny && owner_ip != "" && src_tok == tolower(owner_ip) && !all_ports_rule && !has_in_on) next
      print "  [added]  " raw
    }
  ' <<< "$added_txt"
}

ipv4_to_int() {
  local ip="$1" a b c d
  if ! [[ "$ip" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]]; then
    return 1
  fi
  IFS='.' read -r a b c d <<< "$ip"
  if (( 10#$a > 255 || 10#$b > 255 || 10#$c > 255 || 10#$d > 255 )); then
    return 1
  fi
  printf '%%u\n' "$(( ( (10#$a << 24) | (10#$b << 16) | (10#$c << 8) | 10#$d ) & 0xFFFFFFFF ))"
}

# Exit codes: 0 = matches, 1 = valid syntax non-match, 2 = invalid/unparseable IPv6 rule syntax.
ipv6_matches_cidr() {
  local cip="$1"
  local rule_spec="$2"
  awk -v cip="$cip" -v spec="$rule_spec" '
    function expand_v6(addr,    a, n_dc, parts, left_n, right_n, larr, rarr, pad, out, i, g) {
      a = tolower(addr)
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", a)
      if (a == "" || a ~ /[^0-9a-f:]/) return ""
      if (a ~ /:::/) return ""
      n_dc = split(a, parts, "::")
      if (n_dc > 2) return ""
      left_n = (parts[1] == "") ? 0 : split(parts[1], larr, ":")
      right_n = (n_dc == 2 && parts[2] != "") ? split(parts[2], rarr, ":") : 0
      if (n_dc == 1 && left_n != 8) return ""
      if (n_dc == 2 && (left_n + right_n) >= 8) return ""
      out = ""
      for (i = 1; i <= left_n; i++) {
        g = larr[i]
        if (g !~ /^[0-9a-f][0-9a-f]?[0-9a-f]?[0-9a-f]?$/) return ""
        out = out substr("0000", 1, 4 - length(g)) g
      }
      if (n_dc == 2) {
        pad = 8 - (left_n + right_n)
        for (i = 1; i <= pad; i++) out = out "0000"
        for (i = 1; i <= right_n; i++) {
          g = rarr[i]
          if (g !~ /^[0-9a-f][0-9a-f]?[0-9a-f]?[0-9a-f]?$/) return ""
          out = out substr("0000", 1, 4 - length(g)) g
        }
      }
      return (length(out) == 32) ? out : ""
    }
    function hex_val(ch) {
      return index("0123456789abcdef", ch) - 1
    }
    BEGIN {
      slash = index(spec, "/")
      if (slash > 0) {
        base = substr(spec, 1, slash - 1)
        pfx_s = substr(spec, slash + 1)
        if (pfx_s !~ /^[0-9]+$/) exit 2
        pfx = pfx_s + 0
        if (pfx < 0 || pfx > 128) exit 2
      } else {
        base = spec
        pfx = 128
      }
      hc = expand_v6(cip)
      hb = expand_v6(base)
      if (hc == "" || hb == "") exit 2
      if (pfx == 0) exit 0
      full = int(pfx / 4)
      rem = pfx %% 4
      if (full > 0 && substr(hc, 1, full) != substr(hb, 1, full)) exit 1
      if (rem > 0) {
        dc = hex_val(substr(hc, full + 1, 1))
        db = hex_val(substr(hb, full + 1, 1))
        div = (rem == 1) ? 8 : (rem == 2) ? 4 : 2
        if (int(dc / div) != int(db / div)) exit 1
      }
      exit 0
    }
  '
}

ipv4_matches_cidr() {
  local client_ip="$1"
  local src="$2"
  local base="${src%%%%/*}" prefix="32"
  if [[ "$src" == */* ]]; then
    prefix="${src#*/}"
    if ! [[ "$prefix" =~ ^[0-9]+$ ]] || (( 10#$prefix < 0 || 10#$prefix > 32 )); then
      return 2
    fi
  fi
  local c_int b_int mask
  c_int="$(ipv4_to_int "$client_ip")" || return 2
  b_int="$(ipv4_to_int "$base")" || return 2
  if (( 10#$prefix == 0 )); then
    return 0
  fi
  mask=$(( (0xFFFFFFFF << (32 - 10#$prefix)) & 0xFFFFFFFF ))
  if (( (c_int & mask) == (b_int & mask) )); then
    return 0
  fi
  return 1
}

# Emits ordered lines "<ACTION>:<FAMILY>:<SPEC>" where:
#   ACTION in {ALLOW, DENY, UNPARSEABLE}
#   FAMILY in {ANY, V4, V6}
#   SPEC   in {ANY, <ipv4_or_cidr>, <ipv6_or_cidr>, <raw_line>}
extract_ssh_rule_sources() {
  local ssh_p="$1"
  local ufw_active="$2"
  local status_txt="${3:-}"
  local added_txt="${4:-}"
  local prof_map="${5:-}"

  if (( ufw_active == 1 )); then
    awk -v p="$ssh_p" -v prof_map="$prof_map" '
      BEGIN {
        np = split(prof_map, plines, "|")
        for (i = 1; i <= np; i++) {
          eq = index(plines[i], "=")
          if (eq > 0) {
            p_map[substr(plines[i], 1, eq - 1)] = substr(plines[i], eq + 1)
          }
        }
      }
      function spec_covers_tcp(spec, port,    clean, n, arr, i, bounds) {
        if (spec ~ /\/udp$/) return 0
        clean = spec
        sub(/\/tcp$/, "", clean)
        n = split(clean, arr, ",")
        for (i = 1; i <= n; i++) {
          if (arr[i] == port) return 1
          if (arr[i] ~ /^[0-9]+:[0-9]+$/) {
            split(arr[i], bounds, ":")
            if (port + 0 >= bounds[1] + 0 && port + 0 <= bounds[2] + 0) return 1
          }
        }
        return 0
      }
      function profile_covers_tcp(pname, port,    plc, specs, ns, arr, i) {
        plc = tolower(pname)
        if (!(plc in p_map)) return 0
        specs = p_map[plc]
        ns = split(specs, arr, /[[:space:]]+/)
        for (i = 1; i <= ns; i++) {
          if (spec_covers_tcp(arr[i], port)) return 1
        }
        return 0
      }
      /(ALLOW|LIMIT|DENY|REJECT)/ && !/(ALLOW|LIMIT|DENY|REJECT)[[:space:]]+(OUT|FWD)/ {
        line = $0
        sub(/#.*$/, "", line)
        act_pos = 0; act_len = 0; kind = "ALLOW"
        p1 = index(line, "ALLOW");  if (p1 > 0 && (act_pos == 0 || p1 < act_pos)) { act_pos = p1; act_len = 5; kind = "ALLOW" }
        p2 = index(line, "LIMIT");  if (p2 > 0 && (act_pos == 0 || p2 < act_pos)) { act_pos = p2; act_len = 5; kind = "ALLOW" }
        p3 = index(line, "DENY");   if (p3 > 0 && (act_pos == 0 || p3 < act_pos)) { act_pos = p3; act_len = 4; kind = "DENY" }
        p4 = index(line, "REJECT"); if (p4 > 0 && (act_pos == 0 || p4 < act_pos)) { act_pos = p4; act_len = 6; kind = "DENY" }
        if (act_pos == 0) next
        target_raw = substr(line, 1, act_pos - 1)
        target = tolower(target_raw)
        rest = substr(line, act_pos + act_len)
        sub(/^[[:space:]]+(IN|FWD)[[:space:]]+/, " ", rest)
        gsub(/^[[:space:]]+|[[:space:]]+$/, "", rest)
        is_v6 = (target ~ /\(v6\)/ || rest ~ /\(v6\)/)
        has_iface = (target ~ /(^|[[:space:]])on[[:space:]]+/ || rest ~ /(^|[[:space:]])on[[:space:]]+/)
        t_clean = target
        gsub(/^[[:space:]]+|[[:space:]]+$/, "", t_clean)
        sub(/[[:space:]]+\(v6\)$/, "", t_clean)
        sub(/[[:space:]]+on[[:space:]]+[^[:space:]]+$/, "", t_clean)
        sub(/[[:space:]]+(in|fwd)$/, "", t_clean)
        gsub(/^[[:space:]]+|[[:space:]]+$/, "", t_clean)
        covers = 0
        if (t_clean == "anywhere" || t_clean == "any" || t_clean == "0.0.0.0/0" || t_clean == "::/0") {
          covers = 1
        } else if (t_clean ~ /^[0-9,:]+(\/(tcp|udp))?$/) {
          if (spec_covers_tcp(t_clean, p)) covers = 1
        } else if (t_clean != "") {
          if (profile_covers_tcp(t_clean, p)) covers = 1
        }
        if (!covers) next
        fam = is_v6 ? "V6" : (rest ~ /:/ ? "V6" : "V4")
        if (has_iface) {
          print "UNPARSEABLE:" (is_v6 ? "V6" : "ANY") ":" $0
        } else if (rest ~ /^(Anywhere|Anywhere[[:space:]]+\(v6\)|0\.0\.0\.0\/0|::\/0|any)$/) {
          if (is_v6 || rest == "::/0") print kind ":V6:ANY"
          else print kind ":V4:ANY"
        } else if (!is_v6 && rest ~ /^[0-9][0-9]?[0-9]?\.[0-9][0-9]?[0-9]?\.[0-9][0-9]?[0-9]?\.[0-9][0-9]?[0-9]?(\/[0-9][0-9]?)?$/) {
          print kind ":V4:" rest
        } else if (rest ~ /^[0-9a-fA-F:]+(\/[0-9][0-9]?[0-9]?)?$/ && rest ~ /:/) {
          print kind ":V6:" rest
        } else {
          print "UNPARSEABLE:" fam ":" $0
        }
      }
    ' <<< "$status_txt"
  else
    awk -v p="$ssh_p" -v prof_map="$prof_map" '
      BEGIN {
        np = split(prof_map, plines, "|")
        for (i = 1; i <= np; i++) {
          eq = index(plines[i], "=")
          if (eq > 0) {
            p_map[substr(plines[i], 1, eq - 1)] = substr(plines[i], eq + 1)
          }
        }
      }
      function strip_added_comments(s,    out) {
        out = s
        sub(/#.*$/, "", out)
        gsub(/[[:space:]]+comment[[:space:]]+\x27[^\x27]*\x27/, "", out)
        gsub(/[[:space:]]+comment[[:space:]]+"[^"]*"/, "", out)
        gsub(/[[:space:]]+comment[[:space:]]+[^[:space:]]+/, "", out)
        return out
      }
      function spec_covers_tcp(spec, port,    clean, n, arr, i, bounds) {
        if (spec ~ /\/udp$/) return 0
        clean = spec
        sub(/\/tcp$/, "", clean)
        n = split(clean, arr, ",")
        for (i = 1; i <= n; i++) {
          if (arr[i] == port) return 1
          if (arr[i] ~ /^[0-9]+:[0-9]+$/) {
            split(arr[i], bounds, ":")
            if (port + 0 >= bounds[1] + 0 && port + 0 <= bounds[2] + 0) return 1
          }
        }
        return 0
      }
      function profile_covers_tcp(pname, port,    plc, specs, ns, arr, i) {
        plc = tolower(pname)
        if (!(plc in p_map)) return 0
        specs = p_map[plc]
        ns = split(specs, arr, /[[:space:]]+/)
        for (i = 1; i <= ns; i++) {
          if (spec_covers_tcp(arr[i], port)) return 1
        }
        return 0
      }
      /^[[:space:]]*ufw[[:space:]]+/ {
        raw = $0
        no_comm = strip_added_comments($0)
        line = tolower(no_comm)
        if (line !~ /ufw[[:space:]]+(allow|limit|deny|reject)([[:space:]]|$)/) next
        if (line ~ /ufw[[:space:]]+(allow|limit|deny|reject)[[:space:]]+out([[:space:]]|$)/) next
        if (line ~ /(^|[[:space:]])proto[[:space:]]+udp([[:space:]]|$)/) next
        kind = (line ~ /ufw[[:space:]]+(deny|reject)([[:space:]]|$)/) ? "DENY" : "ALLOW"
        app_name = ""
        if (match(line, /(^|[[:space:]])app[[:space:]]+/)) {
          after = substr(no_comm, RSTART + RLENGTH)
          gsub(/^[[:space:]]+/, "", after)
          if (substr(after, 1, 1) == "\x27") {
            sub(/^\x27/, "", after); sub(/\x27.*$/, "", after)
          } else if (substr(after, 1, 1) == "\"") {
            sub(/^"/, "", after); sub(/".*$/, "", after)
          } else {
            sub(/[[:space:]].*$/, "", after)
          }
          app_name = tolower(after)
        }
        clean_line = line
        gsub(/["\x27]/, "", clean_line)
        has_iface = (clean_line ~ /(allow|limit|deny|reject)[[:space:]]+in[[:space:]]+on[[:space:]]+/)
        has_port_kw = (clean_line ~ /(^|[[:space:]])port[[:space:]]+/)
        has_app_kw = (app_name != "")
        has_from_or_to = (clean_line ~ /(^|[[:space:]])(from|to)[[:space:]]+/)
        n = split(clean_line, toks, /[[:space:]]+/)
        src = "ANY"
        covers = 0
        if (has_app_kw && profile_covers_tcp(app_name, p)) covers = 1
        for (i = 1; i <= n; i++) {
          if (toks[i] == "from" && i < n) {
            src = toks[i + 1]
          } else if (toks[i] == "port" && i < n) {
            if (spec_covers_tcp(toks[i + 1], p)) covers = 1
          }
        }
        if (!has_port_kw && !has_app_kw && !has_from_or_to) {
          shorthand = no_comm
          sub(/^[[:space:]]*ufw[[:space:]]+/, "", shorthand)
          sub(/^[A-Za-z]+[[:space:]]+/, "", shorthand)
          if (tolower(shorthand) ~ /^in[[:space:]]+/) sub(/^[Ii][Nn][[:space:]]+/, "", shorthand)
          if (tolower(shorthand) ~ /^on[[:space:]]+/) sub(/^[Oo][Nn][[:space:]]+[^[:space:]]+[[:space:]]+/, "", shorthand)
          if (tolower(shorthand) ~ /^proto[[:space:]]+/) sub(/^[Pp][Rr][Oo][Tt][Oo][[:space:]]+[^[:space:]]+[[:space:]]+/, "", shorthand)
          gsub(/^[[:space:]]+|[[:space:]]+$/, "", shorthand)
          gsub(/^["\x27]|["\x27]$/, "", shorthand)
          sh_lc = tolower(shorthand)
          if (sh_lc == "anywhere" || sh_lc == "any" || sh_lc == "0.0.0.0/0" || sh_lc == "::/0") {
            covers = 1
          } else if (sh_lc ~ /^[0-9,:]+(\/(tcp|udp))?$/) {
            if (spec_covers_tcp(sh_lc, p)) covers = 1
          } else if (sh_lc != "") {
            if (profile_covers_tcp(sh_lc, p)) covers = 1
          }
        }
        if ((has_from_or_to || has_iface) && !has_port_kw && !has_app_kw) covers = 1
        if (!covers) next
        fam = (src ~ /:/) ? "V6" : "ANY"
        if (has_iface) {
          print "UNPARSEABLE:" fam ":" raw
        } else if (src == "ANY" || src == "any" || src == "anywhere") {
          print kind ":ANY:ANY"
        } else if (src == "0.0.0.0/0") {
          print kind ":V4:ANY"
        } else if (src == "::/0") {
          print kind ":V6:ANY"
        } else if (src ~ /^[0-9][0-9]?[0-9]?\.[0-9][0-9]?[0-9]?\.[0-9][0-9]?[0-9]?\.[0-9][0-9]?[0-9]?(\/[0-9][0-9]?)?$/) {
          print kind ":V4:" src
        } else if (src ~ /^[0-9a-f:]+(\/[0-9][0-9]?[0-9]?)?$/ && src ~ /:/) {
          print kind ":V6:" src
        } else {
          print "UNPARSEABLE:" fam ":" raw
        }
      }
    ' <<< "$added_txt"
  fi
}

verify_ssh_ports_policy() {
  local ufw_active="$1"
  local status_txt="$2"
  local added_txt="$3"
  local prof_map="$4"
  local is_post="$5"

  SSH_PORTS_TO_ADD=()
  local port rule_srcs cip decision entry rest r_kind r_fam r_spec rc
  for port in "${SSH_PORTS[@]}"; do
    rule_srcs="$(extract_ssh_rule_sources "$port" "$ufw_active" "$status_txt" "$added_txt" "$prof_map")"
    if [[ -z "$rule_srcs" ]]; then
      if (( is_post == 1 )); then
        echo "Error: UFW post-verification failed: no active allow rule remains for SSH port ${port}/tcp." >&2
        exit 1
      fi
      SSH_PORTS_TO_ADD+=("$port")
      continue
    fi

    if (( ${#SSH_CLIENT_IPS[@]} > 0 )); then
      for cip in "${SSH_CLIENT_IPS[@]}"; do
        decision="NONE"
        while IFS= read -r entry; do
          [[ -z "$entry" ]] && continue
          r_kind="${entry%%%%:*}"
          rest="${entry#*:}"
          r_fam="${rest%%%%:*}"
          r_spec="${rest#*:}"
          if [[ "$cip" == *:* ]]; then
            [[ "$r_fam" == "V4" ]] && continue
            if [[ "$r_kind" == "UNPARSEABLE" ]]; then
              decision="AMBIGUOUS"
              break
            fi
            if [[ "$r_spec" == "ANY" ]]; then
              decision="$r_kind"
              break
            fi
            rc=0
            ipv6_matches_cidr "$cip" "$r_spec" || rc=$?
            if (( rc == 0 )); then
              decision="$r_kind"
              break
            elif (( rc == 2 )); then
              decision="AMBIGUOUS"
              break
            fi
          else
            [[ "$r_fam" == "V6" ]] && continue
            if [[ "$r_kind" == "UNPARSEABLE" ]]; then
              decision="AMBIGUOUS"
              break
            fi
            if [[ "$r_spec" == "ANY" ]]; then
              decision="$r_kind"
              break
            fi
            rc=0
            ipv4_matches_cidr "$cip" "$r_spec" || rc=$?
            if (( rc == 0 )); then
              decision="$r_kind"
              break
            elif (( rc == 2 )); then
              decision="AMBIGUOUS"
              break
            fi
          fi
        done <<< "$rule_srcs"
        if [[ "$decision" != "ALLOW" ]]; then
          echo "Error: UFW rule(s) for SSH port ${port}/tcp do NOT allow your current SSH client IP (${cip}) (decision=${decision})." >&2
          echo "Refusing to proceed to prevent locking you out of SSH. Update your UFW SSH rule for ${cip} first." >&2
          exit 1
        fi
      done
      if (( is_post == 0 )); then
        echo "Preserving existing UFW ALLOW/LIMIT rule for SSH port ${port}/tcp (verified first-match-wins for SSH client: ${SSH_CLIENT_IPS[*]})."
      fi
    else
      local has_bad_before_allow=0 has_any_v4=0 has_allow_v4=0
      while IFS= read -r entry; do
        [[ -z "$entry" ]] && continue
        r_kind="${entry%%%%:*}"
        rest="${entry#*:}"
        r_fam="${rest%%%%:*}"
        r_spec="${rest#*:}"
        [[ "$r_fam" == "V6" ]] && continue
        if [[ "$r_kind" == "UNPARSEABLE" || "$r_kind" == "DENY" ]]; then
          has_bad_before_allow=1
          break
        fi
        if [[ "$r_kind" == "ALLOW" ]]; then
          has_allow_v4=1
          if [[ "$r_spec" == "ANY" ]]; then
            has_any_v4=1
            break
          fi
        fi
      done <<< "$rule_srcs"

      if (( has_bad_before_allow == 1 || has_allow_v4 == 0 )); then
        echo "Error: existing UFW rule(s) for SSH port ${port}/tcp contain a DENY/REJECT or unverified rule:" >&2
        echo "$rule_srcs" >&2
        echo "Refusing to modify UFW without knowing your current SSH client IP. Re-run with SSH_CLIENT_IP=<your_ip> or adjust UFW manually." >&2
        exit 1
      fi
      if (( has_any_v4 == 0 && ufw_active == 0 )); then
        echo "Error: UFW is currently inactive and contains a source-restricted rule for SSH port ${port}/tcp, while current SSH client IP could not be detected." >&2
        echo "Refusing to enable UFW blindly to avoid locking you out. Re-run with SSH_CLIENT_IP=<your_ip> or verify 'ufw show added'." >&2
        exit 1
      fi
      if (( is_post == 0 )); then
        echo "Preserving existing UFW ALLOW/LIMIT rule for SSH port ${port}/tcp (source/rate restrictions kept intact)."
      fi
    fi
  done
}

# 4. Pre-flight UFW check (fail-closed if 'ufw status' or 'ufw show added' fails to read current policy).
if ! EXISTING_UFW="$(LC_ALL=C ufw status 2>&1)"; then
  echo "Error: failed to read current firewall state via 'ufw status':" >&2
  echo "$EXISTING_UFW" >&2
  exit 1
fi
if ! grep -Eq '^Status: (active|inactive)' <<< "$EXISTING_UFW"; then
  echo "Error: unexpected 'ufw status' output (cannot determine active/inactive firewall state):" >&2
  echo "$EXISTING_UFW" >&2
  exit 1
fi
if ! ADDED_UFW="$(LC_ALL=C ufw show added 2>&1)"; then
  echo "Error: failed to read saved firewall rules via 'ufw show added':" >&2
  echo "$ADDED_UFW" >&2
  exit 1
fi
if ! grep -Fq 'Added user rules' <<< "$ADDED_UFW"; then
  echo "Error: unexpected 'ufw show added' output (cannot verify saved firewall rules safely):" >&2
  echo "$ADDED_UFW" >&2
  exit 1
fi

UFW_WAS_ACTIVE=0
if grep -q '^Status: active' <<< "$EXISTING_UFW"; then
  UFW_WAS_ACTIVE=1
fi

if ! UFW_PROFILE_MAP="$(resolve_ufw_profiles "$EXISTING_UFW" "$ADDED_UFW")"; then
  exit 1
fi

FOREIGN_PRE="$(find_non_owner_kit_ufw_rules "$EXISTING_UFW" "$ADDED_UFW" "1" "$ALLOWED_IP" "$UFW_PROFILE_MAP")"
if [[ -n "$FOREIGN_PRE" ]]; then
  echo "Error: existing UFW configuration already opens or shadows ports 53, 80, or 443 beyond $ALLOWED_IP:" >&2
  echo "$FOREIGN_PRE" >&2
  echo "A narrow rule for $ALLOWED_IP will NOT override an older 'Anywhere', DENY, or third-party rule (even if UFW was inactive)." >&2
  echo "Delete those UFW rules first (ufw show added / ufw delete ...); --force never allows exposing ports 53, 80, or 443." >&2
  exit 1
fi

# Verify SSH safety for every detected SSH port BEFORE changing any UFW rules.
declare -a SSH_PORTS_TO_ADD=()
verify_ssh_ports_policy "$UFW_WAS_ACTIVE" "$EXISTING_UFW" "$ADDED_UFW" "$UFW_PROFILE_MAP" "0"

echo "Ensuring SSH (${SSH_PORTS[*]}) access is preserved and removing previous sator-smart-dns rules..."
if (( ${#SSH_PORTS_TO_ADD[@]} > 0 )); then
  for port in "${SSH_PORTS_TO_ADD[@]}"; do
    ufw allow "${port}/tcp" >/dev/null
  done
fi

# Delete ONLY exact SATOR-managed rules (exact comment 'sator-smart-dns' + incoming allow + port in {53/udp, 53/tcp, 80/tcp, 443/tcp})
# from 'ufw show added' (works even when UFW is Status: inactive, and NEVER touches manual SSH rules even if their comment mentions sator-smart-dns!).
while IFS= read -r del_spec; do
  [[ -z "$del_spec" ]] && continue
  read -r -a del_args <<< "$del_spec"
  if (( ${#del_args[@]} > 0 )); then
    ufw --force delete "${del_args[@]}" >/dev/null
  fi
done < <(awk '
  function extract_added_comment(s,    tmp, val) {
    tmp = s
    sub(/#.*$/, "", tmp)
    if (match(tmp, /[[:space:]]+comment[[:space:]]+\x27[^\x27]*\x27/)) {
      val = substr(tmp, RSTART, RLENGTH)
      sub(/^[[:space:]]+comment[[:space:]]+\x27/, "", val)
      sub(/\x27$/, "", val)
      return val
    }
    if (match(tmp, /[[:space:]]+comment[[:space:]]+"[^"]*"/)) {
      val = substr(tmp, RSTART, RLENGTH)
      sub(/^[[:space:]]+comment[[:space:]]+"/, "", val)
      sub(/"$/, "", val)
      return val
    }
    if (match(tmp, /[[:space:]]+comment[[:space:]]+[^[:space:]]+/)) {
      val = substr(tmp, RSTART, RLENGTH)
      sub(/^[[:space:]]+comment[[:space:]]+/, "", val)
      return val
    }
    return ""
  }
  function strip_added_comments(s,    out) {
    out = s
    sub(/#.*$/, "", out)
    gsub(/[[:space:]]+comment[[:space:]]+\x27[^\x27]*\x27/, "", out)
    gsub(/[[:space:]]+comment[[:space:]]+"[^"]*"/, "", out)
    gsub(/[[:space:]]+comment[[:space:]]+[^[:space:]]+/, "", out)
    return out
  }
  /^[[:space:]]*ufw[[:space:]]+/ {
    if (extract_added_comment($0) != "sator-smart-dns") next
    norm = tolower(strip_added_comments($0))
    gsub(/[[:space:]]+/, " ", norm)
    gsub(/^ | $/, "", norm)
    if (norm ~ /^ufw allow from [0-9][0-9]?[0-9]?\.[0-9][0-9]?[0-9]?\.[0-9][0-9]?[0-9]?\.[0-9][0-9]?[0-9]?(\/[0-9][0-9]?)? to any port (53 proto (udp|tcp)|(80|443) proto tcp)$/) {
      sub(/^ufw /, "", norm)
      print norm
    }
  }
' <<< "$ADDED_UFW")

# Also delete any numbered exact SATOR-managed rules in active 'ufw status numbered' (reverse numerical order).
delete_numbered_sator_rules() {
  local except_ip="${1:-}"
  local num_out
  if ! num_out="$(LC_ALL=C ufw status numbered 2>&1)"; then
    echo "Error: failed to read 'ufw status numbered':" >&2
    echo "$num_out" >&2
    exit 1
  fi
  local -a nums=()
  local num
  while IFS= read -r num; do
    [[ -n "$num" ]] && nums+=("$num")
  done < <(awk -v keep_ip="$except_ip" '
    match($0, /^\[ *[0-9]+\]/) {
      hdr = substr($0, RSTART, RLENGTH)
      gsub(/[\[\] ]/, "", hdr)
      cpos = index($0, "#")
      if (cpos == 0) next
      comm = substr($0, cpos + 1)
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", comm)
      if (comm != "sator-smart-dns") next
      body = substr($0, RSTART + RLENGTH, cpos - (RSTART + RLENGTH))
      if (body ~ /ALLOW[[:space:]]+OUT/) next
      apos = index(body, "ALLOW")
      if (apos == 0) next
      tgt = substr(body, 1, apos - 1)
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", tgt)
      if (tgt != "53/udp" && tgt != "53/tcp" && tgt != "80/tcp" && tgt != "443/tcp") next
      rst = substr(body, apos + 5)
      sub(/^[[:space:]]+IN[[:space:]]+/, " ", rst)
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", rst)
      if (rst !~ /^[0-9][0-9]?[0-9]?\.[0-9][0-9]?[0-9]?\.[0-9][0-9]?[0-9]?\.[0-9][0-9]?[0-9]?(\/[0-9][0-9]?)?$/) next
      if (keep_ip != "" && rst == keep_ip) next
      print hdr
    }
  ' <<< "$num_out" | sort -rn)
  if (( ${#nums[@]} > 0 )); then
    for num in "${nums[@]}"; do
      ufw --force delete "$num" >/dev/null
    done
  fi
}

if (( UFW_WAS_ACTIVE == 1 )); then
  delete_numbered_sator_rules ""
fi

ufw default deny incoming
ufw default allow outgoing

ufw allow from "$ALLOWED_IP" to any port 53 proto udp comment "sator-smart-dns"
ufw allow from "$ALLOWED_IP" to any port 53 proto tcp comment "sator-smart-dns"
ufw allow from "$ALLOWED_IP" to any port 80 proto tcp comment "sator-smart-dns"
ufw allow from "$ALLOWED_IP" to any port 443 proto tcp comment "sator-smart-dns"

ufw --force enable

# Once UFW is active, sweep any stale exact SATOR-managed rule whose source IP differs from ALLOWED_IP.
delete_numbered_sator_rules "$ALLOWED_IP"

# 5. Strict post-verification:
#    - 'ufw status' and 'ufw show added' both succeed;
#    - UFW is active;
#    - SSH access is STILL allowed for all detected SSH ports (and current SSH client IP);
#    - all 4 exact rules (53/udp, 53/tcp, 80/tcp, 443/tcp) exist for exact token ALLOWED_IP;
#    - NO rule in 'ufw status' or 'ufw show added' opens or shadows 53, 80, or 443 beyond ALLOWED_IP.
if ! FINAL_UFW="$(LC_ALL=C ufw status 2>&1)"; then
  echo "Error: UFW verification failed: could not read final 'ufw status':" >&2
  echo "$FINAL_UFW" >&2
  exit 1
fi
if ! FINAL_ADDED="$(LC_ALL=C ufw show added 2>&1)"; then
  echo "Error: UFW verification failed: could not read final 'ufw show added':" >&2
  echo "$FINAL_ADDED" >&2
  exit 1
fi
if ! grep -Fq 'Added user rules' <<< "$FINAL_ADDED"; then
  echo "Error: UFW verification failed: unexpected final 'ufw show added' output:" >&2
  echo "$FINAL_ADDED" >&2
  exit 1
fi

if ! grep -q '^Status: active' <<< "$FINAL_UFW"; then
  echo "Error: UFW verification failed: firewall is not active after 'ufw --force enable'." >&2
  exit 1
fi

if ! FINAL_PROFILE_MAP="$(resolve_ufw_profiles "$FINAL_UFW" "$FINAL_ADDED")"; then
  exit 1
fi
verify_ssh_ports_policy "1" "$FINAL_UFW" "$FINAL_ADDED" "$FINAL_PROFILE_MAP" "1"

for req_port in "53/udp" "53/tcp" "80/tcp" "443/tcp"; do
  if ! awk -v p="$req_port" -v ip="$ALLOWED_IP" '
    /ALLOW/ && !/ALLOW OUT/ {
      line = $0
      sub(/#.*$/, "", line)
      pos = index(line, "ALLOW")
      if (pos == 0) next
      target = substr(line, 1, pos - 1)
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", target)
      if (target != p) next
      rest = substr(line, pos + 5)
      sub(/^[[:space:]]+IN[[:space:]]+/, " ", rest)
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", rest)
      if (rest == ip) { ok = 1; exit }
    }
    END { exit(ok ? 0 : 1) }
  ' <<< "$FINAL_UFW"; then
    echo "Error: UFW verification failed: exact rule '${req_port} ALLOW ${ALLOWED_IP}' was not found in 'ufw status'." >&2
    exit 1
  fi
done

FOREIGN_FINAL="$(find_non_owner_kit_ufw_rules "$FINAL_UFW" "$FINAL_ADDED" "0" "$ALLOWED_IP" "$FINAL_PROFILE_MAP")"
if [[ -n "$FOREIGN_FINAL" ]]; then
  echo "Error: UFW verification failed: ports 53, 80, or 443 are still accessible or shadowed beyond $ALLOWED_IP:" >&2
  echo "$FOREIGN_FINAL" >&2
  exit 1
fi

echo "Firewall updated. SSH (${SSH_PORTS[*]}) preserved; ports 53, 80, 443 are open strictly for: $ALLOWED_IP"
ufw status numbered
`, clientIP, clientIP)
}

func renderVPSReadme(vpsIP, clientIP string, groupNames []string, domainCount int, lang string) string {
	if lang == "en" {
		return fmt.Sprintf(`SATOR Gate: Personal Smart DNS + SNI-proxy VPS Kit
==================================================

VPS IP: %s
Allowed client IP (firewall): %s
Selected groups (%d domains): %s

IMPORTANT SECURITY RULE:
Never run an open DNS resolver (port 53) or open SNI-proxy (ports 80/443).
Always run setup-firewall.sh BEFORE starting the containers.
docker-compose.yml uses network_mode: host so UFW rules are never bypassed by Docker.

STEP 1. Copy this archive to your VPS (Ubuntu / Debian with Docker):
  scp sator-smart-dns-vps.zip root@%s:~/

STEP 2. Unpack on the VPS (the archive already unpacks into sator-smart-dns/):
  ssh root@%s
  unzip -o sator-smart-dns-vps.zip
  cd sator-smart-dns

STEP 3. Lock down the firewall strictly to your home IP:
  sudo bash setup-firewall.sh %s

STEP 4. Verify external port 53 is free (optional check):
  sudo ss -lunp | grep ':53 '
  # Ubuntu's local stub resolver on 127.0.0.53:53 does NOT conflict with this kit
  # (dnsmasq.conf uses bind-interfaces and except-interface=lo). Do not disable systemd-resolved.

STEP 5. Build and start sniproxy + dnsmasq:
  docker compose up -d --build

STEP 6. Set %s as the DNS server on your Mac or router:
  In SATOR Gate, switch Protection mode to "Split tunnel / Smart DNS",
  then open "Leak check" and verify the Route Map.

WHEN YOUR HOME IP CHANGES:
  Run on the VPS:
  sudo bash ~/sator-smart-dns/setup-firewall.sh <NEW_HOME_IP>

KIT LIMITATIONS:
* Ports & neighbors: this kit binds ports 53, 80, and 443 and sets UFW default-deny for other incoming ports. Do not install blindly on top of a live website or a VPN daemon listening on port 443.
* Unencrypted port 53: queries go over plain UDP/TCP port 53, which an ISP or DPI system can intercept. The Apple .mobileconfig DoH/DoT generator is meant for encrypted DNS providers, not for this kit.
* Single home IPv4: access is locked to your specified home IPv4 (mobile networks will not match; behind ISP CGNAT, subscribers sharing the same public IP share firewall access).
* Global DNS resolution: all DNS lookups from your device go through the foreign VPS, which may affect CDN edge selection for domestic websites.
* Client-side bypasses: browser Secure DNS (DoH), router IPv6 DNS advertisements, and iCloud Private Relay can bypass Smart DNS on the client.
`, vpsIP, clientIP, domainCount, strings.Join(groupNames, ", "), vpsIP, vpsIP, clientIP, vpsIP)
	}

	return fmt.Sprintf(`SATOR Gate: комплект «Свой Smart DNS + SNI-прокси на личном VPS»
================================================================

IP вашего VPS: %s
Разрешённый домашний IP (файрвол): %s
Выбранные группы (%d доменов): %s

ВАЖНО ПО БЕЗОПАСНОСТИ:
Никогда не оставляйте DNS (порт 53) и SNI-прокси (порты 80 и 443) открытыми для всего интернета.
Обязательно запустите setup-firewall.sh ДО запуска контейнеров.
В docker-compose.yml намеренно указан network_mode: host, чтобы Docker не обходил правила UFW.

ШАГ 1. Скопируйте архив на свой VPS (Ubuntu / Debian с установленным Docker):
  scp sator-smart-dns-vps.zip root@%s:~/

ШАГ 2. Распакуйте архив на сервере (файлы внутри архива уже лежат в папке sator-smart-dns/):
  ssh root@%s
  unzip -o sator-smart-dns-vps.zip
  cd sator-smart-dns

ШАГ 3. Закройте файрвол строго на ваш домашний IP:
  sudo bash setup-firewall.sh %s

ШАГ 4. Проверьте, не занят ли внешний порт 53 сторонним DNS-сервером (при необходимости):
  sudo ss -lunp | grep ':53 '
  # Системный резолвер Ubuntu на 127.0.0.53:53 НЕ мешает комплекту (в dnsmasq.conf уже
  # включены bind-interfaces и except-interface=lo). Отключать systemd-resolved не нужно.

ШАГ 5. Соберите и запустите sniproxy и dnsmasq:
  docker compose up -d --build

ШАГ 6. Укажите %s как DNS-сервер на Mac или в роутере:
  В SATOR Gate выберите режим «Раздельный туннель / Smart DNS»,
  откройте экран «Проверка» и проверьте «Карту маршрутов».

ЕСЛИ ДОМАШНИЙ IP СМЕНИЛСЯ:
  Обновите правило файрвола на VPS одной командой:
  sudo bash ~/sator-smart-dns/setup-firewall.sh <НОВЫЙ_ДОМАШНИЙ_IP>

ОГРАНИЧЕНИЯ КОМПЛЕКТА:
* Порты и соседние службы: комплект занимает порты 53, 80 и 443 и закрывает остальные входящие порты в UFW. Не разворачивайте его вслепую поверх живого сайта или VPN-сервера на порту 443.
* Нешифрованный порт 53: DNS-запросы идут открытым текстом на порт 53, поэтому провайдер или ТСПУ может их перехватывать. Генератор профилей .mobileconfig (DoH/DoT) предназначен для шифрованных резолверов, а не для этого комплекта.
* Привязка к домашнему IPv4: доступ открыт только с указанного домашнего IPv4 (мобильная сеть не подойдёт; за провайдерским CGNAT доступ разделяют абоненты одного внешнего IP).
* География CDN: весь DNS устройства пойдёт через зарубежный VPS, что может влиять на выбор ближайшего узла CDN у обычных сайтов.
* Обходы на клиенте: встроенный Безопасный DNS (DoH) в браузере, IPv6-DNS от домашнего роутера и iCloud Private Relay могут обходить Smart DNS на устройстве.
`, vpsIP, clientIP, domainCount, strings.Join(groupNames, ", "), vpsIP, vpsIP, clientIP, vpsIP)
}

// GenerateVPSKit builds a local ZIP archive containing docker-compose.yml,
// sniproxy.conf, dnsmasq.conf, Dockerfiles, a strict UFW firewall script, and README.txt.
func GenerateVPSKit(opts VPSKitOptions) ([]byte, int, error) {
	vpsIP, err := validateVPSIPv4(opts.VPSIP)
	if err != nil {
		return nil, 0, err
	}
	clientIP, err := validateClientIPOrCIDR(opts.ClientIP)
	if err != nil {
		return nil, 0, err
	}
	domains, groupNames, err := resolveSelectedDomains(opts.Groups)
	if err != nil {
		return nil, 0, err
	}

	files := []struct {
		name string
		mode os.FileMode
		body string
	}{
		{"sator-smart-dns/docker-compose.yml", 0o644, renderDockerCompose()},
		{"sator-smart-dns/Dockerfile.sniproxy", 0o644, renderDockerfileSNIProxy()},
		{"sator-smart-dns/Dockerfile.dnsmasq", 0o644, renderDockerfileDNSMasq()},
		{"sator-smart-dns/sniproxy.conf", 0o644, renderSNIProxyConf(domains)},
		{"sator-smart-dns/dnsmasq.conf", 0o644, renderDNSMasqConf(vpsIP, domains)},
		{"sator-smart-dns/setup-firewall.sh", 0o755, renderFirewallScript(clientIP)},
		{"sator-smart-dns/README.txt", 0o644, renderVPSReadme(vpsIP, clientIP, groupNames, len(domains), opts.Lang)},
	}

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, f := range files {
		hdr := &zip.FileHeader{
			Name:   f.name,
			Method: zip.Deflate,
		}
		hdr.SetMode(f.mode)
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			_ = zw.Close()
			return nil, 0, err
		}
		if _, err := w.Write([]byte(f.body)); err != nil {
			_ = zw.Close()
			return nil, 0, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, 0, err
	}
	return buf.Bytes(), len(domains), nil
}

// SaveVPSKit writes sator-smart-dns-vps.zip into dir (or DefaultProfileExportDir when dir is empty).
func SaveVPSKit(opts VPSKitOptions, dir string) (string, int, error) {
	data, count, err := GenerateVPSKit(opts)
	if err != nil {
		return "", 0, err
	}
	if err := writeExportFileAtomic(dir, "sator-smart-dns-vps.zip", data); err != nil {
		return "", 0, err
	}
	if strings.TrimSpace(dir) == "" {
		dir = DefaultProfileExportDir()
	}
	return filepath.Join(dir, "sator-smart-dns-vps.zip"), count, nil
}

var exportFileMu sync.Mutex

func renameExportFile(src, dst string) error {
	err := os.Rename(src, dst)
	if err == nil || runtime.GOOS != "windows" {
		return err
	}
	// On Windows, replacing an existing destination file can transiently return
	// ERROR_ACCESS_DENIED when Defender or a reader briefly holds the target handle.
	for attempt := 1; attempt <= 5 && errors.Is(err, os.ErrPermission); attempt++ {
		time.Sleep(time.Duration(attempt*10) * time.Millisecond)
		err = os.Rename(src, dst)
		if err == nil {
			return nil
		}
	}
	return err
}

func writeExportFileAtomic(dir, filename string, data []byte) error {
	if strings.TrimSpace(dir) == "" {
		dir = DefaultProfileExportDir()
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".sator-export-*.tmp")
	if err != nil {
		return err
	}
	tmpName := f.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := f.Chmod(0o600); err != nil && runtime.GOOS != "windows" {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	path := filepath.Join(dir, filename)
	exportFileMu.Lock()
	err = renameExportFile(tmpName, path)
	exportFileMu.Unlock()
	if err != nil {
		return err
	}
	cleanup = false
	return nil
}
