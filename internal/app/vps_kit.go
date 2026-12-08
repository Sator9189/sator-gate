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
#   sudo bash setup-firewall.sh --force             # proceeds past extra-port / wide-rule warnings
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

# 1. Detect active SSH TCP port(s) BEFORE touching firewall policy so we never lock the owner out.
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
  while IFS= read -r p; do
    add_ssh_port "$p"
  done < <("$SSHD_BIN" -T 2>/dev/null | awk '/^port / { print $2 }' || true)
fi

if [[ -n "${SSH_CONNECTION:-}" ]]; then
  SESSION_PORT="$(awk '{ print $4 }' <<< "$SSH_CONNECTION")"
  add_ssh_port "$SESSION_PORT"
fi

if (( ${#SSH_PORTS[@]} == 0 )); then
  echo "Error: could not detect active SSH port from 'sshd -T' or SSH_CONNECTION." >&2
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

# 2. Pre-flight check on listening sockets (80/443 conflicts and other services that UFW would block).
SNIPROXY_RUNNING=0
if command -v docker >/dev/null 2>&1; then
  if docker ps --format '{{.Names}}' 2>/dev/null | grep -qx 'sator-sniproxy'; then
    SNIPROXY_RUNNING=1
  fi
fi

if command -v ss >/dev/null 2>&1; then
  TCP_LISTEN="$(LC_ALL=C ss -H -ltnp 2>/dev/null || LC_ALL=C ss -ltnp 2>/dev/null | tail -n +2 || true)"
  UDP_LISTEN="$(LC_ALL=C ss -H -lunp 2>/dev/null || LC_ALL=C ss -lunp 2>/dev/null | tail -n +2 || true)"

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
    if [[ "$port_part" == "80" || "$port_part" == "443" ]]; then
      if [[ "$line" != *"sniproxy"* ]] && (( SNIPROXY_RUNNING == 0 )); then
        CONFLICT_WEB+="${line}"$'\n'
      elif [[ "$line" == *"users:(("* && "$line" != *"sniproxy"* ]]; then
        CONFLICT_WEB+="${line}"$'\n'
      fi
      continue
    fi
    if [[ "$port_part" == "53" ]] || is_ssh_port "$port_part"; then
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
    if [[ "$port_part" == "53" || "$port_part" == "68" || "$port_part" == "546" ]] || is_ssh_port "$port_part"; then
      continue
    fi
    OTHER_LISTEN+="  [udp/${port_part}] ${line}"$'\n'
  done <<< "$UDP_LISTEN"

  if [[ -n "$CONFLICT_WEB" ]]; then
    echo "Error: TCP port 80 or 443 is already occupied by another service (sator-sniproxy needs ports 80 and 443):" >&2
    printf '%%s' "$CONFLICT_WEB" >&2
    echo "Stop or move that service to another port before deploying this Smart DNS kit." >&2
    exit 1
  fi

  if [[ -n "$OTHER_LISTEN" ]]; then
    echo "Warning: other external listening ports were detected on this VPS:" >&2
    printf '%%s' "$OTHER_LISTEN" >&2
    echo "Enabling UFW default-deny incoming will close ports not explicitly allowed in UFW (only SSH ${SSH_PORTS[*]}, 53, 80, 443 are opened by this script)." >&2
    if (( FORCE == 0 )); then
      echo "Allow needed ports in UFW first or re-run with --force if you want to proceed anyway." >&2
      exit 1
    fi
  fi
fi

if ! command -v ufw >/dev/null 2>&1; then
  echo "Installing ufw..."
  apt-get update && apt-get install -y ufw
fi

# 3. Check existing UFW rules for wide Anywhere / 0.0.0.0/0 / ::/0 permissions on 53, 80, or 443.
EXISTING_UFW="$(LC_ALL=C ufw status 2>/dev/null || true)"
WIDE_RULES="$(awk '
  /ALLOW/ && !/ALLOW OUT/ && !/sator-smart-dns/ && (/Anywhere/ || /0\.0\.0\.0\/0/ || /::\/0/) {
    split($0, parts, /ALLOW/)
    target = parts[1]
    if (target ~ /(^|[, ])(53|80|443)(\/|,| |$)/ || target ~ /Nginx|Apache|Caddy|WWW|Bind9|DNS/) {
      print "  " $0
    }
  }
' <<< "$EXISTING_UFW")"

if [[ -n "$WIDE_RULES" ]]; then
  echo "Warning: existing UFW rules allow wide public access to ports 53, 80, or 443:" >&2
  echo "$WIDE_RULES" >&2
  echo "A narrow rule for $ALLOWED_IP will NOT override an older 'Anywhere' allow rule!" >&2
  if (( FORCE == 0 )); then
    echo "Delete those wide UFW rules first (ufw status numbered / ufw delete <N>), or pass --force if intended." >&2
    exit 1
  fi
fi

echo "Keeping SSH (${SSH_PORTS[*]}) open and removing previous sator-smart-dns rules..."
for port in "${SSH_PORTS[@]}"; do
  ufw allow "${port}/tcp" >/dev/null
done

# Delete old sator-smart-dns rules in reverse numerical order (handles both [ 1]..[ 9] and [10+]).
declare -a OLD_RULES=()
while IFS= read -r num; do
  if [[ -n "$num" ]]; then
    OLD_RULES+=("$num")
  fi
done < <(LC_ALL=C ufw status numbered | sed -n 's/^\[ *\([0-9][0-9]*\)\].*sator-smart-dns.*/\1/p' | sort -rn)
if (( ${#OLD_RULES[@]} > 0 )); then
  for num in "${OLD_RULES[@]}"; do
    ufw --force delete "$num" >/dev/null
  done
fi

ufw default deny incoming
ufw default allow outgoing

ufw allow from "$ALLOWED_IP" to any port 53 proto udp comment "sator-smart-dns"
ufw allow from "$ALLOWED_IP" to any port 53 proto tcp comment "sator-smart-dns"
ufw allow from "$ALLOWED_IP" to any port 80 proto tcp comment "sator-smart-dns"
ufw allow from "$ALLOWED_IP" to any port 443 proto tcp comment "sator-smart-dns"

ufw --force enable

# 4. Verify final UFW policy: rules for ALLOWED_IP exist and port 53 is never open to Anywhere.
FINAL_UFW="$(LC_ALL=C ufw status)"
if ! grep -Fq "$ALLOWED_IP" <<< "$FINAL_UFW"; then
  echo "Error: UFW verification failed: expected rules for $ALLOWED_IP were not found in 'ufw status'." >&2
  exit 1
fi
WIDE_DNS_FINAL="$(awk '
  /ALLOW/ && !/ALLOW OUT/ && (/Anywhere/ || /0\.0\.0\.0\/0/ || /::\/0/) {
    split($0, parts, /ALLOW/)
    target = parts[1]
    if (target ~ /(^|[, ])53(\/|,| |$)/ || target ~ /Bind9|DNS/) {
      print "  " $0
    }
  }
' <<< "$FINAL_UFW")"
if [[ -n "$WIDE_DNS_FINAL" ]]; then
  echo "Error: UFW verification failed: port 53 is still open to the world (open DNS resolver risk):" >&2
  echo "$WIDE_DNS_FINAL" >&2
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
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
