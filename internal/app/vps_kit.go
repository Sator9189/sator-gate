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

func validateVPSIPv4(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	addr, err := netip.ParseAddr(s)
	if err != nil || !addr.Is4() || addr.IsLoopback() || addr.IsUnspecified() || addr.IsMulticast() {
		return "", errors.New("укажите корректный внешний IPv4-адрес вашего VPS (например, 203.0.113.10)")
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
		if err != nil || !pfx.Addr().Is4() || pfx.Bits() < 16 || pfx.Addr().IsLoopback() || pfx.Addr().IsUnspecified() {
			return "", errors.New("некорректная подсеть домашнего IP: нужен IPv4 или маска от /16 до /32")
		}
		return pfx.Masked().String(), nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil || !addr.Is4() || addr.IsLoopback() || addr.IsUnspecified() || addr.IsMulticast() {
		return "", errors.New("укажите корректный домашний IPv4-адрес для правила файрвола")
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
	b.WriteString("no-resolv\n")
	b.WriteString("no-hosts\n")
	b.WriteString("domain-needed\n")
	b.WriteString("bogus-priv\n")
	b.WriteString("cache-size=2048\n")
	b.WriteString("server=1.1.1.1\n")
	b.WriteString("server=9.9.9.9\n\n")
	b.WriteString("# Selected AI & service domains routed to your VPS SNI-proxy:\n")
	for _, d := range domains {
		fmt.Fprintf(&b, "address=/%s/%s\n", d, vpsIP)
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
#   sudo bash setup-firewall.sh            # uses initial IP %s
#   sudo bash setup-firewall.sh 1.2.3.4    # updates allowed IP after home IP rotation

ALLOWED_IP="${1:-%s}"

if ! [[ "$ALLOWED_IP" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}(/(1[6-9]|2[0-9]|3[0-2]))?$ ]]; then
  echo "Error: invalid IPv4 or CIDR: $ALLOWED_IP" >&2
  exit 1
fi

if ! command -v ufw >/dev/null 2>&1; then
  echo "Installing ufw..."
  apt-get update && apt-get install -y ufw
fi

echo "Keeping SSH (22/tcp) open and removing previous sator-smart-dns rules..."
ufw allow OpenSSH >/dev/null 2>&1 || ufw allow 22/tcp >/dev/null 2>&1

# Delete old sator-smart-dns rules in reverse numerical order.
mapfile -t OLD_RULES < <(ufw status numbered | awk '/sator-smart-dns/ { gsub(/[\[\]]/, "", $1); print $1 }' | sort -rn)
for num in "${OLD_RULES[@]}"; do
  ufw --force delete "$num" >/dev/null 2>&1 || true
done

ufw default deny incoming
ufw default allow outgoing

ufw allow from "$ALLOWED_IP" to any port 53 proto udp comment "sator-smart-dns"
ufw allow from "$ALLOWED_IP" to any port 53 proto tcp comment "sator-smart-dns"
ufw allow from "$ALLOWED_IP" to any port 80 proto tcp comment "sator-smart-dns"
ufw allow from "$ALLOWED_IP" to any port 443 proto tcp comment "sator-smart-dns"

ufw --force enable
echo "Firewall updated. Ports 53, 80, 443 are open strictly for: $ALLOWED_IP"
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

STEP 2. Unpack on the VPS:
  ssh root@%s
  unzip -o sator-smart-dns-vps.zip -d sator-smart-dns
  cd sator-smart-dns

STEP 3. Lock down the firewall strictly to your home IP:
  sudo bash setup-firewall.sh %s

STEP 4. Free port 53 if Ubuntu systemd-resolved occupies it (optional):
  # Check if port 53 is busy:
  ss -lulpn | grep :53
  # If systemd-resolved listens on 127.0.0.53:53, disable its stub listener:
  # echo "DNSStubListener=no" | sudo tee -a /etc/systemd/resolved.conf
  # sudo systemctl restart systemd-resolved

STEP 5. Build and start sniproxy + dnsmasq:
  docker compose up -d --build

STEP 6. Set %s as the DNS server on your Mac or router:
  In SATOR Gate, switch Protection mode to "Split tunnel / Smart DNS",
  then open "Leak check" and verify the Route Map.

WHEN YOUR HOME IP CHANGES:
  Run on the VPS:
  sudo bash ~/sator-smart-dns/setup-firewall.sh <NEW_HOME_IP>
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

ШАГ 2. Распакуйте архив на сервере:
  ssh root@%s
  unzip -o sator-smart-dns-vps.zip -d sator-smart-dns
  cd sator-smart-dns

ШАГ 3. Закройте файрвол строго на ваш домашний IP:
  sudo bash setup-firewall.sh %s

ШАГ 4. Если на Ubuntu порт 53 занят службой systemd-resolved (проверьте):
  ss -lulpn | grep :53
  # Если порт 53 занят 127.0.0.53, отключите локальный stub-резолвер:
  # echo "DNSStubListener=no" | sudo tee -a /etc/systemd/resolved.conf
  # sudo systemctl restart systemd-resolved

ШАГ 5. Соберите и запустите sniproxy и dnsmasq:
  docker compose up -d --build

ШАГ 6. Укажите %s как DNS-сервер на Mac или в роутере:
  В SATOR Gate выберите режим «Раздельный туннель / Smart DNS»,
  откройте экран «Проверка» и проверьте «Карту маршрутов».

ЕСЛИ ДОМАШНИЙ IP СМЕНИЛСЯ:
  Обновите правило файрвола на VPS одной командой:
  sudo bash ~/sator-smart-dns/setup-firewall.sh <НОВЫЙ_ДОМАШНИЙ_IP>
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
	if strings.TrimSpace(dir) == "" {
		dir = DefaultProfileExportDir()
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", 0, err
	}
	path := filepath.Join(dir, "sator-smart-dns-vps.zip")
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return "", 0, err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return "", 0, err
	}
	return path, count, nil
}
