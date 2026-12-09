package app

import (
	"bytes"
	"crypto/rand"
	"encoding/xml"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// MobileConfigOptions describes an Apple encrypted DNS configuration profile
// (com.apple.dnsSettings.managed) for macOS 11+ and iOS 14+.
type MobileConfigOptions struct {
	Preset    string // "cloudflare", "quad9", or "custom"
	ServerURL string // DoH https://... or DoT tls://hostname (used when Preset == "custom")
	Name      string // optional display name suffix
}

type dnsPresetSpec struct {
	Name            string
	Protocol        string // "HTTPS" or "TLS"
	ServerURL       string
	ServerName      string
	ServerAddresses []string
}

var dnsPresets = map[string]dnsPresetSpec{
	"cloudflare": {
		Name:            "Cloudflare DoH",
		Protocol:        "HTTPS",
		ServerURL:       "https://cloudflare-dns.com/dns-query",
		ServerAddresses: []string{"1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001"},
	},
	"quad9": {
		Name:            "Quad9 DoH",
		Protocol:        "HTTPS",
		ServerURL:       "https://dns.quad9.net/dns-query",
		ServerAddresses: []string{"9.9.9.9", "149.112.112.112", "2620:fe::fe", "2620:fe::9"},
	},
}

// resolveDNSSpec validates user options and returns a normalized Apple DNSSettings payload.
func resolveDNSSpec(opts MobileConfigOptions) (dnsPresetSpec, error) {
	preset := strings.ToLower(strings.TrimSpace(opts.Preset))
	if preset != "" && preset != "custom" {
		spec, ok := dnsPresets[preset]
		if !ok {
			return dnsPresetSpec{}, fmt.Errorf("unknown DNS preset: %s", preset)
		}
		if nm := strings.TrimSpace(opts.Name); nm != "" {
			spec.Name = nm
		}
		return spec, nil
	}

	raw := strings.TrimSpace(opts.ServerURL)
	if raw == "" {
		return dnsPresetSpec{}, errors.New("укажите адрес DoH (https://...) или DoT (tls://...)")
	}
	for _, r := range raw {
		if r <= 0x20 || r == 0x7f {
			return dnsPresetSpec{}, errors.New("адрес DNS не должен содержать пробелы или управляющие символы")
		}
	}

	lower := strings.ToLower(raw)
	if strings.HasPrefix(lower, "https://") {
		u, err := url.Parse(raw)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
			return dnsPresetSpec{}, errors.New("некорректный URL DoH: нужен формат https://host/dns-query")
		}
		host := u.Hostname()
		ip, ipErr := netip.ParseAddr(host)
		if ipErr != nil && !isValidDNSHost(host) {
			return dnsPresetSpec{}, errors.New("некорректный URL DoH: нужен формат https://host/dns-query")
		}
		name := strings.TrimSpace(opts.Name)
		if name == "" {
			name = "Smart DNS (" + host + ")"
		}
		spec := dnsPresetSpec{
			Name:      name,
			Protocol:  "HTTPS",
			ServerURL: u.String(),
		}
		if ipErr == nil {
			spec.ServerAddresses = []string{ip.String()}
		}
		return spec, nil
	}

	if strings.HasPrefix(lower, "tls://") {
		host := strings.TrimSpace(raw[len("tls://"):])
		host = strings.TrimSuffix(host, "/")
		if !isValidDNSHost(host) {
			return dnsPresetSpec{}, errors.New("некорректный адрес DoT: нужен формат tls://dns.example.com")
		}
		name := strings.TrimSpace(opts.Name)
		if name == "" {
			name = "Smart DNS DoT (" + host + ")"
		}
		return dnsPresetSpec{
			Name:       name,
			Protocol:   "TLS",
			ServerName: host,
		}, nil
	}

	return dnsPresetSpec{}, errors.New("поддерживаются только адреса DoH (https://...) и DoT (tls://...)")
}

func isValidDNSHost(h string) bool {
	if h == "" || len(h) > 253 || strings.Contains(h, "/") || strings.Contains(h, ":") {
		return false
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return false
	}
	labels := strings.Split(h, ".")
	if len(labels) < 2 {
		return false
	}
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 || lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
			return false
		}
		for i := 0; i < len(lbl); i++ {
			c := lbl[i]
			ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-'
			if !ok {
				return false
			}
		}
	}
	return true
}

func newUUIDv4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08X-%04X-%04X-%04X-%012X",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

func plistEscape(s string) string {
	var buf bytes.Buffer
	_ = xml.EscapeText(&buf, []byte(s))
	return buf.String()
}

// GenerateMobileConfig renders a signed-free local Apple .mobileconfig plist
// containing a single com.apple.dnsSettings.managed payload.
func GenerateMobileConfig(opts MobileConfigOptions) ([]byte, error) {
	spec, err := resolveDNSSpec(opts)
	if err != nil {
		return nil, err
	}
	outerUUID, err := newUUIDv4()
	if err != nil {
		return nil, err
	}
	innerUUID, err := newUUIDv4()
	if err != nil {
		return nil, err
	}

	var dnsSettings strings.Builder
	dnsSettings.WriteString("        <key>DNSProtocol</key>\n")
	dnsSettings.WriteString("        <string>" + plistEscape(spec.Protocol) + "</string>\n")
	if spec.ServerURL != "" {
		dnsSettings.WriteString("        <key>ServerURL</key>\n")
		dnsSettings.WriteString("        <string>" + plistEscape(spec.ServerURL) + "</string>\n")
	}
	if spec.ServerName != "" {
		dnsSettings.WriteString("        <key>ServerName</key>\n")
		dnsSettings.WriteString("        <string>" + plistEscape(spec.ServerName) + "</string>\n")
	}
	if len(spec.ServerAddresses) > 0 {
		dnsSettings.WriteString("        <key>ServerAddresses</key>\n")
		dnsSettings.WriteString("        <array>\n")
		for _, addr := range spec.ServerAddresses {
			dnsSettings.WriteString("          <string>" + plistEscape(addr) + "</string>\n")
		}
		dnsSettings.WriteString("        </array>\n")
	}

	displayName := "SATOR Gate: " + spec.Name
	xmlDoc := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>DNSSettings</key>
      <dict>
%s      </dict>
      <key>PayloadDescription</key>
      <string>Encrypted DNS settings generated locally by SATOR Gate</string>
      <key>PayloadDisplayName</key>
      <string>%s</string>
      <key>PayloadIdentifier</key>
      <string>dev.sator.gate.dns.%s</string>
      <key>PayloadType</key>
      <string>com.apple.dnsSettings.managed</string>
      <key>PayloadUUID</key>
      <string>%s</string>
      <key>PayloadVersion</key>
      <integer>1</integer>
    </dict>
  </array>
  <key>PayloadDescription</key>
  <string>Local DoH/DoT profile for macOS and iOS. Install manually via System Settings if desired.</string>
  <key>PayloadDisplayName</key>
  <string>%s</string>
  <key>PayloadIdentifier</key>
  <string>dev.sator.gate.smartdns.profile</string>
  <key>PayloadOrganization</key>
  <string>SATOR Gate</string>
  <key>PayloadRemovalDisallowed</key>
  <false/>
  <key>PayloadType</key>
  <string>Configuration</string>
  <key>PayloadUUID</key>
  <string>%s</string>
  <key>PayloadVersion</key>
  <integer>1</integer>
</dict>
</plist>
`, dnsSettings.String(), plistEscape(spec.Name), strings.ToLower(innerUUID), innerUUID, plistEscape(displayName), outerUUID)

	return []byte(xmlDoc), nil
}

// DefaultProfileExportDir picks ~/Downloads when available, falling back to app.Dir().
func DefaultProfileExportDir() string {
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		dl := filepath.Join(home, "Downloads")
		if st, err := os.Stat(dl); err == nil && st.IsDir() {
			return dl
		}
	}
	return Dir()
}

// SaveMobileConfig generates and writes sator-smart-dns.mobileconfig into dir
// (or DefaultProfileExportDir when dir is empty). It never applies the profile automatically.
func SaveMobileConfig(opts MobileConfigOptions, dir string) (string, error) {
	data, err := GenerateMobileConfig(opts)
	if err != nil {
		return "", err
	}
	if err := writeExportFileAtomic(dir, "sator-smart-dns.mobileconfig", data); err != nil {
		return "", err
	}
	if strings.TrimSpace(dir) == "" {
		dir = DefaultProfileExportDir()
	}
	return filepath.Join(dir, "sator-smart-dns.mobileconfig"), nil
}
