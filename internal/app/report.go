package app

import (
	"bufio"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"runtime"
	"strings"
)

var (
	ipv4Re      = regexp.MustCompile(`\b\d{1,3}(\.\d{1,3}){3}(/\d+)?\b`)
	ipv6Cand    = regexp.MustCompile(`[0-9a-fA-F:]{2,}(/\d{1,3})?`)
	macRe       = regexp.MustCompile(`\b[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}\b`)
	clockRe     = regexp.MustCompile(`^\d{2}:\d{2}(:\d{2})?$`)
	tgBotURLRe  = regexp.MustCompile(`(?i)/bot[^/\s"']+/`)
	tgTokenRe   = regexp.MustCompile(`\b\d{5,}:[A-Za-z0-9_-]{16,}\b`)
	bearerRe    = regexp.MustCompile(`(?i)\b(bearer\s+)[A-Za-z0-9._~+/=-]{16,}`)
)

// Mask hides IPv4, IPv6 (including compressed forms like 2001:db8::1), MAC
// addresses and credentials (such as Telegram bot tokens) before logs leave the machine.
func Mask(s string) string {
	s = tgBotURLRe.ReplaceAllString(s, "/bot<redacted>/")
	s = tgTokenRe.ReplaceAllString(s, "<redacted-token>")
	s = bearerRe.ReplaceAllString(s, "${1}<redacted>")
	s = macRe.ReplaceAllString(s, "xx:xx:xx:xx:xx:xx")
	s = ipv6Cand.ReplaceAllStringFunc(s, func(m string) string {
		if !strings.Contains(m, ":") || clockRe.MatchString(m) {
			return m
		}
		trimmed := strings.Trim(m, ":")
		if trimmed == "" && !strings.Contains(m, "::") {
			return m
		}
		if strings.Contains(m, "/") {
			if p, err := netip.ParsePrefix(m); err == nil && p.Addr().Is6() {
				return "x:x::x"
			}
		}
		if a, err := netip.ParseAddr(m); err == nil && a.Is6() {
			return "x:x::x"
		}
		// Handle trailing punctuation attached to a prefix/address (e.g. "2001:db8::1:")
		clean := strings.TrimRight(m, ":")
		if a, err := netip.ParseAddr(clean); err == nil && a.Is6() {
			return "x:x::x" + m[len(clean):]
		}
		return m
	})
	return ipv4Re.ReplaceAllString(s, "x.x.x.x")
}

func lastLines(path string, n int) []string {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var lines []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		lines = append(lines, sc.Text())
		if len(lines) > n {
			lines = lines[1:]
		}
	}
	return lines
}

// MaskedReport builds a local text diagnostic report with IPs and MACs masked.
func MaskedReport(version string) string {
	log := Mask(strings.Join(lastLines(LogPath(), 40), "\n"))
	if len(log) > 4000 {
		log = log[len(log)-4000:]
	}
	return fmt.Sprintf("SATOR Gate %s (%s/%s)\n\nLog (addresses masked):\n%s\n",
		version, runtime.GOOS, runtime.GOARCH, log)
}

// ReportURL opens a clean GitHub issue template without embedding raw logs in the URL.
func ReportURL(version string) string {
	body := fmt.Sprintf("**Что случилось**\n\n<!-- опишите проблему и при необходимости вставьте маскированный журнал -->\n\n"+
		"**Система**\n\nSATOR Gate %s · %s/%s\n",
		version, runtime.GOOS, runtime.GOARCH)
	return RepoURL + "/issues/new?" + url.Values{"title": {""}, "body": {body}}.Encode()
}
