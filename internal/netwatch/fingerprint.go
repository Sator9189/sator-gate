// Package netwatch notices network changes and finds out the public IP and its country.
package netwatch

import (
	"net"
	"regexp"
	"runtime"
	"sort"
	"strings"
)

// Virtual adapters of VMs and containers come and go on their own;
// they must not count as "the network changed".
var skipIface = map[string]*regexp.Regexp{
	"darwin":  regexp.MustCompile(`^(lo|bridge|awdl|llw|anpi|ap|gif|stf|vmenet|vmnet)`),
	"windows": regexp.MustCompile(`(?i)loopback|vethernet|vmware|virtualbox|hyper-v|docker|wsl|bluetooth|npcap|vbox`),
	"linux":   regexp.MustCompile(`^(lo|docker|br-|veth|virbr|vmnet|vboxnet|lxc|lxd|cni|flannel|podman)`),
}

var tunnelIface = map[string]*regexp.Regexp{
	"darwin":  regexp.MustCompile(`^(utun|tun|tap|ppp|ipsec|wg)`),
	"windows": regexp.MustCompile(`(?i)(wintun|wireguard|tun|tap|ppp|sing|clash|mihomo|happ|amnezia|vpn|tailscale)`),
	"linux":   regexp.MustCompile(`^(tun|tap|wg|ppp|ipsec|tailscale|utun)`),
}

type ifaceAddr struct{ name, ip string }

func liveIfaceAddrs() ([]ifaceAddr, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var addrs []ifaceAddr
	for _, ifc := range ifs {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		as, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range as {
			if ipn, ok := a.(*net.IPNet); ok {
				addrs = append(addrs, ifaceAddr{ifc.Name, ipn.IP.String()})
			}
		}
	}
	return addrs, nil
}

// TunnelActive reports whether a local VPN tunnel interface with an active IPv4 or
// global IPv6 address is up. Built-in macOS system utun interfaces carry only fe80::
// link-local IPv6 and are ignored. Returns true on interface read error (fail-closed).
func TunnelActive() bool {
	addrs, err := liveIfaceAddrs()
	if err != nil {
		return true
	}
	return tunnelActiveIn(addrs, runtime.GOOS)
}

func tunnelActiveIn(addrs []ifaceAddr, goos string) bool {
	re := tunnelIface[goos]
	for _, a := range addrs {
		ip := net.ParseIP(a.ip)
		if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
			continue
		}
		if ip4 := ip.To4(); ip4 != nil {
			// 198.18.0.0/15 is used by Clash, Sing-box, Happ, Mihomo and Surge TUN adapters across OSes.
			if ip4[0] == 198 && (ip4[1] == 18 || ip4[1] == 19) {
				return true
			}
			if re != nil && re.MatchString(a.name) {
				return true
			}
			continue
		}
		if ip.IsGlobalUnicast() && re != nil && re.MatchString(a.name) {
			return true
		}
	}
	return false
}

// HasGlobalIPv6 reports whether any active non-loopback interface has a global IPv6 address.
// Returns true on interface read error so IPv6 probe failures stay fail-closed.
func HasGlobalIPv6() bool {
	addrs, err := liveIfaceAddrs()
	if err != nil {
		return true
	}
	return hasGlobalIPv6In(addrs)
}

func hasGlobalIPv6In(addrs []ifaceAddr) bool {
	for _, a := range addrs {
		ip := net.ParseIP(a.ip)
		if ip != nil && ip.To4() == nil && ip.IsGlobalUnicast() {
			return true
		}
	}
	return false
}

// Fingerprint describes the local network: every real interface that is up, with its IPv4.
// Turning a VPN on or off, or switching Wi-Fi, changes it.
func Fingerprint() string {
	addrs, err := liveIfaceAddrs()
	if err != nil {
		return "error"
	}
	fp := fingerprintOf(addrs, runtime.GOOS)
	pinfo := SystemProxyInfo()
	if p := pinfo.URL; p != nil && p.Host != "" {
		if fp != "" {
			fp += ","
		}
		if p.Scheme != "" {
			fp += "proxy=" + p.Scheme + "://" + p.Host
		} else {
			fp += "proxy=" + p.Host
		}
	}
	if pinfo.PAC != "" {
		if fp != "" {
			fp += ","
		}
		fp += "pac=" + pinfo.PAC
	}
	return fp
}

func fingerprintOf(addrs []ifaceAddr, goos string) string {
	skip := skipIface[goos]
	var parts []string
	for _, a := range addrs {
		ip := net.ParseIP(a.ip)
		if ip == nil || ip.To4() == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
			continue // IPv6 privacy addresses rotate by themselves; only IPv4 is stable
		}
		if skip != nil && skip.MatchString(a.name) {
			continue
		}
		parts = append(parts, a.name+"="+a.ip)
	}
	sort.Strings(parts)
	return strings.Join(parts, ",")
}
