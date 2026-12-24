package netwatch

import (
	"bufio"
	"net/url"
	"strings"
)

// The public IP has to be measured the way the protected apps reach the internet.
// Desktop apps (Electron, Chromium) use the system proxy, and many VPN clients
// (v2rayN, Hiddify, Clash) work exactly as a system proxy, switched on and off
// at runtime. Go doesn't read the system proxy, so it is read here on every check.

// ProxyInfo describes the OS proxy configuration, including PAC / WPAD auto-proxy
// settings that Go's HTTP transport cannot evaluate on its own.
type ProxyInfo struct {
	URL *url.URL // explicit HTTP, HTTPS or SOCKS5 proxy, if enabled
	PAC string   // PAC URL (or "inline" / "wpad") when auto-proxy is active
}

// Active reports whether either an explicit system proxy or auto-proxy (PAC) is enabled.
func (p ProxyInfo) Active() bool { return p.URL != nil || p.PAC != "" }

// parseScutil reads `scutil --proxy` output (macOS).
func parseScutil(out string) *url.URL {
	return parseScutilInfo(out).URL
}

// parseScutilInfo reads both static proxies and PAC / WPAD settings from `scutil --proxy` (macOS).
func parseScutilInfo(out string) ProxyInfo {
	kv := map[string]string{}
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), " : ")
		if ok {
			kv[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	var info ProxyInfo
	switch {
	case kv["HTTPSEnable"] == "1" && kv["HTTPSProxy"] != "":
		info.URL = &url.URL{Scheme: "http", Host: hostPort(kv["HTTPSProxy"], kv["HTTPSPort"], "443")}
	case kv["SOCKSEnable"] == "1" && kv["SOCKSProxy"] != "":
		info.URL = &url.URL{Scheme: "socks5", Host: hostPort(kv["SOCKSProxy"], kv["SOCKSPort"], "1080")}
	case kv["HTTPEnable"] == "1" && kv["HTTPProxy"] != "":
		info.URL = &url.URL{Scheme: "http", Host: hostPort(kv["HTTPProxy"], kv["HTTPPort"], "80")}
	}
	if kv["ProxyAutoConfigEnable"] == "1" {
		switch {
		case kv["ProxyAutoConfigURLString"] != "":
			info.PAC = kv["ProxyAutoConfigURLString"]
		case kv["ProxyAutoConfigJavaScript"] != "":
			info.PAC = "inline"
		default:
			info.PAC = "pac"
		}
	} else if kv["ProxyAutoDiscoveryEnable"] == "1" {
		info.PAC = "wpad"
	}
	return info
}

// parseWinProxy reads the Internet Settings ProxyServer value (Windows):
// "host:port" for all protocols, or "http=h:p;https=h:p;socks=h:p".
func parseWinProxy(enabled bool, server string) *url.URL {
	server = strings.TrimSpace(server)
	if !enabled || server == "" {
		return nil
	}
	if !strings.Contains(server, "=") {
		if u, err := url.Parse("http://" + strings.TrimPrefix(server, "http://")); err == nil {
			return u
		}
		return nil
	}
	parts := map[string]string{}
	for _, p := range strings.Split(server, ";") {
		if k, v, ok := strings.Cut(p, "="); ok {
			parts[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
		}
	}
	if v := parts["https"]; v != "" {
		return &url.URL{Scheme: "http", Host: v}
	}
	if v := parts["socks"]; v != "" {
		return &url.URL{Scheme: "socks5", Host: v}
	}
	if v := parts["http"]; v != "" {
		return &url.URL{Scheme: "http", Host: v}
	}
	return nil
}

// parseWinProxyInfo reads both static ProxyServer and PAC AutoConfigURL settings (Windows).
// Windows enables WPAD AutoDetect out of the box on fresh installs, so only an explicit
// AutoConfigURL counts as an active PAC script here.
func parseWinProxyInfo(enabled bool, server, autoConfigURL string) ProxyInfo {
	return ProxyInfo{
		URL: parseWinProxy(enabled, server),
		PAC: strings.TrimSpace(autoConfigURL),
	}
}

func hostPort(host, port, def string) string {
	if port == "" || port == "0" {
		port = def
	}
	return host + ":" + port
}
