package netwatch

import (
	"net/url"

	"golang.org/x/sys/windows/registry"
)

func SystemProxyInfo() ProxyInfo {
	k, err := registry.OpenKey(registry.CURRENT_USER,
		`Software\Microsoft\Windows\CurrentVersion\Internet Settings`, registry.QUERY_VALUE)
	if err != nil {
		return ProxyInfo{}
	}
	defer k.Close()
	enabled, _, _ := k.GetIntegerValue("ProxyEnable")
	server, _, _ := k.GetStringValue("ProxyServer")
	autoURL, _, _ := k.GetStringValue("AutoConfigURL")
	return parseWinProxyInfo(enabled == 1, server, autoURL)
}

func SystemProxy() *url.URL {
	return SystemProxyInfo().URL
}
