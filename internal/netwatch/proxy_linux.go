package netwatch

import (
	"net/http"
	"net/url"
)

// On Linux there is no single system proxy; the usual environment variables are honoured.
func SystemProxyInfo() ProxyInfo {
	req, _ := http.NewRequest("GET", "https://api.ipify.org", nil)
	u, _ := http.ProxyFromEnvironment(req)
	return ProxyInfo{URL: u}
}

func SystemProxy() *url.URL {
	return SystemProxyInfo().URL
}
