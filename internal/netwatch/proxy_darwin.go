package netwatch

import (
	"net/url"
	"os/exec"
)

func SystemProxyInfo() ProxyInfo {
	out, err := exec.Command("/usr/sbin/scutil", "--proxy").Output()
	if err != nil {
		return ProxyInfo{}
	}
	return parseScutilInfo(string(out))
}

func SystemProxy() *url.URL {
	return SystemProxyInfo().URL
}
