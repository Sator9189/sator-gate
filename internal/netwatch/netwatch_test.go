package netwatch

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

func TestFingerprintFilters(t *testing.T) {
	addrs := []ifaceAddr{
		{"en0", "192.168.0.10"},
		{"utun6", "172.19.0.1"},
		{"utun0", "fe80::1"},          // IPv6: ignored
		{"bridge100", "192.168.64.1"}, // VM bridge: ignored
		{"en0", "169.254.3.3"},        // link-local: ignored
	}
	if got := fingerprintOf(addrs, "darwin"); got != "en0=192.168.0.10,utun6=172.19.0.1" {
		t.Fatalf("darwin: %q", got)
	}
	win := []ifaceAddr{{"Wi-Fi", "192.168.1.5"}, {"vEthernet (WSL)", "172.20.0.1"}, {"WireGuard Tunnel", "10.8.0.2"}}
	if got := fingerprintOf(win, "windows"); got != "Wi-Fi=192.168.1.5,WireGuard Tunnel=10.8.0.2" {
		t.Fatalf("windows: %q", got)
	}
	// Order of interfaces doesn't matter.
	if fingerprintOf([]ifaceAddr{{"a", "1.1.1.1"}, {"b", "2.2.2.2"}}, "linux") != fingerprintOf([]ifaceAddr{{"b", "2.2.2.2"}, {"a", "1.1.1.1"}}, "linux") {
		t.Fatal("not sorted")
	}
}

func TestParseScutil(t *testing.T) {
	out := `<dictionary> {
  ExceptionsList : <array> {
    0 : *.local
  }
  HTTPEnable : 1
  HTTPPort : 7890
  HTTPProxy : 127.0.0.1
  HTTPSEnable : 1
  HTTPSPort : 7890
  HTTPSProxy : 127.0.0.1
}`
	if u := parseScutil(out); u == nil || u.String() != "http://127.0.0.1:7890" {
		t.Fatalf("got %v", u)
	}
	if u := parseScutil("<dictionary> {\n  SOCKSEnable : 1\n  SOCKSProxy : 127.0.0.1\n  SOCKSPort : 1080\n}"); u == nil || u.String() != "socks5://127.0.0.1:1080" {
		t.Fatalf("socks: %v", u)
	}
	if u := parseScutil("<dictionary> {\n  HTTPEnable : 0\n}"); u != nil {
		t.Fatalf("disabled: %v", u)
	}
}

func TestParseWinProxy(t *testing.T) {
	cases := map[string]string{
		"127.0.0.1:10809":                          "http://127.0.0.1:10809",
		"http=127.0.0.1:8080;https=127.0.0.1:8443": "http://127.0.0.1:8443",
		"socks=127.0.0.1:1080":                     "socks5://127.0.0.1:1080",
	}
	for in, want := range cases {
		if u := parseWinProxy(true, in); u == nil || u.String() != want {
			t.Errorf("%q -> %v, want %s", in, u, want)
		}
	}
	if parseWinProxy(false, "127.0.0.1:1") != nil || parseWinProxy(true, "") != nil {
		t.Error("disabled/empty must be nil")
	}
}

func TestParseScutilAndWinProxyPAC(t *testing.T) {
	pacOnly := `<dictionary> {
  ProxyAutoConfigEnable : 1
  ProxyAutoConfigURLString : http://127.0.0.1:7890/pac
}`
	info := parseScutilInfo(pacOnly)
	if info.URL != nil || info.PAC != "http://127.0.0.1:7890/pac" || !info.Active() {
		t.Fatalf("expected PAC URL without static proxy, got %+v", info)
	}

	inlinePAC := `<dictionary> {
  ProxyAutoConfigEnable : 1
  ProxyAutoConfigJavaScript : function FindProxyForURL(u, h) { return "DIRECT"; }
}`
	if got := parseScutilInfo(inlinePAC); got.PAC != "inline" {
		t.Fatalf("expected inline PAC marker, got %+v", got)
	}

	wpad := `<dictionary> {
  ProxyAutoDiscoveryEnable : 1
}`
	if got := parseScutilInfo(wpad); got.PAC != "wpad" {
		t.Fatalf("expected wpad marker, got %+v", got)
	}

	both := `<dictionary> {
  HTTPSEnable : 1
  HTTPSProxy : 127.0.0.1
  HTTPSPort : 7890
  ProxyAutoConfigEnable : 1
  ProxyAutoConfigURLString : https://corp.example/proxy.pac
}`
	gotBoth := parseScutilInfo(both)
	if gotBoth.URL == nil || gotBoth.URL.String() != "http://127.0.0.1:7890" || gotBoth.PAC != "https://corp.example/proxy.pac" {
		t.Fatalf("expected both static proxy and PAC, got %+v", gotBoth)
	}

	winPAC := parseWinProxyInfo(false, "127.0.0.1:7890", "http://127.0.0.1:10809/pac?t=1")
	if winPAC.URL != nil || winPAC.PAC != "http://127.0.0.1:10809/pac?t=1" || !winPAC.Active() {
		t.Fatalf("expected Windows PAC with disabled static proxy, got %+v", winPAC)
	}
}

func TestPublicIPDetectsLateDisagreement(t *testing.T) {
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "<html>nope") }))
	defer bad.Close()
	lateDisagree := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(150 * time.Millisecond)
		fmt.Fprint(w, "95.24.1.1")
	}))
	defer lateDisagree.Close()
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Connection") != "close" && !r.Close {
			t.Error("keep-alive must be off")
		}
		fmt.Fprint(w, "64.137.54.87\n")
	}))
	defer good.Close()
	good2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "64.137.54.87") }))
	defer good2.Close()

	// Two fast agreements + one slower disagreeing answer: must catch the disagreement.
	r, err := PublicIP(context.Background(), []string{bad.URL, lateDisagree.URL, good.URL, good2.URL}, 2*time.Second, false, 2)
	if err != nil || r.IP != "64.137.54.87" || r.Confirmed(2) || len(r.Others) != 1 || r.Others[0] != "95.24.1.1" {
		t.Fatalf("late disagreement must be caught: %+v %v", r, err)
	}
	// When all responding services agree (ignoring invalid responses): confirmed.
	r, err = PublicIP(context.Background(), []string{bad.URL, good.URL, good2.URL}, 2*time.Second, false, 2)
	if err != nil || r.IP != "64.137.54.87" || !r.Confirmed(2) || len(r.Others) != 0 {
		t.Fatalf("expected confirmed consensus, got %+v %v", r, err)
	}
	// IPv4 answers don't count as IPv6.
	if _, err := PublicIP(context.Background(), []string{good.URL}, time.Second, true, 1); err != ErrOffline {
		t.Fatalf("v4 answer accepted as v6: %v", err)
	}
	if _, err := PublicIP(context.Background(), []string{bad.URL}, time.Second, false, 1); err != ErrOffline {
		t.Fatalf("all bad: %v", err)
	}
}

func TestPublicIPDirectBypassesSystemProxy(t *testing.T) {
	directTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "95.165.12.44")
	}))
	defer directTarget.Close()

	fakeProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "198.51.100.77")
	}))
	defer fakeProxy.Close()

	proxyURL, err := url.Parse(fakeProxy.URL)
	if err != nil {
		t.Fatal(err)
	}
	prev := systemProxy
	systemProxy = func() *url.URL { return proxyURL }
	defer func() { systemProxy = prev }()

	// Regular PublicIP honors the active system proxy (HTTP target over HTTP proxy).
	viaProxy, err := PublicIP(context.Background(), []string{directTarget.URL}, 2*time.Second, false, 1)
	if err != nil || viaProxy.IP != "198.51.100.77" {
		t.Fatalf("expected PublicIP to go via system proxy (198.51.100.77), got %+v err=%v", viaProxy, err)
	}

	// PublicIPDirect must bypass systemProxy and reach directTarget directly.
	directRes, err := PublicIPDirect(context.Background(), []string{directTarget.URL}, 2*time.Second, false, 1)
	if err != nil || directRes.IP != "95.165.12.44" {
		t.Fatalf("expected PublicIPDirect to bypass proxy and return 95.165.12.44, got %+v err=%v", directRes, err)
	}
}

// TestChangesStarts makes sure the OS subscription opens and closes cleanly.
func TestChangesStarts(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	ch := Changes(ctx)
	select {
	case <-ch: // a change happened to arrive, fine
	case <-time.After(200 * time.Millisecond):
	}
	cancel()
}

func TestNormMAC(t *testing.T) {
	if normMAC("50:ff:20:1:2:3") != "50:ff:20:01:02:03" || normMAC("00:00:00:00:00:00") != "" || normMAC("(incomplete)") != "" {
		t.Fatal("normMAC")
	}
}

// TestNetworkIDLive only checks that it doesn't crash; CI runners may have no ARP entry.
func TestNetworkIDLive(t *testing.T) {
	t.Logf("network id: %q, dns resolver: %q", NetworkID(), DNSResolver(context.Background()))
}

func TestGeoCountryParallelFastWinner(t *testing.T) {
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(3 * time.Second):
			_, _ = w.Write([]byte("DE"))
		}
	}))
	defer slow.Close()

	fast := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ip":"64.49.12.139","country":"US"}`))
	}))
	defer fast.Close()

	prev := geoServices
	geoServices = []string{slow.URL + "/%s", slow.URL + "/%s", fast.URL + "/%s"}
	defer func() { geoServices = prev }()

	start := time.Now()
	got := NewGeo().Country(context.Background(), "64.49.12.139", 4*time.Second)
	elapsed := time.Since(start)
	if got != "US" {
		t.Fatalf("expected US from fast geo provider, got %q", got)
	}
	if elapsed > 1500*time.Millisecond {
		t.Fatalf("expected parallel geo lookup to finish quickly, took %v", elapsed)
	}
}

func TestPublicIPQuorumGraceDoesNotWaitForDeadStraggler(t *testing.T) {
	fast := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("64.49.12.139\n"))
	}))
	defer fast.Close()

	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(6 * time.Second):
			_, _ = w.Write([]byte("64.49.12.139\n"))
		}
	}))
	defer slow.Close()

	prev := systemProxy
	systemProxy = func() *url.URL { return nil }
	defer func() { systemProxy = prev }()

	start := time.Now()
	res, err := PublicIP(context.Background(), []string{fast.URL, fast.URL, slow.URL}, 6*time.Second, false, 2)
	elapsed := time.Since(start)
	if err != nil || res.IP != "64.49.12.139" || res.Votes != 2 {
		t.Fatalf("expected 64.49.12.139 with 2 votes, got %+v err=%v", res, err)
	}
	if elapsed > 3*time.Second {
		t.Fatalf("expected PublicIP to finish after quorum grace (~1.5s), took %v", elapsed)
	}
}

func TestTunnelActiveInterfaces(t *testing.T) {
	for _, c := range []struct {
		os, name, ip string
		want         bool
	}{
		{"darwin", "utun0", "fe80::1", false},
		{"darwin", "utun8", "10.0.0.1", true},
		{"darwin", "utun8", "2001:db8::1", true},
		{"darwin", "en0", "192.168.1.2", false},
		{"darwin", "en0", "2001:db8::1", false},
		{"windows", "WireGuard", "10.1.1.1", true},
		{"linux", "wg0", "10.1.1.1", true},
		{"linux", "adapter", "198.19.0.5", true},
	} {
		if tunnelActiveIn([]ifaceAddr{{c.name, c.ip}}, c.os) != c.want {
			t.Errorf("unexpected tunnel status for %v", c)
		}
	}
}

func TestHasGlobalIPv6(t *testing.T) {
	for _, c := range []struct {
		ip   string
		want bool
	}{
		{"192.168.1.2", false},
		{"::1", false},
		{"fe80::1", false},
		{"ff02::1", false},
		{"2001:db8::1", true},
		{"fd00::1", true},
	} {
		if got := hasGlobalIPv6In([]ifaceAddr{{"en0", c.ip}}); got != c.want {
			t.Errorf("hasGlobalIPv6In(%q) = %v, want %v", c.ip, got, c.want)
		}
	}
}
