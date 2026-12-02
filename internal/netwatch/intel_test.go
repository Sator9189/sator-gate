package netwatch

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestEvaluateIntel(t *testing.T) {
	// 1. Datacenter IP in US -> high risk (datacenter)
	dc := EvaluateIntel(IPIntel{
		IP:        "1.2.3.4",
		Country:   "US",
		ISP:       "DigitalOcean, LLC",
		ASN:       "AS14061",
		Timezone:  "America/New_York",
		UTCOffset: -18000,
		HasOffset: true,
	}, "America/New_York", -18000)
	if dc.Risk != "high" || dc.RiskReason != "datacenter" || !dc.Hosting {
		t.Fatalf("expected datacenter high risk, got %+v", dc)
	}

	// 2. Clean residential ISP in US, but Mac is on Moscow UTC+3 -> medium risk (tz_mismatch)
	tz := EvaluateIntel(IPIntel{
		IP:        "5.6.7.8",
		Country:   "US",
		ISP:       "Comcast Cable Communications",
		ASN:       "AS7922",
		Timezone:  "America/New_York",
		UTCOffset: -18000,
		HasOffset: true,
	}, "Europe/Moscow", 10800)
	if tz.Risk != "medium" || tz.RiskReason != "tz_mismatch" || !tz.TZMismatch || tz.TZDiffHours != 8 {
		t.Fatalf("expected tz_mismatch medium risk (+8h), got %+v", tz)
	}

	// 3. Clean ISP in US, local timezone matches -> low risk
	clean := EvaluateIntel(IPIntel{
		IP:        "5.6.7.8",
		Country:   "US",
		ISP:       "Comcast Cable Communications",
		ASN:       "AS7922",
		Timezone:  "America/New_York",
		UTCOffset: -18000,
		HasOffset: true,
	}, "America/New_York", -18000)
	if clean.Risk != "low" || clean.RiskReason != "" || clean.TZMismatch {
		t.Fatalf("expected low risk, got %+v", clean)
	}

	// 4. Sanctioned jurisdiction (CN/RU) -> high risk (sanctioned)
	cn := EvaluateIntel(IPIntel{
		IP:        "120.85.1.1",
		Country:   "CN",
		ISP:       "China Telecom",
		Timezone:  "Asia/Shanghai",
		UTCOffset: 28800,
		HasOffset: true,
	}, "Asia/Shanghai", 28800)
	if cn.Risk != "high" || cn.RiskReason != "sanctioned" {
		t.Fatalf("expected sanctioned high risk, got %+v", cn)
	}

	// 5. All providers failed -> unknown risk (never low!)
	unk := EvaluateIntel(IPIntel{IP: "8.8.8.8"}, "Europe/Moscow", 10800)
	if unk.Risk != "unknown" || unk.RiskReason != "lookup_failed" {
		t.Fatalf("expected unknown risk when lookup fails, got %+v", unk)
	}
}

func TestIntelLookupFallbackAndCache(t *testing.T) {
	hits := 0
	s1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "down", http.StatusServiceUnavailable)
	}))
	defer s1.Close()

	s2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.Write([]byte(`{"country_code":"NL","org":"KPN B.V.","asn":"AS1136","timezone":"Europe/Amsterdam","utc_offset":"+0100"}`))
	}))
	defer s2.Close()

	intel := &Intel{
		cache: map[string]IPIntel{},
		sources: []intelSource{
			{name: "ipwho", url: s1.URL + "/%s"},
			{name: "ipapi", url: s2.URL + "/%s"},
		},
		localTZ: func() (string, int) { return "Europe/Amsterdam", 3600 },
	}

	got1 := intel.Lookup(context.Background(), "9.9.9.9", 2*time.Second)
	if got1.Country != "NL" || got1.ISP != "KPN B.V." || got1.Risk != "low" {
		t.Fatalf("unexpected lookup result: %+v", got1)
	}
	got2 := intel.Lookup(context.Background(), "9.9.9.9", 2*time.Second)
	if got2.ISP != "KPN B.V." || hits != 1 {
		t.Fatalf("expected cached lookup (hits=1), got hits=%d res=%+v", hits, got2)
	}
	// Reject invalid or private IPs without making any network call.
	for _, bad := range []string{"", "127.0.0.1", "192.168.1.1", "9.9.9.9/../../admin"} {
		if res := intel.Lookup(context.Background(), bad, time.Second); res.IP != "" {
			t.Fatalf("expected empty result for %q, got %+v", bad, res)
		}
	}
	if hits != 1 {
		t.Fatalf("unexpected network call on invalid/private IP: hits=%d", hits)
	}
}

func TestTrustScoreAndIPAPIIs(t *testing.T) {
	// Clean residential ISP via ipapi.is
	rawClean := []byte(`{
		"ip": "64.49.12.139",
		"is_datacenter": false,
		"is_vpn": false,
		"is_proxy": false,
		"is_tor": false,
		"is_abuser": false,
		"is_mobile": false,
		"company": {"name": "Comcast Cable", "type": "isp", "abuser_score": "0.0004 (Very Low)"},
		"asn": {"asn": 7922, "org": "Comcast Cable", "type": "isp", "abuser_score": "0.0012 (Low)"},
		"location": {"country_code": "US", "timezone": "America/New_York"}
	}`)
	parsed, ok := parseIPAPIIs(rawClean)
	if !ok {
		t.Fatal("parseIPAPIIs failed on valid clean payload")
	}
	parsed.IP = "64.49.12.139"
	nyLoc, _ := time.LoadLocation("America/New_York")
	_, nyOff := time.Now().In(nyLoc).Zone()
	resClean := EvaluateIntel(parsed, "America/New_York", nyOff)
	if resClean.NetworkType != "isp" || resClean.TrustScore != 100 || resClean.TrustLevel != "high" || resClean.Risk != "low" {
		t.Fatalf("unexpected clean trust result: %+v", resClean)
	}

	// Datacenter + VPN + Abuser + TZ mismatch -> low trust score
	rawBad := []byte(`{
		"ip": "185.12.4.9",
		"is_datacenter": true,
		"is_vpn": true,
		"is_proxy": false,
		"is_tor": false,
		"is_abuser": true,
		"company": {"name": "Hetzner Online GmbH", "type": "hosting", "abuser_score": "0.085 (High)"},
		"asn": {"asn": 24940, "org": "Hetzner Online GmbH", "type": "hosting"},
		"location": {"country_code": "DE", "timezone": "Europe/Berlin"}
	}`)
	parsedBad, ok := parseIPAPIIs(rawBad)
	if !ok {
		t.Fatal("parseIPAPIIs failed on datacenter payload")
	}
	parsedBad.IP = "185.12.4.9"
	parsedBad.HasOffset = true
	parsedBad.UTCOffset = 3600
	resBad := EvaluateIntel(parsedBad, "Asia/Tokyo", 32400)
	if !resBad.Hosting || !resBad.IsVPN || !resBad.IsAbuser || resBad.NetworkType != "hosting" {
		t.Fatalf("expected hosting/vpn/abuser flags, got %+v", resBad)
	}
	if resBad.TrustScore != 5 || resBad.TrustLevel != "low" || resBad.Risk != "high" {
		t.Fatalf("expected score=5 low trust, got %+v", resBad)
	}

	// Unknown lookup -> trustLevel unknown, score 0
	unk := EvaluateIntel(IPIntel{IP: "8.8.8.8"}, "UTC", 0)
	if unk.TrustLevel != "unknown" || unk.TrustScore != 0 {
		t.Fatalf("expected unknown trust, got %+v", unk)
	}
}
