package netwatch

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// IPIntel holds anti-ban intelligence for an egress IP: ISP/ASN reputation,
// hosting/datacenter/VPN/proxy/Tor/abuse signals, trust score (0-100), and
// timezone alignment against the local OS.
type IPIntel struct {
	IP            string  `json:"ip,omitempty"`
	Country       string  `json:"country,omitempty"`
	ISP           string  `json:"isp,omitempty"`
	ASN           string  `json:"asn,omitempty"`
	Source        string  `json:"source,omitempty"`
	Timezone      string  `json:"timezone,omitempty"`
	UTCOffset     int     `json:"utcOffset,omitempty"`
	HasOffset     bool    `json:"-"`
	Hosting       bool    `json:"hosting,omitempty"`
	NetworkType   string  `json:"networkType,omitempty"` // isp, mobile, business, hosting
	IsVPN         bool    `json:"isVpn,omitempty"`
	IsProxy       bool    `json:"isProxy,omitempty"`
	IsTor         bool    `json:"isTor,omitempty"`
	IsAbuser      bool    `json:"isAbuser,omitempty"`
	AbuseScore    float64 `json:"abuseScore,omitempty"`
	TrustScore    int     `json:"trustScore,omitempty"`
	TrustLevel    string  `json:"trustLevel,omitempty"` // high, medium, low, unknown
	Risk          string  `json:"risk,omitempty"`       // low, medium, high, unknown
	RiskReason    string  `json:"riskReason,omitempty"` // sanctioned, datacenter, tor, proxy, abuser, vpn, tz_mismatch, lookup_failed
	LocalTimezone string  `json:"localTimezone,omitempty"`
	LocalOffset   int     `json:"localOffset,omitempty"`
	TZMismatch    bool    `json:"tzMismatch,omitempty"`
	TZDiffHours   int     `json:"tzDiffHours,omitempty"`
}

// HighRiskCountries lists jurisdictions commonly blocked by Anthropic / OpenAI / Google AI.
var HighRiskCountries = map[string]bool{
	"RU": true, "BY": true, "CN": true, "HK": true, "MO": true,
	"IR": true, "KP": true, "SY": true, "CU": true, "VE": true,
}

var hostingKeywords = []string{
	"hetzner", "digitalocean", "ovh", "vultr", "linode", "akamai connected cloud",
	"contabo", "aeza", "m247", "datacamp", "cdn77", "leaseweb", "choopa",
	"amazon", "aws", "google cloud", "microsoft azure", "azure", "oracle cloud",
	"alibaba", "tencent", "scaleway", "stark industries", "pq hosting", "hostinger",
	"kamatera", "upcloud", "ionos", "rackspace", "softlayer", "ibm cloud",
	"choopa", "cogent", "frantech", "buyvm", "datacenter", "data center",
	"hosting", "vps", "colocation", "cloud", "dedicated server",
}

// IsHostingOrg reports whether the ISP/organization string looks like a datacenter or VPS provider.
func IsHostingOrg(isp string) bool {
	s := strings.ToLower(strings.TrimSpace(isp))
	if s == "" {
		return false
	}
	for _, kw := range hostingKeywords {
		if strings.Contains(s, kw) {
			return true
		}
	}
	return false
}

// LocalTimezone returns the system's IANA timezone name (best effort) and current UTC offset in seconds.
func LocalTimezone() (string, int) {
	now := time.Now()
	abbr, offset := now.Zone()
	if target, err := os.Readlink("/etc/localtime"); err == nil {
		if idx := strings.Index(target, "zoneinfo/"); idx >= 0 {
			if name := strings.TrimSpace(target[idx+len("zoneinfo/"):]); name != "" {
				return name, offset
			}
		}
	}
	if loc := now.Location().String(); loc != "" && loc != "Local" {
		return loc, offset
	}
	return abbr, offset
}

// EvaluateIntel fills Hosting, TZMismatch, Risk and RiskReason based on IP metadata and local timezone.
func EvaluateIntel(in IPIntel, localTZ string, localOffset int) IPIntel {
	in.Country = strings.ToUpper(strings.TrimSpace(in.Country))
	in.LocalTimezone = localTZ
	in.LocalOffset = localOffset
	if !in.Hosting && IsHostingOrg(in.ISP) {
		in.Hosting = true
	}
	if in.NetworkType == "" {
		if in.Hosting {
			in.NetworkType = "hosting"
		} else if in.ISP != "" {
			in.NetworkType = "isp"
		}
	}
	if in.HasOffset {
		diffSec := in.LocalOffset - in.UTCOffset
		absHours := int(math.Round(math.Abs(float64(diffSec)) / 3600.0))
		if absHours > 2 {
			in.TZMismatch = true
			in.TZDiffHours = int(math.Round(float64(diffSec) / 3600.0))
		}
	} else if in.Timezone != "" {
		if loc, err := time.LoadLocation(in.Timezone); err == nil {
			_, ipOff := time.Now().In(loc).Zone()
			in.UTCOffset = ipOff
			in.HasOffset = true
			diffSec := in.LocalOffset - ipOff
			absHours := int(math.Round(math.Abs(float64(diffSec)) / 3600.0))
			if absHours > 2 {
				in.TZMismatch = true
				in.TZDiffHours = int(math.Round(float64(diffSec) / 3600.0))
			}
		}
	}

	switch {
	case in.Country == "" && in.ISP == "" && in.Timezone == "":
		in.Risk = "unknown"
		in.RiskReason = "lookup_failed"
	case HighRiskCountries[in.Country]:
		in.Risk = "high"
		in.RiskReason = "sanctioned"
	case in.IsTor:
		in.Risk = "high"
		in.RiskReason = "tor"
	case in.IsProxy:
		in.Risk = "high"
		in.RiskReason = "proxy"
	case in.IsAbuser:
		in.Risk = "high"
		in.RiskReason = "abuser"
	case in.Hosting:
		in.Risk = "high"
		in.RiskReason = "datacenter"
	case in.TZMismatch:
		in.Risk = "medium"
		in.RiskReason = "tz_mismatch"
	case in.IsVPN:
		in.Risk = "medium"
		in.RiskReason = "vpn"
	case in.IP != "":
		in.Risk = "low"
		in.RiskReason = ""
	}

	if in.Risk == "unknown" || in.IP == "" {
		in.TrustScore = 0
		in.TrustLevel = "unknown"
	} else {
		score := 100
		if HighRiskCountries[in.Country] {
			score -= 60
		}
		if in.IsTor {
			score -= 55
		}
		if in.IsProxy {
			score -= 35
		}
		if in.Hosting {
			score -= 35
		}
		if in.IsVPN {
			score -= 20
		}
		if in.IsAbuser || in.AbuseScore >= 0.05 {
			score -= 25
		} else if in.AbuseScore >= 0.01 {
			score -= 12
		}
		if in.TZMismatch {
			score -= 15
		}
		if HighRiskCountries[in.Country] && score > 35 {
			score = 35
		}
		if score < 0 {
			score = 0
		}
		if score > 100 {
			score = 100
		}
		in.TrustScore = score
		switch {
		case score >= 80:
			in.TrustLevel = "high"
		case score >= 50:
			in.TrustLevel = "medium"
		default:
			in.TrustLevel = "low"
		}
	}
	return in
}

type intelSource struct {
	name string
	url  string
}

var defaultIntelSources = []intelSource{
	{name: "ipapiis", url: "https://api.ipapi.is/?q=%s"},
	{name: "ipwho", url: "https://ipwho.is/%s"},
	{name: "ipapi", url: "https://ipapi.co/%s/json/"},
	{name: "ipinfo", url: "https://ipinfo.io/%s/json"},
}

// Intel looks up and caches IP reputation and timezone metadata.
type Intel struct {
	mu      sync.Mutex
	cache   map[string]IPIntel
	sources []intelSource
	localTZ func() (string, int)
}

func NewIntel() *Intel {
	return &Intel{
		cache:   map[string]IPIntel{},
		sources: defaultIntelSources,
		localTZ: LocalTimezone,
	}
}

// Cached returns cached intelligence for ip without network I/O.
func (in *Intel) Cached(ip string) (IPIntel, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil || !addr.IsGlobalUnicast() || addr.IsPrivate() {
		return IPIntel{}, false
	}
	ip = addr.String()
	in.mu.Lock()
	cached, ok := in.cache[ip]
	in.mu.Unlock()
	if !ok {
		return IPIntel{}, false
	}
	localName, localOff := in.localTZ()
	return EvaluateIntel(cached, localName, localOff), true
}

// Lookup fetches (or returns cached) intelligence for ip and re-evaluates timezone against current OS time.
func (in *Intel) Lookup(ctx context.Context, ip string, timeout time.Duration) IPIntel {
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil || !addr.IsGlobalUnicast() || addr.IsPrivate() {
		return IPIntel{}
	}
	ip = addr.String()
	in.mu.Lock()
	cached, ok := in.cache[ip]
	in.mu.Unlock()
	localName, localOff := in.localTZ()
	if ok {
		return EvaluateIntel(cached, localName, localOff)
	}

	c := client(SystemProxy(), timeout, "tcp")
	lookupCtx, cancelAll := context.WithTimeout(ctx, timeout)
	defer cancelAll()
	var meta IPIntel
	for _, src := range in.sources {
		if lookupCtx.Err() != nil {
			break
		}
		parsed, ok := fetchIntelSource(lookupCtx, c, src.name, fmt.Sprintf(src.url, ip))
		if ok {
			meta = parsed
			meta.IP = ip
			meta.Source = src.name
			break
		}
	}
	if meta.IP == "" {
		meta.IP = ip
		return EvaluateIntel(meta, localName, localOff)
	}
	in.mu.Lock()
	in.cache[ip] = meta
	in.mu.Unlock()
	return EvaluateIntel(meta, localName, localOff)
}

func fetchIntelSource(ctx context.Context, c *http.Client, kind, u string) (IPIntel, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return IPIntel{}, false
	}
	req.Header.Set("User-Agent", "curl/8.7.1")
	resp, err := c.Do(req)
	if err != nil {
		return IPIntel{}, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return IPIntel{}, false
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 8192))
	if err != nil {
		return IPIntel{}, false
	}
	switch kind {
	case "ipapiis":
		return parseIPAPIIs(b)
	case "ipwho":
		return parseIPWho(b)
	case "ipapi":
		return parseIPAPI(b)
	case "ipinfo":
		return parseIPInfo(b)
	default:
		return IPIntel{}, false
	}
}

func parseAbuseScore(s string) float64 {
	fields := strings.Fields(strings.TrimSpace(s))
	if len(fields) == 0 {
		return 0
	}
	v, err := strconv.ParseFloat(fields[0], 64)
	if err != nil || v < 0 {
		return 0
	}
	return v
}

func parseIPAPIIs(b []byte) (IPIntel, bool) {
	var j struct {
		IP           string `json:"ip"`
		Error        string `json:"error"`
		IsDatacenter bool   `json:"is_datacenter"`
		IsVPN        bool   `json:"is_vpn"`
		IsProxy      bool   `json:"is_proxy"`
		IsTor        bool   `json:"is_tor"`
		IsAbuser     bool   `json:"is_abuser"`
		IsMobile     bool   `json:"is_mobile"`
		Company      struct {
			Name        string `json:"name"`
			Type        string `json:"type"`
			AbuserScore string `json:"abuser_score"`
		} `json:"company"`
		ASN struct {
			ASN         int    `json:"asn"`
			Org         string `json:"org"`
			Type        string `json:"type"`
			AbuserScore string `json:"abuser_score"`
		} `json:"asn"`
		Location struct {
			CountryCode string `json:"country_code"`
			Timezone    string `json:"timezone"`
		} `json:"location"`
	}
	if err := json.Unmarshal(b, &j); err != nil || j.Error != "" || (j.Location.CountryCode == "" && j.Company.Name == "" && j.ASN.Org == "") {
		return IPIntel{}, false
	}
	isp := strings.TrimSpace(j.Company.Name)
	if isp == "" {
		isp = strings.TrimSpace(j.ASN.Org)
	}
	asn := ""
	if j.ASN.ASN > 0 {
		asn = fmt.Sprintf("AS%d", j.ASN.ASN)
	}
	ct := strings.ToLower(strings.TrimSpace(j.Company.Type))
	at := strings.ToLower(strings.TrimSpace(j.ASN.Type))
	hosting := j.IsDatacenter || ct == "hosting" || at == "hosting" || IsHostingOrg(isp) || IsHostingOrg(j.ASN.Org)
	netType := ""
	switch {
	case hosting:
		netType = "hosting"
	case j.IsMobile:
		netType = "mobile"
	case ct == "isp" || at == "isp":
		netType = "isp"
	case ct == "business" || at == "business":
		netType = "business"
	}
	abuse := parseAbuseScore(j.Company.AbuserScore)
	if a2 := parseAbuseScore(j.ASN.AbuserScore); a2 > abuse {
		abuse = a2
	}
	return IPIntel{
		Country:     strings.ToUpper(strings.TrimSpace(j.Location.CountryCode)),
		ISP:         isp,
		ASN:         asn,
		Timezone:    strings.TrimSpace(j.Location.Timezone),
		Hosting:     hosting,
		NetworkType: netType,
		IsVPN:       j.IsVPN,
		IsProxy:     j.IsProxy,
		IsTor:       j.IsTor,
		IsAbuser:    j.IsAbuser,
		AbuseScore:  abuse,
	}, true
}

func parseIPWho(b []byte) (IPIntel, bool) {
	var j struct {
		Success     bool   `json:"success"`
		CountryCode string `json:"country_code"`
		Connection  struct {
			ASN int    `json:"asn"`
			Org string `json:"org"`
			ISP string `json:"isp"`
		} `json:"connection"`
		Timezone struct {
			ID     string `json:"id"`
			Offset int    `json:"offset"`
		} `json:"timezone"`
	}
	if err := json.Unmarshal(b, &j); err != nil || !j.Success {
		return IPIntel{}, false
	}
	isp := strings.TrimSpace(j.Connection.ISP)
	if isp == "" {
		isp = strings.TrimSpace(j.Connection.Org)
	}
	asn := ""
	if j.Connection.ASN > 0 {
		asn = fmt.Sprintf("AS%d", j.Connection.ASN)
	}
	return IPIntel{
		Country:   strings.ToUpper(strings.TrimSpace(j.CountryCode)),
		ISP:       isp,
		ASN:       asn,
		Timezone:  strings.TrimSpace(j.Timezone.ID),
		UTCOffset: j.Timezone.Offset,
		HasOffset: j.Timezone.ID != "",
		Hosting:   IsHostingOrg(isp) || IsHostingOrg(j.Connection.Org),
	}, true
}

func parseIPAPI(b []byte) (IPIntel, bool) {
	var j struct {
		Error       bool   `json:"error"`
		CountryCode string `json:"country_code"`
		Org         string `json:"org"`
		ASN         string `json:"asn"`
		Timezone    string `json:"timezone"`
		UTCOffset   string `json:"utc_offset"` // e.g. "-0500", "+0300"
	}
	if err := json.Unmarshal(b, &j); err != nil || j.Error || j.CountryCode == "" {
		return IPIntel{}, false
	}
	off, hasOff := parseHHMMOffset(j.UTCOffset)
	return IPIntel{
		Country:   strings.ToUpper(strings.TrimSpace(j.CountryCode)),
		ISP:       strings.TrimSpace(j.Org),
		ASN:       strings.TrimSpace(j.ASN),
		Timezone:  strings.TrimSpace(j.Timezone),
		UTCOffset: off,
		HasOffset: hasOff,
		Hosting:   IsHostingOrg(j.Org),
	}, true
}

func parseIPInfo(b []byte) (IPIntel, bool) {
	var j struct {
		Country  string `json:"country"`
		Org      string `json:"org"` // e.g. "AS14061 DigitalOcean, LLC"
		Timezone string `json:"timezone"`
	}
	if err := json.Unmarshal(b, &j); err != nil || j.Country == "" {
		return IPIntel{}, false
	}
	asn, isp := "", strings.TrimSpace(j.Org)
	if strings.HasPrefix(isp, "AS") {
		if a, rest, ok := strings.Cut(isp, " "); ok {
			asn, isp = a, strings.TrimSpace(rest)
		}
	}
	return IPIntel{
		Country:  strings.ToUpper(strings.TrimSpace(j.Country)),
		ISP:      isp,
		ASN:      asn,
		Timezone: strings.TrimSpace(j.Timezone),
		Hosting:  IsHostingOrg(isp),
	}, true
}

func parseHHMMOffset(s string) (int, bool) {
	s = strings.TrimSpace(s)
	if len(s) != 5 || (s[0] != '+' && s[0] != '-') {
		return 0, false
	}
	hh, err1 := strconv.Atoi(s[1:3])
	mm, err2 := strconv.Atoi(s[3:5])
	if err1 != nil || err2 != nil {
		return 0, false
	}
	sec := (hh*60 + mm) * 60
	if s[0] == '-' {
		sec = -sec
	}
	return sec, true
}
