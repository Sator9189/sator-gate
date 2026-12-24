// Package config reads and writes SATOR Gate's config.yaml.
//
// The file is meant to be edited by hand, so it is always written back from a
// commented template (see render.go) instead of a bare yaml.Marshal.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Duration is a time.Duration that reads and writes as "20s", "1m30s".
type Duration time.Duration

func (d Duration) D() time.Duration { return time.Duration(d) }

func (d Duration) String() string {
	sec := int64(time.Duration(d) / time.Second)
	if sec >= 60 && sec%60 == 0 {
		return fmt.Sprintf("%dm", sec/60)
	}
	return fmt.Sprintf("%ds", sec)
}

func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	v, err := time.ParseDuration(strings.TrimSpace(n.Value))
	if err != nil {
		return fmt.Errorf("строка %d: %q не длительность (пример: 20s, 2m)", n.Line, n.Value)
	}
	*d = Duration(v)
	return nil
}

// CustomApp is an app that is not in the built-in presets.
type CustomApp struct {
	Name  string   `yaml:"name"`
	Match []string `yaml:"match"`
}

// TrustedNetwork is a local network (identified by its router) where apps may run as they are.
type TrustedNetwork struct {
	Name string `yaml:"name"`
	ID   string `yaml:"id"`
}

type Allow struct {
	IPs       []string `yaml:"ips"`
	Countries []string `yaml:"countries"`
}

// RuleSet stores a named profile of allow rules for config compatibility.
type RuleSet struct {
	Name      string   `yaml:"name"`
	IPs       []string `yaml:"ips,omitempty"`
	Countries []string `yaml:"countries,omitempty"`
}

type Config struct {
	Apps             []string    `yaml:"apps"`
	CustomApps       []CustomApp `yaml:"custom_apps"`
	Allow            Allow       `yaml:"allow"`
	AllowInitialized bool        `yaml:"allow_initialized"`
	RuleSet          string      `yaml:"rule_set"`
	RuleSets         []RuleSet   `yaml:"rule_sets"`
	// AppRules gives an app its own allow-list instead of the shared one.
	// The key is a preset id (cursor) or a custom app's name.
	AppRules        map[string]Allow `yaml:"app_rules"`
	TrustedNetworks []TrustedNetwork `yaml:"trusted_networks"`

	FreezeOnNetworkChange bool     `yaml:"freeze_on_network_change"`
	BlockWhenOffline      bool     `yaml:"block_when_offline"`
	Grace                 Duration `yaml:"grace"`
	CloseTimeout          Duration `yaml:"close_timeout"`
	NeverClose            bool     `yaml:"never_close"`
	CheckInterval         Duration `yaml:"check_interval"`

	GeoServices     []string `yaml:"geo_services"`
	IPServices      []string `yaml:"ip_services"`
	MinAgree        int      `yaml:"min_agree"`
	CheckIPv6       bool     `yaml:"check_ipv6"`
	RouteCheck      bool     `yaml:"route_check"`
	SplitMode       bool     `yaml:"split_mode"`
	IPIntelCheck    bool     `yaml:"ip_intel_check"`
	IPIntelMode     string   `yaml:"ip_intel_mode"`
	IPWatch         bool     `yaml:"ip_watch"`
	AgentAlerts     bool     `yaml:"agent_alerts"`
	WebSets         []string `yaml:"web_sets"`
	DNSCheck        string   `yaml:"dns_check"`
	DirectCheck     string   `yaml:"direct_check"`
	IPv6Services    []string `yaml:"ipv6_services"`
	TrayInterface   string   `yaml:"tray_interface"`
	MenuBar         string   `yaml:"menubar"`
	UpdateCheck     bool     `yaml:"update_check"`
	AutoUpdate      bool     `yaml:"auto_update"`
	AutoUpdateHour  int      `yaml:"auto_update_hour"`
	UsagePing       string   `yaml:"usage_ping"` // compatibility field; telemetry is disabled in SATOR Gate
	Language        string   `yaml:"language"`
	Notifications   bool     `yaml:"notifications"`
	Sound           bool     `yaml:"sound"`
	TelegramActions bool     `yaml:"telegram_actions"`
}

var DefaultGeoServices = []string{
	"ipinfo",
	"ipapi",
	"country.is",
}

var DefaultIPServices = []string{
	"https://api.ipify.org",
	"https://ipv4.icanhazip.com",
	"https://v4.ident.me",
	"https://checkip.amazonaws.com",
	"https://ipinfo.io/ip",
}

var DefaultIPv6Services = []string{
	"https://api6.ipify.org",
	"https://ipv6.icanhazip.com",
	"https://v6.ident.me",
}

func defaultDirectCheck(goos string) string {
	if goos == "linux" {
		return "off"
	}
	return "block"
}

func Default() *Config {
	return &Config{
		Apps:                  []string{"claude"},
		FreezeOnNetworkChange: true,
		BlockWhenOffline:      true,
		Grace:                 Duration(20 * time.Second),
		CloseTimeout:          Duration(5 * time.Second),
		NeverClose:            true,
		CheckInterval:         Duration(5 * time.Second),
		GeoServices:           append([]string(nil), DefaultGeoServices...),
		IPServices:            append([]string(nil), DefaultIPServices...),
		MinAgree:              2,
		CheckIPv6:             true,
		RouteCheck:            true,
		SplitMode:             false,
		IPIntelCheck:          true,
		IPIntelMode:           "info",
		IPWatch:               true,
		AgentAlerts:           true,
		WebSets:               []string{"ai"},
		DNSCheck:              "warn",
		DirectCheck:           defaultDirectCheck(runtime.GOOS),
		IPv6Services:          append([]string(nil), DefaultIPv6Services...),
		TrayInterface:         "window",
		MenuBar:               "country", // "ip" is ~160 px and hides behind the MacBook notch
		UpdateCheck:           false,
		AutoUpdate:            false,
		AutoUpdateHour:        -1,
		UsagePing:             "off",
		Language:              "auto",
		Notifications:         true,
		Sound:                 false,
		TelegramActions:       false,
	}
}

// Parse reads YAML on top of the defaults, rejecting empty/comment-only files,
// unknown fields and trailing extra YAML documents so corrupted or typoed
// configs never silently fall back to first-run defaults.
func Parse(data []byte) (*Config, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, errors.New("config.yaml is empty")
	}
	var root yaml.Node
	if err := yaml.Unmarshal(data, &root); err != nil {
		return nil, err
	}
	if root.Kind == 0 || len(root.Content) == 0 || root.Content[0].Kind != yaml.MappingNode || len(root.Content[0].Content) == 0 {
		return nil, errors.New("config.yaml has no settings (empty or comments only)")
	}
	c := Default()
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(c); err != nil {
		return nil, err
	}
	var extra any
	if err := dec.Decode(&extra); err == nil {
		return nil, errors.New("config.yaml contains multiple YAML documents")
	} else if !errors.Is(err, io.EOF) {
		return nil, err
	}
	if !c.Allow.IsEmpty() {
		c.AllowInitialized = true
	}
	if err := c.normalize(); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *Config) normalize() error {
	for i, cc := range c.Allow.Countries {
		cc = strings.ToUpper(strings.TrimSpace(cc))
		if len(cc) != 2 {
			return fmt.Errorf("allow.countries: %q, нужен двухбуквенный код страны (NL, DE)", cc)
		}
		c.Allow.Countries[i] = cc
	}
	for _, s := range c.Allow.IPs {
		if _, err := ParseIPOrNet(s); err != nil {
			return fmt.Errorf("allow.ips: %w", err)
		}
	}
	for i, a := range c.Apps {
		c.Apps[i] = strings.ToLower(strings.TrimSpace(a))
	}
	for _, a := range c.CustomApps {
		if strings.TrimSpace(a.Name) == "" || len(a.Match) == 0 {
			return errors.New("custom_apps: у каждого приложения нужны name и match")
		}
	}
	if c.Grace < 0 || c.CloseTimeout < 0 {
		return errors.New("grace и close_timeout не могут быть отрицательными")
	}
	if c.CheckInterval.D() < 3*time.Second {
		c.CheckInterval = Duration(3 * time.Second)
	}
	if len(c.GeoServices) == 0 {
		c.GeoServices = append([]string(nil), DefaultGeoServices...)
	}
	c.IPServices = filterLocalIPServices(c.IPServices)
	if len(c.IPServices) == 0 {
		c.IPServices = append([]string(nil), DefaultIPServices...)
	}
	c.IPv6Services = filterLocalIPServices(c.IPv6Services)
	if len(c.IPv6Services) == 0 {
		c.IPv6Services = append([]string(nil), DefaultIPv6Services...)
	}
	if c.MinAgree < 1 {
		c.MinAgree = 1
	}
	switch c.DNSCheck {
	case "warn", "block", "off":
	default:
		c.DNSCheck = "warn"
	}
	switch c.DirectCheck {
	case "block", "warn", "off":
	default:
		c.DirectCheck = defaultDirectCheck(runtime.GOOS)
	}
	switch c.IPIntelMode {
	case "info", "warn", "block":
	default:
		c.IPIntelMode = "info"
	}
	rules := map[string]Allow{}
	for k, a := range c.AppRules {
		for i, cc := range a.Countries {
			a.Countries[i] = strings.ToUpper(strings.TrimSpace(cc))
		}
		for _, ip := range a.IPs {
			if _, err := ParseIPOrNet(ip); err != nil {
				return fmt.Errorf("app_rules.%s: %w", k, err)
			}
		}
		rules[strings.ToLower(strings.TrimSpace(k))] = a
	}
	c.AppRules = rules
	switch c.MenuBar {
	case "ip", "country", "icon":
	default:
		c.MenuBar = "country"
	}
	switch c.UsagePing {
	case "ask", "on", "off":
	default:
		c.UsagePing = "off"
	}
	switch c.TrayInterface {
	case "window", "classic":
	default:
		c.TrayInterface = "window"
	}
	switch c.Language {
	case "auto", "ru", "en":
	default:
		c.Language = "auto"
	}
	return nil
}

func filterLocalIPServices(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		trimmed := strings.TrimSpace(s)
		if trimmed == "" || strings.Contains(strings.ToLower(trimmed), "kordon.tech") {
			continue
		}
		out = append(out, trimmed)
	}
	return out
}

// Trusted returns the trusted network with this id, if any.
func (c *Config) Trusted(id string) (TrustedNetwork, bool) {
	for _, n := range c.TrustedNetworks {
		if id != "" && n.ID == id {
			return n, true
		}
	}
	return TrustedNetwork{}, false
}

// Need is how many IP services must agree; never more than there are services.
func (c *Config) Need() int { return min(c.MinAgree, len(c.IPServices)) }

// Need6 is the same for IPv6.
func (c *Config) Need6() int { return min(c.MinAgree, len(c.IPv6Services)) }

// Clone returns a deep copy, so the guard and the menu never share slices.
func (c *Config) Clone() *Config {
	n := *c
	n.Apps = append([]string(nil), c.Apps...)
	n.CustomApps = append([]CustomApp(nil), c.CustomApps...)
	n.Allow.IPs = append([]string(nil), c.Allow.IPs...)
	n.Allow.Countries = append([]string(nil), c.Allow.Countries...)
	n.RuleSets = make([]RuleSet, len(c.RuleSets))
	for i, rs := range c.RuleSets {
		n.RuleSets[i] = RuleSet{
			Name:      rs.Name,
			IPs:       append([]string(nil), rs.IPs...),
			Countries: append([]string(nil), rs.Countries...),
		}
	}
	n.GeoServices = append([]string(nil), c.GeoServices...)
	n.IPServices = append([]string(nil), c.IPServices...)
	n.IPv6Services = append([]string(nil), c.IPv6Services...)
	n.WebSets = append([]string(nil), c.WebSets...)
	n.TrustedNetworks = append([]TrustedNetwork(nil), c.TrustedNetworks...)
	n.AppRules = make(map[string]Allow, len(c.AppRules))
	for k, a := range c.AppRules {
		n.AppRules[k] = Allow{IPs: append([]string(nil), a.IPs...), Countries: append([]string(nil), a.Countries...)}
	}
	return &n
}

// Load reads the file, creating it with defaults on first run.
// created reports whether the file did not exist before.
// If config.yaml is missing while config.yaml.last-good exists, Load returns an
// error so the caller enters recovery mode instead of overwriting last-good.
func Load(path string) (c *Config, created bool, err error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		if _, lgErr := os.Stat(LastGoodPath(path)); lgErr == nil {
			return nil, false, errors.New("config.yaml is missing while config.yaml.last-good exists")
		}
		c = Default()
		return c, true, Save(path, c)
	}
	if err != nil {
		return nil, false, err
	}
	c, err = Parse(data)
	if err != nil {
		return nil, false, err
	}
	if err := SaveLastGood(path, c); err != nil {
		return nil, false, err
	}
	return c, false, nil
}

// LastGoodPath returns the backup path storing the most recent valid config.
func LastGoodPath(path string) string { return path + ".last-good" }

// LoadLastGood reads the last known valid config backup, if present.
func LoadLastGood(path string) (*Config, error) {
	data, err := os.ReadFile(LastGoodPath(path))
	if err != nil {
		return nil, err
	}
	return Parse(data)
}

// SaveLastGood atomically writes config.yaml.last-good with owner-only permissions.
func SaveLastGood(path string, c *Config) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	body := []byte(Render(c))
	lgTmp := LastGoodPath(path) + ".tmp"
	if err := os.WriteFile(lgTmp, body, 0o600); err != nil {
		return err
	}
	_ = os.Chmod(lgTmp, 0o600)
	return os.Rename(lgTmp, LastGoodPath(path))
}

// Save writes atomically with owner-only permissions: a half-written config must never be read back.
// It also updates config.yaml.last-good so a later corruption can recover the protected apps list.
func Save(path string, c *Config) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	body := []byte(Render(c))
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, body, 0o600); err != nil {
		return err
	}
	_ = os.Chmod(tmp, 0o600)
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	return SaveLastGood(path, c)
}
