// Package config reads and writes Zaslon's config.yaml.
//
// The file is meant to be edited by hand, so it is always written back from a
// commented template (see render.go) instead of a bare yaml.Marshal.
package config

import (
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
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
		return fmt.Errorf("строка %d: %q - не длительность (пример: 20s, 2m)", n.Line, n.Value)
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

type Config struct {
	Apps       []string    `yaml:"apps"`
	CustomApps []CustomApp `yaml:"custom_apps"`
	Allow      Allow       `yaml:"allow"`
	// AppRules gives an app its own allow-list instead of the shared one.
	// The key is a preset id (cursor) or a custom app's name.
	AppRules            map[string]Allow    `yaml:"app_rules"`
	DomainChecks        map[string][]string `yaml:"domain_checks"`
	DomainChecksEnabled map[string]bool     `yaml:"domain_checks_enabled"`
	TrustedNetworks     []TrustedNetwork    `yaml:"trusted_networks"`

	DomainCheckInterval Duration `yaml:"domain_check_interval"`
	CheckInterval       Duration `yaml:"check_interval"`

	IPServices            []string      `yaml:"ip_services"`
	MinAgree              int           `yaml:"min_agree"`
	CheckIPv6             bool          `yaml:"check_ipv6"`
	IPUnavailableAction   FailureAction `yaml:"ip_unavailable_action"`
	IPv6UnavailableAction FailureAction `yaml:"ipv6_unavailable_action"`
	DNSCheck              string        `yaml:"dns_check"`
	IPv6Services          []string      `yaml:"ipv6_services"`
	MenuBar               string        `yaml:"menubar"`
	UpdateCheck           bool          `yaml:"update_check"`
	Theme                 string        `yaml:"theme"`
	Language              string        `yaml:"language"`
	Notifications         bool          `yaml:"notifications"`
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

func Default() *Config {
	return &Config{
		DomainChecks:          defaultDomainLists(),
		DomainChecksEnabled:   map[string]bool{},
		Apps:                  []string{},
		CheckInterval:         Duration(60 * time.Second),
		DomainCheckInterval:   Duration(15 * time.Second),
		IPServices:            append([]string(nil), DefaultIPServices...),
		MinAgree:              2,
		CheckIPv6:             true,
		IPUnavailableAction:   SuspendOnFailure,
		IPv6UnavailableAction: SuspendOnFailure,
		DNSCheck:              "warn",
		IPv6Services:          append([]string(nil), DefaultIPv6Services...),
		MenuBar:               "ip",
		UpdateCheck:           false,
		Language:              "auto",
		Theme:                 "auto",
		Notifications:         true,
	}
}

// Parse reads YAML on top of the defaults, so a missing key keeps its default.
func Parse(data []byte) (*Config, error) {
	c := Default()
	// Decode maps without merging defaults, so legacy entries can be migrated
	// without mistaking prefilled domains for previously enabled checks.
	c.DomainChecks, c.DomainChecksEnabled = nil, nil
	if err := yaml.Unmarshal(data, c); err != nil {
		return nil, err
	}
	var fields map[string]yaml.Node
	if err := yaml.Unmarshal(data, &fields); err != nil {
		return nil, err
	}
	// Editors may truncate before rewriting. A missing file on first launch
	// is handled separately by Load.
	if len(fields) == 0 {
		return nil, errors.New("empty configuration, use apps: [] to clear the application list")
	}
	for _, key := range []string{"apps", "custom_apps"} {
		if node, present := fields[key]; present && node.Tag == "!!null" {
			return nil, fmt.Errorf("%s: expected a list, use [] for an empty list", key)
		}
	}
	if node, present := fields["domain_checks_enabled"]; present {
		if node.Kind != yaml.MappingNode {
			return nil, errors.New("domain_checks_enabled: expected an app-to-boolean mapping")
		}
	} else {
		// Legacy files enabled checks by a nonempty list. Preserve that behavior
		// once, then always write an explicit enabled map on the next save.
		c.DomainChecksEnabled = map[string]bool{}
		for id, endpoints := range c.DomainChecks {
			c.DomainChecksEnabled[id] = len(endpoints) > 0
			if len(endpoints) == 0 {
				c.DomainChecks[id] = DefaultDomains(strings.ToLower(strings.TrimSpace(id)))
			}
		}
	}
	if err := c.normalize(); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *Config) normalize() error {
	if err := c.normalizePolicies(); err != nil {
		return err
	}
	for i, cc := range c.Allow.Countries {
		cc = strings.ToUpper(strings.TrimSpace(cc))
		if len(cc) != 2 {
			return fmt.Errorf("allow.countries: %q - нужен двухбуквенный код страны (NL, DE)", cc)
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
	for i := range c.CustomApps {
		c.CustomApps[i].Name = strings.TrimSpace(c.CustomApps[i].Name)
	}
	if err := c.ValidateCustomApps(); err != nil {
		return err
	}
	if c.CheckInterval.D() < 3*time.Second {
		c.CheckInterval = Duration(3 * time.Second)
	}
	if c.DomainCheckInterval.D() < 3*time.Second {
		c.DomainCheckInterval = Duration(3 * time.Second)
	}
	if len(c.IPServices) == 0 {
		c.IPServices = append([]string(nil), DefaultIPServices...)
	}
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
	rules := map[string]Allow{}
	for k, a := range c.AppRules {
		id := strings.ToLower(strings.TrimSpace(k))
		if id == "" {
			return errors.New("app_rules: empty app ID")
		}
		if _, exists := rules[id]; exists {
			return fmt.Errorf("app_rules: duplicate app %q", id)
		}
		for i, cc := range a.Countries {
			a.Countries[i] = strings.ToUpper(strings.TrimSpace(cc))
		}
		for _, ip := range a.IPs {
			if _, err := ParseIPOrNet(ip); err != nil {
				return fmt.Errorf("app_rules.%s: %w", k, err)
			}
		}
		rules[id] = a
	}
	c.AppRules = rules
	if err := c.normalizeDomains(); err != nil {
		return err
	}
	switch c.MenuBar {
	case "ip", "country", "icon":
	default:
		c.MenuBar = "ip"
	}
	switch c.Theme {
	case "light", "dark", "auto":
	default:
		c.Theme = "auto"
	}
	switch c.Language {
	case "auto", "ru", "en":
	default:
		c.Language = "auto"
	}
	return nil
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
	for i, app := range n.CustomApps {
		n.CustomApps[i].Match = append([]string(nil), app.Match...)
	}
	n.Allow.IPs = append([]string(nil), c.Allow.IPs...)
	n.Allow.Countries = append([]string(nil), c.Allow.Countries...)
	n.IPServices = append([]string(nil), c.IPServices...)
	n.IPv6Services = append([]string(nil), c.IPv6Services...)
	n.TrustedNetworks = append([]TrustedNetwork(nil), c.TrustedNetworks...)
	n.AppRules = make(map[string]Allow, len(c.AppRules))
	n.DomainChecks = make(map[string][]string, len(c.DomainChecks))
	n.DomainChecksEnabled = make(map[string]bool, len(c.DomainChecksEnabled))
	for k, enabled := range c.DomainChecksEnabled {
		n.DomainChecksEnabled[k] = enabled
	}
	for k, endpoints := range c.DomainChecks {
		n.DomainChecks[k] = append([]string(nil), endpoints...)
	}
	for k, a := range c.AppRules {
		n.AppRules[k] = Allow{IPs: append([]string(nil), a.IPs...), Countries: append([]string(nil), a.Countries...)}
	}
	return &n
}

// Load reads the file, creating it with defaults on first run.
// created reports whether the file did not exist before.
func Load(path string) (c *Config, created bool, err error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		c = Default()
		return c, true, Save(path, c)
	}
	if err != nil {
		return nil, false, err
	}
	c, err = Parse(data)
	return c, false, err
}

// Save writes atomically: a half-written config must never be read back.
func Save(path string, c *Config) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := filepath.Join(filepath.Dir(path), ".zaslon-config-"+rand.Text()+".tmp")
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.WriteString(Render(c)); err != nil {
		f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
