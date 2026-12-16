package main

import (
	"crypto/sha256"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
)

// vrf-ping: a probe, text files, and a smoke graph. Nothing else.
// Probe defaults remain constants. Targets come from lists, with optional
// per-target routing overrides persisted by the authenticated Web UI.
type Config struct {
	ZabbixToken   string // --zabbix: non-empty turns on GET /api/stats (stats.go)
	Listen        string
	DataDir       string
	TargetsDir    string
	Targets       []TargetCfg
	Probe         ProbeCfg
	HotDays       int // full samples kept this long
	RetentionDays int // downsampled data kept this long

	// Targets is written by the reload loop while web handlers read it. Once the
	// program is running, go through SetTargets / TargetList only.
	tmu sync.RWMutex

	// Health records what the target lists got wrong, for the web UI.
	Health configHealth
}

func (c *Config) SetTargets(ts []TargetCfg) {
	c.tmu.Lock()
	c.Targets = ts
	c.tmu.Unlock()
}

// TargetList returns a copy that is safe to use after a concurrent reload.
func (c *Config) TargetList() []TargetCfg {
	c.tmu.RLock()
	defer c.tmu.RUnlock()
	return append([]TargetCfg(nil), c.Targets...)
}

func defaultConfig() *Config {
	return &Config{
		Listen:        "0.0.0.0:8517",
		DataDir:       "./data",
		TargetsDir:    "./targets",
		Probe:         ProbeCfg{IntervalSec: 60, Packets: 20, GapMs: 50, TimeoutMs: 1000},
		HotDays:       30,
		RetentionDays: 300,
	}
}

// FinishConfig loads targets from the lists and validates them.
//
// Unlike a reload, startup does not let one bad line stop everything. A reload
// can refuse a broken list and keep probing the last good set; at startup there
// is no last good set, and refusing would take the whole service down — every
// probe stopped and the history unreadable — over one typo. So a line that does
// not parse, or a target that does not validate, is left out, logged loudly and
// reported in the web UI (Health), and the rest starts. The reload loop picks the
// line up as soon as the file is fixed.
//
// A broken routing-options.json is still fatal: the web UI writes it, not a
// person, and dropping it would silently move routed targets onto the default
// route and into a different history.
func FinishConfig(cfg *Config) error {
	listTargets, problems := loadTargetListsLenient(cfg.TargetsDir)
	cfg.Targets = append(cfg.Targets, listTargets...)
	if err := loadRoutingOptions(cfg.TargetsDir, cfg.Targets); err != nil {
		return err
	}
	var bad []string
	cfg.Targets, bad = validateTargetsLenient(cfg.Targets)
	problems = append(problems, bad...)
	for _, p := range problems {
		log.Printf("WARNING: target skipped at startup: %s", p)
	}
	if len(problems) > 0 {
		log.Printf("WARNING: %d target line(s) skipped; fix them and the change applies without a restart", len(problems))
		cfg.Health.setSkipped(problems)
	}
	if len(cfg.Targets) == 0 && len(problems) == 0 {
		return fmt.Errorf("no targets: add one line to %s/ping.list or tcp.list", cfg.TargetsDir)
	}
	return nil
}

type TargetCfg struct {
	VRF           string `json:"vrf,omitempty"`
	SourceAddress string `json:"source_address,omitempty"`
	Name          string `json:"name"`
	Type          string `json:"type"` // "icmp" (default) | "tcp" | "http"
	Host          string `json:"host"`
	Port          int    `json:"port"`         // tcp only
	Pace          string `json:"pace"`         // "fast"(15s) | "normal"(60s) | "slow"(300s)
	IntervalSec   int    `json:"interval_sec"` // explicit seconds, highest priority
	// Options are the settings only this type understands (options.go); today only
	// http has any. They come from key=value words on a line of http.list.
	Options map[string]any `json:"options,omitempty"`
	dir     string
}

type ProbeCfg struct {
	IntervalSec int `json:"interval_sec"`
	Packets     int `json:"packets"`
	GapMs       int `json:"gap_ms"`
	TimeoutMs   int `json:"timeout_ms"`
}

var dirSan = regexp.MustCompile(`[^a-zA-Z0-9._\p{Han}-]`)
var vrfName = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}$`)

// Empty routing options intentionally leave selection to the operating system.
func validateRouting(t TargetCfg) error {
	if t.VRF != "" && !vrfName.MatchString(t.VRF) {
		return fmt.Errorf("target %q: invalid VRF name", t.Name)
	}
	if t.SourceAddress != "" {
		ip := net.ParseIP(t.SourceAddress)
		if ip == nil || ip.IsUnspecified() || ip.IsMulticast() || ip.Equal(net.IPv4bcast) {
			return fmt.Errorf("target %q: source address must be a unicast IP literal", t.Name)
		}
		if (t.Type == "icmp" || t.Type == "") && ip.To4() == nil {
			return fmt.Errorf("target %q: ICMP currently requires an IPv4 source address", t.Name)
		}
		if host := net.ParseIP(t.Host); host != nil && (host.To4() == nil) != (ip.To4() == nil) {
			return fmt.Errorf("target %q: source and target address families differ", t.Name)
		}
	}
	return nil
}

func validateTargets(cfg *Config) error {
	seen := map[string]bool{}
	seenNames := map[string]bool{}
	for i := range cfg.Targets {
		if err := validateTarget(&cfg.Targets[i], i, seenNames, seen); err != nil {
			return err
		}
	}
	return nil
}

// validateTargetsLenient keeps every target that validateTargets would accept on
// its own, in order, and describes each one it drops. A later duplicate of a name
// is the one dropped.
func validateTargetsLenient(ts []TargetCfg) ([]TargetCfg, []string) {
	seen := map[string]bool{}
	seenNames := map[string]bool{}
	var ok []TargetCfg
	var problems []string
	for i := range ts {
		t := ts[i]
		if err := validateTarget(&t, i, seenNames, seen); err != nil {
			problems = append(problems, err.Error())
			continue
		}
		ok = append(ok, t)
	}
	return ok, problems
}

// validateTarget checks one target against the ones accepted before it, fills in
// its defaults and history directory, and records its name and directory as
// taken. It records nothing when it fails.
func validateTarget(t *TargetCfg, i int, seenNames, seen map[string]bool) error {
	if t.Name == "" {
		return fmt.Errorf("target #%d has no name", i+1)
	}
	if seenNames[t.Name] {
		return fmt.Errorf("duplicate target name: %q", t.Name)
	}
	if t.Type == "" {
		t.Type = "icmp"
	}
	var specs []optionSpec
	switch t.Type {
	case "icmp":
	case "tcp":
		if t.Port < 1 || t.Port > 65535 {
			return fmt.Errorf("tcp target %q needs a port 1-65535", t.Name)
		}
	case typeHTTP:
		if t.Port < 1 || t.Port > 65535 {
			return fmt.Errorf("http target %q needs a port 1-65535", t.Name)
		}
		specs = httpSpecs
	default:
		return fmt.Errorf("target %q: unknown type %q", t.Name, t.Type)
	}
	if err := normalizeOptions(t.Type, specs, t); err != nil {
		return fmt.Errorf("target %q: %w", t.Name, err)
	}
	if t.Type == typeHTTP {
		if err := validateHTTP(t); err != nil {
			return fmt.Errorf("target %q: %w", t.Name, err)
		}
	}
	if numericButNotIP(t.Host) {
		return fmt.Errorf("target %q: %q looks like an IP address but is not one", t.Name, t.Host)
	}
	switch t.Pace {
	case "", "fast", "normal", "slow":
	default:
		return fmt.Errorf("target %q: invalid pace %q (fast|slow)", t.Name, t.Pace)
	}
	if err := validateRouting(*t); err != nil {
		return err
	}
	t.dir = dirSan.ReplaceAllString(t.Name, "_")
	// Preserve every legacy path when both options are empty. A changed
	// routing context starts a separate history, never relabeling old samples.
	if t.VRF != "" || t.SourceAddress != "" {
		h := sha256.Sum256([]byte(t.VRF + "\x00" + t.SourceAddress))
		t.dir += fmt.Sprintf("--route-%x", h[:12])
	}
	if seen[t.dir] {
		return fmt.Errorf("duplicate target name: %q", t.Name)
	}
	seenNames[t.Name] = true
	seen[t.dir] = true
	return nil
}

// loadTargetLists reads targets/ping.list and tcp.list, refusing the whole set
// at the first bad line. The reload loop uses it: a half-edited list must not
// stop probes that are running fine.
// line format: host[:port]  [name...]  [pace=fast|slow] [interval=sec]
func loadTargetLists(dir string) ([]TargetCfg, error) {
	var out []TargetCfg
	var first error
	walkTargetLists(dir, func(t TargetCfg, err error) {
		if first == nil && err != nil {
			first = err
		}
		if err == nil {
			out = append(out, t)
		}
	})
	if first != nil {
		return nil, first
	}
	return out, nil
}

// loadTargetListsLenient reads the same lists, skipping bad lines and describing
// each one. Startup uses it (see FinishConfig).
func loadTargetListsLenient(dir string) ([]TargetCfg, []string) {
	var out []TargetCfg
	var problems []string
	walkTargetLists(dir, func(t TargetCfg, err error) {
		if err != nil {
			problems = append(problems, err.Error())
			return
		}
		out = append(out, t)
	})
	return out, problems
}

func walkTargetLists(dir string, fn func(TargetCfg, error)) {
	for _, spec := range []struct{ file, typ string }{{"ping.list", "icmp"}, {"tcp.list", "tcp"}, {"http.list", typeHTTP}} {
		raw, err := os.ReadFile(filepath.Join(dir, spec.file))
		if err != nil {
			continue
		}
		for ln, line := range strings.Split(string(raw), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			t, err := parseListLine(line, spec.typ)
			if err != nil {
				err = fmt.Errorf("%s/%s line %d: %w", dir, spec.file, ln+1, err)
			}
			fn(t, err)
		}
	}
}

func parseListLine(line, typ string) (TargetCfg, error) {
	t := TargetCfg{Type: typ}
	fields := strings.Fields(line)
	if len(fields) == 0 { // Found by fuzzing: an all-whitespace line indexed out of range.
		// Callers guard against it, but the function itself must be sturdy.
		return t, fmt.Errorf("empty line")
	}
	addr := fields[0]
	if typ == "tcp" || typ == typeHTTP {
		host, portStr, err := net.SplitHostPort(addr)
		if err != nil || host == "" {
			return t, fmt.Errorf("%s target %q must be host:port", typ, addr)
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return t, fmt.Errorf("%s target %q: bad port", typ, addr)
		}
		t.Host, t.Port = host, port
	} else {
		t.Host = addr
	}
	var nameParts []string
	for _, f := range fields[1:] {
		k, v, isKV := strings.Cut(f, "=")
		if !isKV {
			nameParts = append(nameParts, f)
			continue
		}
		switch k {
		case "vrf":
			t.VRF = v
		case "source", "source-address":
			t.SourceAddress = v
		case "pace":
			t.Pace = v
		case "interval":
			n, err := strconv.Atoi(v)
			if err != nil || n <= 0 {
				return t, fmt.Errorf("interval=%q invalid", v)
			}
			t.IntervalSec = n
		default:
			// Unknown words are ignored for ping and tcp lines (they always were:
			// forward compatibility). An http line is new, so a word it does not
			// know is an option of the http type: checked strictly, because a typo
			// must be an error and not a silently ignored setting.
			if typ != typeHTTP {
				continue
			}
			opt, err := listOption(k, v)
			if err != nil {
				return t, err
			}
			if t.Options == nil {
				t.Options = map[string]any{}
			}
			t.Options[k] = opt
		}
	}
	if len(nameParts) > 0 {
		t.Name = strings.Join(nameParts, " ")
	} else {
		t.Name = addr
	}
	return t, nil
}

// listOption turns the text of a key=value word into the value its option takes,
// so the same validation that judges an API or file value judges it. An unknown key
// is passed on as text: normalizeOptions then refuses it by name.
func listOption(key, text string) (any, error) {
	for _, s := range httpSpecs {
		if s.Key != key {
			continue
		}
		switch s.Kind {
		case optInt:
			n, err := strconv.Atoi(text)
			if err != nil {
				return nil, fmt.Errorf("%s=%q must be a whole number", key, text)
			}
			return n, nil
		case optBool:
			b, err := strconv.ParseBool(text)
			if err != nil {
				return nil, fmt.Errorf("%s=%q must be true or false", key, text)
			}
			return b, nil
		}
	}
	return text, nil
}

// numericButNotIP catches an address typed wrongly, such as 999.999.999.999: made
// only of digits and dots, so it is meant as an IPv4 address, but it is not one.
// Left alone it would be taken for a host NAME and shown as 100% loss. No real
// host name is all digits (RFC 3696 forbids an all-numeric top label).
func numericButNotIP(h string) bool {
	if h == "" {
		return false
	}
	for _, r := range h {
		if r != '.' && (r < '0' || r > '9') {
			return false
		}
	}
	return net.ParseIP(h) == nil
}
