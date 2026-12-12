// Package routing matches guest destinations before an outbound socket is opened.
package routing

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

type Action uint8

const (
	Proxy Action = iota
	Direct
	Block
)

var ErrBlocked = errors.New("分流规则已阻断此目的地址")

type Rules struct {
	anyHost        portActions
	blockedDomains map[string]portActions
	directDomains  map[string]portActions
	// Group networks by prefix length. Exact IPs use a /32 or /128.
	networks map[int]map[netip.Addr]portActions
}

type portActions map[uint16]Action

func (p portActions) match(port uint16) Action { return max(p[0], p[port]) }

type ruleTarget struct {
	domain string
	prefix netip.Prefix
	port   uint16
}

func addPort[K comparable](entries map[K]portActions, key K, port uint16, action Action) {
	if entries[key] == nil {
		entries[key] = make(portActions)
	}
	entries[key][port] = max(action, entries[key][port])
}

func (r *Rules) add(target ruleTarget, action Action) {
	if target.domain == "*" {
		if r.anyHost == nil {
			r.anyHost = make(portActions)
		}
		r.anyHost[target.port] = max(action, r.anyHost[target.port])
		return
	}
	if target.domain != "" {
		if action == Direct {
			if r.directDomains == nil {
				r.directDomains = make(map[string]portActions)
			}
			addPort(r.directDomains, target.domain, target.port, Direct)
			return
		}
		if r.blockedDomains == nil {
			r.blockedDomains = make(map[string]portActions)
		}
		addPort(r.blockedDomains, target.domain, target.port, action)
		return
	}
	if r.networks == nil {
		r.networks = make(map[int]map[netip.Addr]portActions)
	}
	bits := target.prefix.Bits()
	if r.networks[bits] == nil {
		r.networks[bits] = make(map[netip.Addr]portActions)
	}
	addPort(r.networks[bits], target.prefix.Addr(), target.port, action)
}

// Lists holds the two editable groups of newline-separated addresses.
type Lists struct {
	Block  string
	Direct string
}

const MaxTextSize = 32 * 1024

func checkSize(raw string) error {
	if b, _ := json.Marshal(raw); len(b) > MaxTextSize {
		return errors.New("分流规则过长（最多 32 KiB JSON 文本）")
	}
	return nil
}

func Parse(raw string) (Rules, error) {
	rules, _, err := decode(raw)
	return rules, err
}

func ReadLists(raw string) (Lists, error) {
	_, lists, err := decode(raw)
	return lists, err
}

// Read grouped files and previously saved "ACTION address" profiles.
func decode(raw string) (Rules, Lists, error) {
	var rules Rules
	if err := checkSize(raw); err != nil {
		return Rules{}, Lists{}, err
	}
	var lines [3][]string
	section, last := Proxy, Block
	for i, original := range strings.Split(strings.TrimPrefix(raw, "\uFEFF"), "\n") {
		line := strings.TrimSpace(original)
		value, _, _ := strings.Cut(line, "#")
		value = strings.TrimSpace(value)
		switch strings.ToLower(value) {
		case "[block]":
			section, last = Block, Block
			continue
		case "[direct]":
			section, last = Direct, Direct
			continue
		case "":
			lines[last] = append(lines[last], line)
			continue
		}
		action := section
		if section == Proxy {
			fields := strings.Fields(value)
			if len(fields) != 2 {
				return Rules{}, Lists{}, fmt.Errorf("分流规则第 %d 行格式无效", i+1)
			}
			switch strings.ToUpper(fields[0]) {
			case "BLOCK":
				action = Block
			case "DIRECT":
				action = Direct
			default:
				return Rules{}, Lists{}, fmt.Errorf("分流规则第 %d 行格式无效", i+1)
			}
			line = strings.TrimSpace(line[len(fields[0]):])
			value = fields[1]
		}
		target, err := destination(value)
		if err != nil {
			return Rules{}, Lists{}, fmt.Errorf("分流规则第 %d 行%w", i+1, err)
		}
		rules.add(target, action)
		last = action
		lines[action] = append(lines[action], line)
	}
	return rules, Lists{Block: strings.Trim(strings.Join(lines[Block], "\n"), "\n"), Direct: strings.Trim(strings.Join(lines[Direct], "\n"), "\n")}, nil
}

func (l Lists) Text() (string, error) {
	var sections []string
	for _, group := range []struct{ header, label, text string }{{"[block]", "阻断", l.Block}, {"[direct]", "宿主机直连", l.Direct}} {
		for i, line := range strings.Split(group.text, "\n") {
			addr, _, _ := strings.Cut(line, "#")
			addr = strings.TrimSpace(addr)
			if addr == "" {
				continue
			}
			if _, err := destination(addr); err != nil {
				return "", fmt.Errorf("%s列表第 %d 行%w", group.label, i+1, err)
			}
		}
		if text := strings.TrimSpace(group.text); text != "" {
			sections = append(sections, group.header+"\n"+text)
		}
	}
	raw := strings.Join(sections, "\n\n")
	return raw, checkSize(raw)
}

var (
	errAddress     = errors.New("的地址无效")
	errMissingPort = errors.New("缺少端口，请在地址后加 :443 等端口或 :*（所有端口）。")
	errPort        = errors.New("的端口无效，请填写 1–65535 的端口号或 *。")
)

// Only profiles saved by older releases may omit a port. Preserve comments
// and formatting and never apply this conversion to imports or editor input.
func UpgradeSavedRules(raw string) string {
	if raw == "" {
		return raw
	}
	lines := strings.Split(raw, "\n")
	changed := false
	for i, line := range lines {
		body, _, _ := strings.Cut(line, "#")
		fields := strings.Fields(strings.TrimPrefix(body, "\uFEFF"))
		if len(fields) != 1 && !(len(fields) == 2 && (strings.EqualFold(fields[0], "BLOCK") || strings.EqualFold(fields[0], "DIRECT"))) {
			continue
		}
		addr := fields[len(fields)-1]
		host, _, err := splitDestination(addr)
		if err != errMissingPort || host != addr {
			continue
		}
		if _, ok := ruleHost(host); !ok {
			continue
		}
		at := strings.LastIndex(body, addr)
		lines[i] = line[:at] + net.JoinHostPort(addr, "*") + line[at+len(addr):]
		changed = true
	}
	if !changed {
		return raw
	}
	return strings.Join(lines, "\n")
}

func splitDestination(raw string) (host, port string, err error) {
	if slash := strings.IndexByte(raw, '/'); slash >= 0 && !strings.HasPrefix(raw, "[") {
		// In an unbracketed CIDR, only a colon after the prefix length starts a port.
		if i := strings.IndexByte(raw[slash:], ':'); i >= 0 {
			return raw[:slash+i], raw[slash+i+1:], nil
		}
		return raw, "", errMissingPort
	}
	if !strings.Contains(raw, ":") {
		return raw, "", errMissingPort
	}
	if strings.HasPrefix(raw, "[") && strings.HasSuffix(raw, "]") {
		return raw[1 : len(raw)-1], "", errMissingPort
	}
	if _, err := netip.ParseAddr(raw); err == nil {
		return raw, "", errMissingPort
	}
	return net.SplitHostPort(raw)
}

func destination(raw string) (ruleTarget, error) {
	host, port, err := splitDestination(raw)
	if err != nil && err != errMissingPort {
		return ruleTarget{}, errAddress
	}
	target, ok := ruleHost(host)
	if !ok || (strings.HasPrefix(raw, "[") && !target.prefix.IsValid()) {
		return ruleTarget{}, errAddress
	}
	if err == errMissingPort || port == "" {
		return ruleTarget{}, errMissingPort
	}
	if port != "*" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return ruleTarget{}, errPort
		}
		target.port = uint16(n)
	}
	return target, nil
}

func ruleHost(host string) (ruleTarget, bool) {
	var target ruleTarget
	if strings.Contains(host, "/") {
		prefix, err := netip.ParsePrefix(host)
		if err != nil {
			return target, false
		}
		if ip := prefix.Addr(); ip.Is4In6() && prefix.Bits() >= 96 {
			prefix = netip.PrefixFrom(ip.Unmap(), prefix.Bits()-96)
		}
		target.prefix = prefix.Masked()
		return target, true
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Zone() != "" {
			return target, false
		}
		ip = ip.Unmap()
		target.prefix = netip.PrefixFrom(ip, ip.BitLen())
		return target, true
	}
	if host == "*" {
		target.domain = "*"
		return target, true
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	name := strings.TrimPrefix(host, "*.")
	if len(name) == 0 || len(name) > 253 || strings.Trim(name, "0123456789.") == "" {
		return target, false
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' || strings.Trim(label, "abcdefghijklmnopqrstuvwxyz0123456789-") != "" {
			return target, false
		}
	}
	target.domain = host
	return target, true
}

func (r Rules) HasDomains() bool { return len(r.blockedDomains) != 0 || len(r.directDomains) != 0 }

// Wildcards match proper subdomains. Port zero
// selects only whole-host actions; found also includes port-specific rules.
func matchDomain(domains map[string]portActions, host string, port uint16) (action Action, found bool) {
	ports := domains[host]
	action, found = ports.match(port), len(ports) != 0
	for _, suffix, _ := strings.Cut(host, "."); suffix != ""; {
		ports = domains["*."+suffix]
		action = max(action, ports.match(port))
		found = found || len(ports) != 0
		_, suffix, _ = strings.Cut(suffix, ".")
	}
	return
}

func (r Rules) MatchesBlockedName(name string) bool {
	_, found := matchDomain(r.blockedDomains, name, 0)
	return found
}

func (r Rules) HasPortDomainBlock() bool {
	for _, ports := range r.blockedDomains {
		for port, action := range ports {
			if port != 0 && action == Block && ports[0] != Block {
				return true
			}
		}
	}
	return false
}

// DNS address queries do not include a service port.
func (r Rules) HasDirectDomain(name string) bool {
	_, found := matchDomain(r.directDomains, name, 0)
	return found
}

func (r Rules) BlocksDomain(name string) bool {
	action, _ := matchDomain(r.blockedDomains, name, 0)
	return action == Block
}

// Target receives a canonical host:port from the guest forwarding path.
func (r Rules) Target(target string, matchDirectDomains bool) Action {
	if !r.HasDomains() && len(r.networks) == 0 && len(r.anyHost) == 0 {
		return Proxy
	}
	host, p, err := net.SplitHostPort(target)
	if err != nil {
		return Proxy
	}
	n, err := strconv.ParseUint(p, 10, 16)
	if err != nil || n == 0 {
		return Proxy
	}
	port := uint16(n)
	action := r.anyHost.match(port)
	if action == Block {
		return action
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		for bits, networks := range r.networks {
			if bits > ip.BitLen() {
				continue
			}
			base := netip.PrefixFrom(ip, bits).Masked().Addr()
			action = max(action, networks[base].match(port))
			if action == Block {
				break
			}
		}
		return action
	}
	name := strings.ToLower(strings.TrimSuffix(host, "."))
	block, _ := matchDomain(r.blockedDomains, name, port)
	if matchDirectDomains && block != Block {
		direct, _ := matchDomain(r.directDomains, name, port)
		return max(action, direct)
	}
	return max(action, block)
}
