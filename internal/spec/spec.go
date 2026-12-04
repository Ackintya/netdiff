package spec

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"netdiff/pkg/model"
)

// SpecFile declares one or more network path assertions.
type SpecFile struct {
	Assertions []Assertion `json:"assertions"`
}

// Assertion defines expected network path invariants for a single host:port target.
type Assertion struct {
	Name               string `json:"name,omitempty"`
	Target             string `json:"target"`
	TCPStatus          string `json:"tcp_status,omitempty"`
	MaxLatencyMs       int64  `json:"max_latency_ms,omitempty"`
	MaxRTTMs           int64  `json:"max_rtt_ms,omitempty"`
	EgressInterface    string `json:"egress_interface,omitempty"`
	RequiredPolicyRule string `json:"required_policy_rule,omitempty"`
	RoutingTable       int    `json:"routing_table,omitempty"`
	DNSContains        string `json:"dns_contains,omitempty"`
	TLSRequired        *bool  `json:"tls_required,omitempty"`
	TLSMinVersion      string `json:"tls_min_version,omitempty"`
	TLSMinExpiryDays   int    `json:"tls_min_expiry_days,omitempty"`
	FirewallActive     *bool  `json:"firewall_active,omitempty"`
	ProxyActive        *bool  `json:"proxy_active,omitempty"`
}

// Parse loads an assertion spec from YAML or JSON bytes without external dependencies.
func Parse(data []byte) (*SpecFile, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("spec file is empty")
	}

	if trimmed[0] == '{' || trimmed[0] == '[' {
		var sf SpecFile
		if trimmed[0] == '[' {
			if err := json.Unmarshal(trimmed, &sf.Assertions); err != nil {
				return nil, fmt.Errorf("invalid JSON assertion array: %w", err)
			}
		} else {
			if err := json.Unmarshal(trimmed, &sf); err != nil {
				return nil, fmt.Errorf("invalid JSON spec: %w", err)
			}
		}
		if len(sf.Assertions) == 0 {
			return nil, fmt.Errorf("spec contains zero assertions")
		}
		return &sf, nil
	}

	return parseYAML(string(data))
}

func parseYAML(src string) (*SpecFile, error) {
	sf := &SpecFile{}
	lines := strings.Split(src, "\n")

	inAssertions := false
	var current *Assertion

	flushCurrent := func() {
		if current != nil {
			sf.Assertions = append(sf.Assertions, *current)
			current = nil
		}
	}

	for idx, rawLine := range lines {
		lineNum := idx + 1
		line := stripYAMLComment(rawLine)
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || trimmed == "---" {
			continue
		}

		if trimmed == "assertions:" {
			inAssertions = true
			continue
		}

		if !inAssertions {
			return nil, fmt.Errorf("line %d: unexpected key outside 'assertions:' section: %q", lineNum, trimmed)
		}

		if strings.HasPrefix(trimmed, "-") {
			flushCurrent()
			current = &Assertion{}
			rest := strings.TrimSpace(strings.TrimPrefix(trimmed, "-"))
			if rest == "" {
				continue
			}
			if err := applyYAMLField(current, rest, lineNum); err != nil {
				return nil, err
			}
			continue
		}

		if current == nil {
			return nil, fmt.Errorf("line %d: field %q before any assertion list item ('-')", lineNum, trimmed)
		}

		if err := applyYAMLField(current, trimmed, lineNum); err != nil {
			return nil, err
		}
	}

	flushCurrent()

	if len(sf.Assertions) == 0 {
		return nil, fmt.Errorf("spec contains zero assertions")
	}
	return sf, nil
}

func applyYAMLField(a *Assertion, kv string, lineNum int) error {
	colon := strings.IndexByte(kv, ':')
	if colon == -1 {
		return fmt.Errorf("line %d: expected 'key: value', got %q", lineNum, kv)
	}

	key := strings.TrimSpace(kv[:colon])
	val := unquote(strings.TrimSpace(kv[colon+1:]))

	switch key {
	case "name":
		a.Name = val
	case "target":
		a.Target = val
	case "tcp_status":
		a.TCPStatus = val
	case "max_latency_ms":
		n, err := strconv.ParseInt(val, 10, 64)
		if err != nil {
			return fmt.Errorf("line %d: invalid integer for max_latency_ms: %q", lineNum, val)
		}
		a.MaxLatencyMs = n
	case "max_rtt_ms":
		n, err := strconv.ParseInt(val, 10, 64)
		if err != nil {
			return fmt.Errorf("line %d: invalid integer for max_rtt_ms: %q", lineNum, val)
		}
		a.MaxRTTMs = n
	case "egress_interface":
		a.EgressInterface = val
	case "required_policy_rule":
		a.RequiredPolicyRule = val
	case "routing_table":
		n, err := strconv.Atoi(val)
		if err != nil {
			return fmt.Errorf("line %d: invalid integer for routing_table: %q", lineNum, val)
		}
		a.RoutingTable = n
	case "dns_contains":
		a.DNSContains = val
	case "tls_required":
		b, err := strconv.ParseBool(val)
		if err != nil {
			return fmt.Errorf("line %d: invalid boolean for tls_required: %q", lineNum, val)
		}
		a.TLSRequired = &b
	case "tls_min_version":
		a.TLSMinVersion = val
	case "tls_min_expiry_days":
		n, err := strconv.Atoi(val)
		if err != nil {
			return fmt.Errorf("line %d: invalid integer for tls_min_expiry_days: %q", lineNum, val)
		}
		a.TLSMinExpiryDays = n
	case "firewall_active":
		b, err := strconv.ParseBool(val)
		if err != nil {
			return fmt.Errorf("line %d: invalid boolean for firewall_active: %q", lineNum, val)
		}
		a.FirewallActive = &b
	case "proxy_active":
		b, err := strconv.ParseBool(val)
		if err != nil {
			return fmt.Errorf("line %d: invalid boolean for proxy_active: %q", lineNum, val)
		}
		a.ProxyActive = &b
	default:
		return fmt.Errorf("line %d: unknown assertion key %q", lineNum, key)
	}
	return nil
}

func stripYAMLComment(line string) string {
	inSingle := false
	inDouble := false
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case '\'':
			if !inDouble {
				inSingle = !inSingle
			}
		case '"':
			if !inSingle {
				inDouble = !inDouble
			}
		case '#':
			if !inSingle && !inDouble {
				if i == 0 || line[i-1] == ' ' || line[i-1] == '\t' {
					return line[:i]
				}
			}
		}
	}
	return line
}

func unquote(s string) string {
	if len(s) >= 2 {
		if s[0] == '"' && s[len(s)-1] == '"' {
			if unescaped, err := strconv.Unquote(s); err == nil {
				return unescaped
			}
			return s[1 : len(s)-1]
		}
		if s[0] == '\'' && s[len(s)-1] == '\'' {
			return s[1 : len(s)-1]
		}
	}
	return s
}

// GenerateFromSnapshot creates a clean starter YAML spec from an observed Snapshot.
func GenerateFromSnapshot(snap *model.Snapshot, name string) string {
	if snap == nil {
		return ""
	}
	if strings.TrimSpace(name) == "" {
		name = fmt.Sprintf("Verify %s connectivity", snap.Target.Raw)
	}

	var sb strings.Builder
	sb.WriteString("# NetDiff Declarative Network Assertions\n")
	sb.WriteString("assertions:\n")
	sb.WriteString(fmt.Sprintf("  - name: %q\n", name))
	sb.WriteString(fmt.Sprintf("    target: %q\n", snap.Target.Raw))

	tcpStatus := string(model.TCPStatusConnected)
	if snap.TCP != nil && snap.TCP.Status != "" {
		tcpStatus = string(snap.TCP.Status)
	}
	sb.WriteString(fmt.Sprintf("    tcp_status: %s\n", tcpStatus))

	if snap.TCP != nil && snap.TCP.LatencyMs > 0 {
		budget := snap.TCP.LatencyMs * 3
		if budget < 100 {
			budget = 100
		}
		sb.WriteString(fmt.Sprintf("    max_latency_ms: %d\n", budget))
	}

	if snap.Route != nil {
		if snap.Route.EgressInterface != "" {
			sb.WriteString(fmt.Sprintf("    egress_interface: %s\n", snap.Route.EgressInterface))
		}
		if snap.Route.Table != 0 {
			sb.WriteString(fmt.Sprintf("    routing_table: %d\n", snap.Route.Table))
		}
		if snap.Route.PolicyRule != "" {
			sb.WriteString(fmt.Sprintf("    required_policy_rule: %q\n", snap.Route.PolicyRule))
		}
	}

	if snap.DNS != nil && len(snap.DNS.ARecords) > 0 {
		sb.WriteString(fmt.Sprintf("    dns_contains: %q\n", snap.DNS.ARecords[0]))
	}

	if snap.TLS != nil && snap.TLS.HandshakeSuccess {
		sb.WriteString("    tls_required: true\n")
		if snap.TLS.Version != "" {
			sb.WriteString(fmt.Sprintf("    tls_min_version: %q\n", snap.TLS.Version))
		}
		if snap.TLS.DaysUntilExpiry > 0 {
			sb.WriteString("    tls_min_expiry_days: 14\n")
		}
	}

	if snap.Proxy != nil && snap.Proxy.Active {
		sb.WriteString("    proxy_active: true\n")
	}

	return sb.String()
}
