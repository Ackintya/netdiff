package spec

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"netdiff/internal/target"
	"netdiff/pkg/model"
)

// CaptureEngine captures live host state for an assertion target.
type CaptureEngine interface {
	Capture(ctx context.Context, tgt model.Target) (*model.Snapshot, error)
}

// AssertionResult captures pass/fail state and specific violations for one assertion.
type AssertionResult struct {
	Name       string   `json:"name"`
	Target     string   `json:"target"`
	Passed     bool     `json:"passed"`
	DurationMs int64    `json:"duration_ms"`
	Summary    string   `json:"summary"`
	Failures   []string `json:"failures,omitempty"`
}

// SuiteResult aggregates outcomes across all assertions in a SpecFile.
type SuiteResult struct {
	Total      int               `json:"total"`
	Passed     int               `json:"passed"`
	Failed     int               `json:"failed"`
	DurationMs int64             `json:"duration_ms"`
	Results    []AssertionResult `json:"results"`
}

// Run executes every assertion in spec against live network captures.
func Run(ctx context.Context, spec *SpecFile, engine CaptureEngine, perTargetTimeout time.Duration) *SuiteResult {
	suiteStart := time.Now()
	if perTargetTimeout <= 0 {
		perTargetTimeout = 10 * time.Second
	}

	res := &SuiteResult{
		Total: len(spec.Assertions),
	}

	for _, a := range spec.Assertions {
		itemStart := time.Now()
		name := a.Name
		if strings.TrimSpace(name) == "" {
			name = a.Target
		}

		item := AssertionResult{
			Name:   name,
			Target: a.Target,
		}

		tgt, err := target.Parse(a.Target)
		if err != nil {
			item.Passed = false
			item.Failures = []string{fmt.Sprintf("invalid target %q: %v", a.Target, err)}
			item.DurationMs = time.Since(itemStart).Milliseconds()
			res.Failed++
			res.Results = append(res.Results, item)
			continue
		}

		capCtx, cancel := context.WithTimeout(ctx, perTargetTimeout)
		snap, err := engine.Capture(capCtx, tgt)
		cancel()

		if err != nil {
			item.Passed = false
			item.Failures = []string{fmt.Sprintf("capture error: %v", err)}
			item.DurationMs = time.Since(itemStart).Milliseconds()
			res.Failed++
			res.Results = append(res.Results, item)
			continue
		}

		failures := EvaluateSnapshot(a, snap)
		item.DurationMs = time.Since(itemStart).Milliseconds()
		item.Summary = formatSnapshotSummary(snap)
		if len(failures) == 0 {
			item.Passed = true
			res.Passed++
		} else {
			item.Passed = false
			item.Failures = failures
			res.Failed++
		}
		res.Results = append(res.Results, item)
	}

	res.DurationMs = time.Since(suiteStart).Milliseconds()
	return res
}

// EvaluateSnapshot validates a single Snapshot against all configured fields in Assertion.
func EvaluateSnapshot(a Assertion, snap *model.Snapshot) []string {
	if snap == nil {
		return []string{"snapshot is nil"}
	}
	var failures []string

	expectedTCP := a.TCPStatus
	if strings.TrimSpace(expectedTCP) == "" {
		expectedTCP = string(model.TCPStatusConnected)
	}
	actualTCP := "unknown"
	if snap.TCP != nil && snap.TCP.Status != "" {
		actualTCP = string(snap.TCP.Status)
	}
	if !strings.EqualFold(actualTCP, expectedTCP) {
		failures = append(failures, fmt.Sprintf("tcp_status: want %q, got %q", expectedTCP, actualTCP))
	}

	if a.MaxLatencyMs > 0 && snap.TCP != nil && snap.TCP.LatencyMs > a.MaxLatencyMs {
		failures = append(failures, fmt.Sprintf("max_latency_ms: want <= %dms, got %dms", a.MaxLatencyMs, snap.TCP.LatencyMs))
	}

	if a.MaxRTTMs > 0 {
		if snap.TCP == nil || snap.TCP.SocketInfo == nil || snap.TCP.SocketInfo.RTTUs == 0 {
			failures = append(failures, "max_rtt_ms: kernel TCP_INFO RTT telemetry unavailable")
		} else {
			actualRTTMs := float64(snap.TCP.SocketInfo.RTTUs) / 1000.0
			if actualRTTMs > float64(a.MaxRTTMs) {
				failures = append(failures, fmt.Sprintf("max_rtt_ms: want <= %dms, got %.2fms", a.MaxRTTMs, actualRTTMs))
			}
		}
	}

	if a.EgressInterface != "" {
		actualIface := ""
		if snap.Route != nil {
			actualIface = snap.Route.EgressInterface
		}
		if actualIface != a.EgressInterface {
			failures = append(failures, fmt.Sprintf("egress_interface: want %q, got %q", a.EgressInterface, actualIface))
		}
	}

	if a.RoutingTable > 0 {
		actualTable := 0
		if snap.Route != nil {
			actualTable = snap.Route.Table
		}
		if actualTable != a.RoutingTable {
			failures = append(failures, fmt.Sprintf("routing_table: want %d, got %d", a.RoutingTable, actualTable))
		}
	}

	if a.RequiredPolicyRule != "" {
		actualRule := ""
		if snap.Route != nil {
			actualRule = snap.Route.PolicyRule
		}
		if !strings.Contains(strings.ToLower(actualRule), strings.ToLower(a.RequiredPolicyRule)) {
			failures = append(failures, fmt.Sprintf("required_policy_rule: missing substring %q (got %q)", a.RequiredPolicyRule, actualRule))
		}
	}

	if a.DNSContains != "" {
		found := false
		if snap.DNS != nil {
			for _, rec := range append(append([]string{}, snap.DNS.ARecords...), snap.DNS.AAAARecords...) {
				if rec == a.DNSContains {
					found = true
					break
				}
			}
		}
		if !found {
			failures = append(failures, fmt.Sprintf("dns_contains: record %q not returned in DNS lookup", a.DNSContains))
		}
	}

	if a.TLSRequired != nil && *a.TLSRequired {
		if snap.TLS == nil || !snap.TLS.HandshakeSuccess {
			errMsg := "handshake failed"
			if snap.TLS != nil && snap.TLS.Error != "" {
				errMsg = snap.TLS.Error
			}
			failures = append(failures, fmt.Sprintf("tls_required: TLS handshake failed (%s)", errMsg))
		}
	}

	if a.TLSMinVersion != "" {
		if snap.TLS == nil || snap.TLS.Version == "" {
			failures = append(failures, fmt.Sprintf("tls_min_version: want >= %s, got none", a.TLSMinVersion))
		} else if parseTLSVersion(snap.TLS.Version) < parseTLSVersion(a.TLSMinVersion) {
			failures = append(failures, fmt.Sprintf("tls_min_version: want >= %s, got %s", a.TLSMinVersion, snap.TLS.Version))
		}
	}

	if a.TLSMinExpiryDays > 0 {
		if snap.TLS == nil || snap.TLS.DaysUntilExpiry < a.TLSMinExpiryDays {
			actualDays := 0
			if snap.TLS != nil {
				actualDays = snap.TLS.DaysUntilExpiry
			}
			failures = append(failures, fmt.Sprintf("tls_min_expiry_days: want >= %d days, got %d days", a.TLSMinExpiryDays, actualDays))
		}
	}

	if a.FirewallActive != nil {
		actualFW := snap.Firewall != nil && snap.Firewall.Active
		if actualFW != *a.FirewallActive {
			failures = append(failures, fmt.Sprintf("firewall_active: want %v, got %v", *a.FirewallActive, actualFW))
		}
	}

	if a.ProxyActive != nil {
		actualProxy := snap.Proxy != nil && snap.Proxy.Active
		if actualProxy != *a.ProxyActive {
			failures = append(failures, fmt.Sprintf("proxy_active: want %v, got %v", *a.ProxyActive, actualProxy))
		}
	}

	return failures
}

func parseTLSVersion(v string) float64 {
	clean := strings.TrimSpace(strings.TrimPrefix(strings.ToUpper(v), "TLS"))
	f, err := strconv.ParseFloat(strings.TrimSpace(clean), 64)
	if err != nil {
		return 0
	}
	return f
}

func formatSnapshotSummary(snap *model.Snapshot) string {
	if snap == nil {
		return ""
	}
	var parts []string
	if snap.TCP != nil {
		if snap.TCP.Status == model.TCPStatusConnected {
			parts = append(parts, fmt.Sprintf("tcp=connected (%dms)", snap.TCP.LatencyMs))
		} else {
			parts = append(parts, fmt.Sprintf("tcp=%s", snap.TCP.Status))
		}
	}
	if snap.Route != nil && snap.Route.EgressInterface != "" {
		parts = append(parts, fmt.Sprintf("egress=%s", snap.Route.EgressInterface))
	}
	if snap.Route != nil && snap.Route.Table > 0 {
		parts = append(parts, fmt.Sprintf("table=%d", snap.Route.Table))
	}
	if snap.TLS != nil && snap.TLS.HandshakeSuccess && snap.TLS.Version != "" {
		if snap.TLS.DaysUntilExpiry > 0 {
			parts = append(parts, fmt.Sprintf("tls=%s (%dd)", snap.TLS.Version, snap.TLS.DaysUntilExpiry))
		} else {
			parts = append(parts, fmt.Sprintf("tls=%s", snap.TLS.Version))
		}
	}
	return strings.Join(parts, ", ")
}
