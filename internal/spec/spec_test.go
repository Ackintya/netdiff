package spec

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"netdiff/pkg/model"
)

func boolPtr(b bool) *bool { return &b }

func TestParse_YAMLAndComments(t *testing.T) {
	yamlData := `
# Team staging assertions
assertions:
  - name: "Internal API"
    target: api.internal.corp:443 # primary VIP
    tcp_status: connected
    max_latency_ms: 80
    egress_interface: tun0
    routing_table: 200
    required_policy_rule: "lookup 200"
    dns_contains: 10.40.8.21
    tls_required: true
    tls_min_version: "TLS 1.3"
    tls_min_expiry_days: 14
    firewall_active: false
    proxy_active: false

  - target: db.internal:5432
    tcp_status: connected
`
	sf, err := Parse([]byte(yamlData))
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if len(sf.Assertions) != 2 {
		t.Fatalf("expected 2 assertions, got %d", len(sf.Assertions))
	}

	first := sf.Assertions[0]
	if first.Name != "Internal API" || first.Target != "api.internal.corp:443" {
		t.Errorf("unexpected first assertion identity: %+v", first)
	}
	if first.MaxLatencyMs != 80 || first.RoutingTable != 200 || first.EgressInterface != "tun0" {
		t.Errorf("unexpected routing/latency fields: %+v", first)
	}
	if first.TLSRequired == nil || !*first.TLSRequired || first.TLSMinVersion != "TLS 1.3" || first.TLSMinExpiryDays != 14 {
		t.Errorf("unexpected TLS assertions: %+v", first)
	}
	if first.FirewallActive == nil || *first.FirewallActive {
		t.Errorf("expected firewall_active=false, got %v", first.FirewallActive)
	}
	if first.ProxyActive == nil || *first.ProxyActive {
		t.Errorf("expected proxy_active=false, got %v", first.ProxyActive)
	}
}

func TestParse_JSON(t *testing.T) {
	jsonData := `{"assertions":[{"name":"Health","target":"10.0.0.1:8080","max_latency_ms":50}]}`
	sf, err := Parse([]byte(jsonData))
	if err != nil {
		t.Fatalf("Parse JSON failed: %v", err)
	}
	if len(sf.Assertions) != 1 || sf.Assertions[0].Target != "10.0.0.1:8080" {
		t.Errorf("unexpected parsed JSON spec: %+v", sf)
	}
}

func TestEvaluateSnapshot(t *testing.T) {
	snap := &model.Snapshot{
		Target: model.Target{Raw: "api.internal:443", Host: "api.internal", Port: 443},
		DNS:    &model.DNSReport{Success: true, ARecords: []string{"10.40.8.21"}},
		Route: &model.RouteReport{
			EgressInterface: "tun0",
			Table:           200,
			PolicyRule:      "100: from all to 10.40.0.0/16 lookup 200",
			Success:         true,
		},
		TCP: &model.TCPReport{
			Status:    model.TCPStatusConnected,
			LatencyMs: 22,
			SocketInfo: &model.TCPSocketInfo{
				RTTUs: 18500, // 18.50 ms
			},
		},
		TLS:      &model.TLSReport{HandshakeSuccess: true, Version: "TLS 1.3", DaysUntilExpiry: 60},
		Firewall: &model.FirewallReport{Active: false},
		Proxy:    &model.ProxyReport{Active: false},
	}

	passing := Assertion{
		Target:             "api.internal:443",
		TCPStatus:          "connected",
		MaxLatencyMs:       50,
		MaxRTTMs:           25,
		EgressInterface:    "tun0",
		RoutingTable:       200,
		RequiredPolicyRule: "lookup 200",
		DNSContains:        "10.40.8.21",
		TLSRequired:        boolPtr(true),
		TLSMinVersion:      "1.3",
		TLSMinExpiryDays:   30,
		FirewallActive:     boolPtr(false),
		ProxyActive:        boolPtr(false),
	}

	if fails := EvaluateSnapshot(passing, snap); len(fails) != 0 {
		t.Errorf("expected zero failures, got: %v", fails)
	}

	failing := Assertion{
		Target:             "api.internal:443",
		MaxLatencyMs:       10,
		EgressInterface:    "eth0",
		RoutingTable:       254,
		RequiredPolicyRule: "lookup 99",
		DNSContains:        "192.168.1.1",
		TLSMinExpiryDays:   90,
		FirewallActive:     boolPtr(true),
		ProxyActive:        boolPtr(true),
	}

	fails := EvaluateSnapshot(failing, snap)
	if len(fails) != 8 {
		t.Errorf("expected 8 violations, got %d: %v", len(fails), fails)
	}
}

type mockCaptureEngine struct {
	fn func(ctx context.Context, tgt model.Target) (*model.Snapshot, error)
}

func (m *mockCaptureEngine) Capture(ctx context.Context, tgt model.Target) (*model.Snapshot, error) {
	return m.fn(ctx, tgt)
}

func TestRun_MixedSuiteAndGenerateRoundTrip(t *testing.T) {
	goodSnap := &model.Snapshot{
		Target: model.Target{Raw: "api.internal:443", Host: "api.internal", Port: 443},
		DNS:    &model.DNSReport{Success: true, ARecords: []string{"10.40.8.21"}},
		Route:  &model.RouteReport{EgressInterface: "tun0", Table: 200, PolicyRule: "100:\tfrom all to 10.40.0.0/16 lookup 200"},
		TCP:    &model.TCPReport{Status: model.TCPStatusConnected, LatencyMs: 15},
		TLS:    &model.TLSReport{HandshakeSuccess: true, Version: "TLS 1.3", DaysUntilExpiry: 90},
	}

	generatedYAML := GenerateFromSnapshot(goodSnap, "API Parity Check")
	sf, err := Parse([]byte(generatedYAML))
	if err != nil {
		t.Fatalf("generated YAML failed to round-trip parse: %v\nYAML:\n%s", err, generatedYAML)
	}
	if fails := EvaluateSnapshot(sf.Assertions[0], goodSnap); len(fails) != 0 {
		t.Fatalf("expected generated spec to pass on source snapshot (got %v)", fails)
	}

	sf.Assertions = append(sf.Assertions, Assertion{
		Name:   "Broken Host",
		Target: "broken.internal:8080",
	})

	engine := &mockCaptureEngine{
		fn: func(ctx context.Context, tgt model.Target) (*model.Snapshot, error) {
			if strings.Contains(tgt.Host, "broken") {
				return nil, errors.New("dial unreachable")
			}
			return goodSnap, nil
		},
	}

	suite := Run(context.Background(), sf, engine, 5*time.Second)
	if suite.Total != 2 || suite.Passed != 1 || suite.Failed != 1 {
		t.Fatalf("unexpected suite counts: %+v", suite)
	}
	if !suite.Results[0].Passed || suite.Results[1].Passed {
		t.Errorf("unexpected per-assertion results: %+v", suite.Results)
	}
}
