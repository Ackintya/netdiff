package report

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"netdiff/internal/ai"
	"netdiff/internal/diff"
	"netdiff/internal/snapshot"
	"netdiff/pkg/model"
)

type playgroundScenario struct {
	ID          string                  `json:"id"`
	Title       string                  `json:"title"`
	Subtitle    string                  `json:"subtitle"`
	Category    string                  `json:"category"`
	Comparison  *model.ComparisonReport `json:"comparison"`
	Explanation *ai.ExplanationReport   `json:"explanation"`
}

func mustRFC3339(t *testing.T, s string) time.Time {
	t.Helper()
	parsed, err := time.Parse(time.RFC3339, s)
	if err != nil {
		t.Fatalf("invalid timestamp %q: %v", s, err)
	}
	return parsed
}

func buildPlaygroundScenarios(t *testing.T) []playgroundScenario {
	t.Helper()
	reasoner := ai.NewReasoner()
	makeScenario := func(id, title, subtitle, category string, good, bad *model.Snapshot) playgroundScenario {
		comp := diff.Compare(good, bad)
		exp, err := reasoner.Explain(context.Background(), comp, false)
		if err != nil {
			t.Fatalf("Explain(%s) failed: %v", id, err)
		}
		return playgroundScenario{
			ID:          id,
			Title:       title,
			Subtitle:    subtitle,
			Category:    category,
			Comparison:  comp,
			Explanation: exp,
		}
	}

	t0 := mustRFC3339(t, "2026-10-09T17:00:00Z")
	t1 := mustRFC3339(t, "2026-10-09T17:01:00Z")

	return []playgroundScenario{
		makeScenario(
			"vpn-route-missing",
			"Scenario 1: VPN Policy Route Missing",
			"Working host routes via tun0 (table 200); failing host lacks ip rule and falls back to eth0 default.",
			"Policy Routing",
			&model.Snapshot{
				SchemaVersion: "ndiff/v1",
				Metadata:      model.SnapshotMetadata{NetDiffVersion: "0.5.0", CapturedAt: t0, Hostname: "developer-laptop-working", OS: "linux"},
				Target:        model.Target{Raw: "api.internal.company:443", Host: "api.internal.company", Port: 443, Protocol: "tcp"},
				DNS:           &model.DNSReport{Hostname: "api.internal.company", Nameservers: []string{"10.8.0.2"}, ARecords: []string{"10.40.8.21"}, ResolutionMs: 14, Success: true},
				Route:         &model.RouteReport{DestinationIP: "10.40.8.21", Table: 200, TableName: "table 200", Gateway: "10.8.0.1", EgressInterface: "tun0", PreferredSource: "10.8.0.14", Metric: 50, PolicyRule: "from all to 10.40.0.0/16 lookup 200", Success: true},
				Interface:     &model.InterfaceReport{Name: "tun0", Index: 12, Addresses: []string{"10.8.0.14/24"}, MTU: 1420, Flags: []string{"UP", "POINTOPOINT"}, OperState: "up", IsTunnel: true, Role: "tunnel"},
				TCP:           &model.TCPReport{Status: model.TCPStatusConnected, LatencyMs: 27, RemoteIP: "10.40.8.21", RemotePort: 443},
				Proxy:         &model.ProxyReport{Active: false},
			},
			&model.Snapshot{
				SchemaVersion: "ndiff/v1",
				Metadata:      model.SnapshotMetadata{NetDiffVersion: "0.5.0", CapturedAt: t1, Hostname: "developer-workstation-failing", OS: "linux"},
				Target:        model.Target{Raw: "api.internal.company:443", Host: "api.internal.company", Port: 443, Protocol: "tcp"},
				DNS:           &model.DNSReport{Hostname: "api.internal.company", Nameservers: []string{"192.168.1.1"}, ARecords: []string{"10.40.8.21"}, ResolutionMs: 12, Success: true},
				Route:         &model.RouteReport{DestinationIP: "10.40.8.21", Table: 254, TableName: "main", Gateway: "192.168.1.1", EgressInterface: "eth0", PreferredSource: "192.168.1.84", Metric: 100, Success: true},
				Interface:     &model.InterfaceReport{Name: "eth0", Index: 3, Addresses: []string{"192.168.1.84/24"}, MTU: 1500, Flags: []string{"UP", "BROADCAST", "MULTICAST"}, OperState: "up", IsTunnel: false, Role: "physical"},
				TCP:           &model.TCPReport{Status: model.TCPStatusTimeout, RemoteIP: "10.40.8.21", RemotePort: 443},
				Proxy:         &model.ProxyReport{Active: false},
			},
		),
		makeScenario(
			"interface-down",
			"Scenario 2: Egress Interface Administratively Down",
			"Working client has eth1 UP with MTU 1500; failing client has eth1 DOWN causing network unreachable.",
			"Interface State",
			&model.Snapshot{
				SchemaVersion: "ndiff/v1",
				Metadata:      model.SnapshotMetadata{NetDiffVersion: "0.5.0", CapturedAt: t0, Hostname: "staging-client-01", OS: "linux"},
				Target:        model.Target{Raw: "db.staging.internal:5432", Host: "db.staging.internal", Port: 5432, Protocol: "tcp"},
				DNS:           &model.DNSReport{Hostname: "db.staging.internal", Nameservers: []string{"10.8.0.2"}, ARecords: []string{"10.50.4.12"}, ResolutionMs: 14, Success: true},
				Route:         &model.RouteReport{DestinationIP: "10.50.4.12", Table: 254, TableName: "main", Gateway: "10.50.4.1", EgressInterface: "eth1", PreferredSource: "10.50.4.14", Metric: 50, Success: true},
				Interface:     &model.InterfaceReport{Name: "eth1", Index: 12, Addresses: []string{"10.50.4.14/24"}, MTU: 1500, Flags: []string{"UP", "BROADCAST", "MULTICAST"}, OperState: "up", Role: "physical"},
				TCP:           &model.TCPReport{Status: model.TCPStatusConnected, LatencyMs: 8, RemoteIP: "10.50.4.12", RemotePort: 5432},
				Proxy:         &model.ProxyReport{Active: false},
			},
			&model.Snapshot{
				SchemaVersion: "ndiff/v1",
				Metadata:      model.SnapshotMetadata{NetDiffVersion: "0.5.0", CapturedAt: t1, Hostname: "staging-client-02", OS: "linux"},
				Target:        model.Target{Raw: "db.staging.internal:5432", Host: "db.staging.internal", Port: 5432, Protocol: "tcp"},
				DNS:           &model.DNSReport{Hostname: "db.staging.internal", Nameservers: []string{"10.8.0.2"}, ARecords: []string{"10.50.4.12"}, ResolutionMs: 12, Success: true},
				Route:         &model.RouteReport{DestinationIP: "10.50.4.12", Table: 254, TableName: "main", Gateway: "10.50.4.1", EgressInterface: "eth1", PreferredSource: "10.50.4.14", Metric: 100, Success: true},
				Interface:     &model.InterfaceReport{Name: "eth1", Index: 3, Addresses: []string{"10.50.4.14/24"}, MTU: 1500, Flags: []string{"BROADCAST", "MULTICAST"}, OperState: "down", Role: "physical"},
				TCP:           &model.TCPReport{Status: model.TCPStatusUnreachable, RemoteIP: "10.50.4.12", RemotePort: 5432},
				Proxy:         &model.ProxyReport{Active: false},
			},
		),
		makeScenario(
			"firewall-drop",
			"Scenario 3: Host Firewall Packet Filter Drop",
			"Working host has no blocking filters; failing host has an active iptables OUTPUT filter dropping packets.",
			"Firewall / Netfilter",
			&model.Snapshot{
				SchemaVersion: "ndiff/v1",
				Metadata:      model.SnapshotMetadata{NetDiffVersion: "0.5.0", CapturedAt: t0, Hostname: "prod-worker-a", OS: "linux"},
				Target:        model.Target{Raw: "payment-gw.corp:8443", Host: "payment-gw.corp", Port: 8443, Protocol: "tcp"},
				DNS:           &model.DNSReport{Hostname: "payment-gw.corp", Nameservers: []string{"10.8.0.2"}, ARecords: []string{"172.24.10.8"}, ResolutionMs: 14, Success: true},
				Route:         &model.RouteReport{DestinationIP: "172.24.10.8", Table: 254, TableName: "main", Gateway: "172.24.10.1", EgressInterface: "eth0", PreferredSource: "172.24.10.14", Metric: 50, Success: true},
				Interface:     &model.InterfaceReport{Name: "eth0", Index: 12, Addresses: []string{"172.24.10.14/24"}, MTU: 1500, Flags: []string{"UP", "BROADCAST", "MULTICAST"}, OperState: "up", Role: "physical"},
				TCP:           &model.TCPReport{Status: model.TCPStatusConnected, LatencyMs: 19, RemoteIP: "172.24.10.8", RemotePort: 8443},
				Proxy:         &model.ProxyReport{Active: false},
				Firewall:      &model.FirewallReport{Backend: "iptables", Active: false},
			},
			&model.Snapshot{
				SchemaVersion: "ndiff/v1",
				Metadata:      model.SnapshotMetadata{NetDiffVersion: "0.5.0", CapturedAt: t1, Hostname: "prod-worker-b", OS: "linux"},
				Target:        model.Target{Raw: "payment-gw.corp:8443", Host: "payment-gw.corp", Port: 8443, Protocol: "tcp"},
				DNS:           &model.DNSReport{Hostname: "payment-gw.corp", Nameservers: []string{"10.8.0.2"}, ARecords: []string{"172.24.10.8"}, ResolutionMs: 14, Success: true},
				Route:         &model.RouteReport{DestinationIP: "172.24.10.8", Table: 254, TableName: "main", Gateway: "172.24.10.1", EgressInterface: "eth0", PreferredSource: "172.24.10.14", Metric: 50, Success: true},
				Interface:     &model.InterfaceReport{Name: "eth0", Index: 12, Addresses: []string{"172.24.10.14/24"}, MTU: 1500, Flags: []string{"UP", "BROADCAST", "MULTICAST"}, OperState: "up", Role: "physical"},
				TCP:           &model.TCPReport{Status: model.TCPStatusTimeout, RemoteIP: "172.24.10.8", RemotePort: 8443},
				Proxy:         &model.ProxyReport{Active: false},
				Firewall:      &model.FirewallReport{Backend: "iptables", Active: true},
			},
		),
		makeScenario(
			"dns-resolution-failure",
			"Scenario 4: DNS Resolver Timeout & Resolution Failure",
			"Working pod resolves via cluster DNS (10.96.0.10); failing pod points to unreachable resolver 192.0.2.1.",
			"DNS Resolution",
			&model.Snapshot{
				SchemaVersion: "ndiff/v1",
				Metadata:      model.SnapshotMetadata{NetDiffVersion: "0.5.0", CapturedAt: t0, Hostname: "k8s-pod-zone-a", OS: "linux"},
				Target:        model.Target{Raw: "auth.corp.internal:443", Host: "auth.corp.internal", Port: 443, Protocol: "tcp"},
				DNS:           &model.DNSReport{Hostname: "auth.corp.internal", Nameservers: []string{"10.96.0.10"}, ARecords: []string{"10.100.22.4"}, ResolutionMs: 3, Success: true},
				Route:         &model.RouteReport{DestinationIP: "10.100.22.4", Table: 254, TableName: "main", Gateway: "10.244.0.1", EgressInterface: "eth0", PreferredSource: "10.244.0.14", Metric: 50, Success: true},
				Interface:     &model.InterfaceReport{Name: "eth0", Index: 12, Addresses: []string{"10.244.0.14/24"}, MTU: 1450, Flags: []string{"UP", "BROADCAST", "MULTICAST"}, OperState: "up", Role: "physical"},
				TCP:           &model.TCPReport{Status: model.TCPStatusConnected, LatencyMs: 11, RemoteIP: "10.100.22.4", RemotePort: 443},
				Proxy:         &model.ProxyReport{Active: false},
			},
			&model.Snapshot{
				SchemaVersion: "ndiff/v1",
				Metadata:      model.SnapshotMetadata{NetDiffVersion: "0.5.0", CapturedAt: t1, Hostname: "k8s-pod-zone-b", OS: "linux"},
				Target:        model.Target{Raw: "auth.corp.internal:443", Host: "auth.corp.internal", Port: 443, Protocol: "tcp"},
				DNS:           &model.DNSReport{Hostname: "auth.corp.internal", Nameservers: []string{"192.0.2.1"}, ResolutionMs: 5002, Success: false, Error: "lookup auth.corp.internal on 192.0.2.1:53: i/o timeout"},
				TCP:           &model.TCPReport{Status: model.TCPStatusFailed, Error: "dns resolution timed out", RemotePort: 443},
				Proxy:         &model.ProxyReport{Active: false},
			},
		),
		makeScenario(
			"arp-resolution-failure",
			"Scenario 5: Next-Hop Neighbor ARP Resolution Failed",
			"Working node resolves next-hop MAC cleanly; failing node has INCOMPLETE neighbor ARP preventing Layer 2 egress.",
			"Neighbor ARP",
			&model.Snapshot{
				SchemaVersion: "ndiff/v1",
				Metadata:      model.SnapshotMetadata{NetDiffVersion: "0.5.0", CapturedAt: t0, Hostname: "edge-node-01", OS: "linux"},
				Target:        model.Target{Raw: "10.20.0.50:6379", Host: "10.20.0.50", Port: 6379, Protocol: "tcp", IsIP: true},
				Route:         &model.RouteReport{DestinationIP: "10.20.0.50", Table: 254, TableName: "main", Gateway: "10.20.0.1", EgressInterface: "eth0", PreferredSource: "10.20.0.11", Success: true},
				Interface:     &model.InterfaceReport{Name: "eth0", Index: 2, Addresses: []string{"10.20.0.11/24"}, MTU: 1500, Flags: []string{"UP", "BROADCAST", "MULTICAST"}, OperState: "up", Role: "physical"},
				Neighbor:      &model.NeighborReport{IP: "10.20.0.1", MAC: "52:54:00:aa:11:01", State: "REACHABLE", Interface: "eth0", Present: true},
				TCP:           &model.TCPReport{Status: model.TCPStatusConnected, LatencyMs: 4, RemoteIP: "10.20.0.50", RemotePort: 6379},
				Proxy:         &model.ProxyReport{Active: false},
			},
			&model.Snapshot{
				SchemaVersion: "ndiff/v1",
				Metadata:      model.SnapshotMetadata{NetDiffVersion: "0.5.0", CapturedAt: t1, Hostname: "edge-node-02", OS: "linux"},
				Target:        model.Target{Raw: "10.20.0.50:6379", Host: "10.20.0.50", Port: 6379, Protocol: "tcp", IsIP: true},
				Route:         &model.RouteReport{DestinationIP: "10.20.0.50", Table: 254, TableName: "main", Gateway: "10.20.0.1", EgressInterface: "eth0", PreferredSource: "10.20.0.11", Success: true},
				Interface:     &model.InterfaceReport{Name: "eth0", Index: 2, Addresses: []string{"10.20.0.11/24"}, MTU: 1500, Flags: []string{"UP", "BROADCAST", "MULTICAST"}, OperState: "up", Role: "physical"},
				Neighbor:      &model.NeighborReport{IP: "10.20.0.1", State: "INCOMPLETE", Interface: "eth0", Present: false},
				TCP:           &model.TCPReport{Status: model.TCPStatusTimeout, RemoteIP: "10.20.0.50", RemotePort: 6379},
				Proxy:         &model.ProxyReport{Active: false},
			},
		),
		makeScenario(
			"tls-untrusted-ca",
			"Scenario 6: TLS Untrusted Root CA in Container",
			"Network path and TCP handshake succeed, but Alpine container lacks internal corporate root CA certificate.",
			"TLS Handshake",
			&model.Snapshot{
				SchemaVersion: "ndiff/v1",
				Metadata:      model.SnapshotMetadata{NetDiffVersion: "0.5.0", CapturedAt: t0, Hostname: "app-runtime-ubuntu", OS: "linux"},
				Target:        model.Target{Raw: "vault.corp.internal:443", Host: "vault.corp.internal", Port: 443, Protocol: "https"},
				DNS:           &model.DNSReport{Hostname: "vault.corp.internal", Nameservers: []string{"10.8.0.2"}, ARecords: []string{"10.40.9.15"}, ResolutionMs: 6, Success: true},
				Route:         &model.RouteReport{DestinationIP: "10.40.9.15", Table: 254, TableName: "main", Gateway: "10.8.0.1", EgressInterface: "eth0", PreferredSource: "10.8.0.22", Success: true},
				Interface:     &model.InterfaceReport{Name: "eth0", Index: 4, Addresses: []string{"10.8.0.22/24"}, MTU: 1500, Flags: []string{"UP", "BROADCAST", "MULTICAST"}, OperState: "up", Role: "physical"},
				TCP:           &model.TCPReport{Status: model.TCPStatusConnected, LatencyMs: 12, RemoteIP: "10.40.9.15", RemotePort: 443, SocketInfo: &model.TCPSocketInfo{RTTUs: 4120, MinRTTUs: 3800, SndCwnd: 10, SndMSS: 1448, Pmtu: 1500}},
				TLS:           &model.TLSReport{HandshakeSuccess: true, Version: "TLS 1.3", CipherSuite: "TLS_AES_128_GCM_SHA256", ServerName: "vault.corp.internal", Issuer: "Corp Internal Root CA", Subject: "vault.corp.internal", DNSNames: []string{"vault.corp.internal"}, DaysUntilExpiry: 240},
				Proxy:         &model.ProxyReport{Active: false},
			},
			&model.Snapshot{
				SchemaVersion: "ndiff/v1",
				Metadata:      model.SnapshotMetadata{NetDiffVersion: "0.5.0", CapturedAt: t1, Hostname: "app-runtime-alpine", OS: "linux"},
				Target:        model.Target{Raw: "vault.corp.internal:443", Host: "vault.corp.internal", Port: 443, Protocol: "https"},
				DNS:           &model.DNSReport{Hostname: "vault.corp.internal", Nameservers: []string{"10.8.0.2"}, ARecords: []string{"10.40.9.15"}, ResolutionMs: 6, Success: true},
				Route:         &model.RouteReport{DestinationIP: "10.40.9.15", Table: 254, TableName: "main", Gateway: "10.8.0.1", EgressInterface: "eth0", PreferredSource: "10.8.0.22", Success: true},
				Interface:     &model.InterfaceReport{Name: "eth0", Index: 4, Addresses: []string{"10.8.0.22/24"}, MTU: 1500, Flags: []string{"UP", "BROADCAST", "MULTICAST"}, OperState: "up", Role: "physical"},
				TCP:           &model.TCPReport{Status: model.TCPStatusConnected, LatencyMs: 12, RemoteIP: "10.40.9.15", RemotePort: 443, SocketInfo: &model.TCPSocketInfo{RTTUs: 4210, MinRTTUs: 3850, SndCwnd: 10, SndMSS: 1448, Pmtu: 1500}},
				TLS:           &model.TLSReport{HandshakeSuccess: false, ServerName: "vault.corp.internal", Issuer: "Corp Internal Root CA", Subject: "vault.corp.internal", Error: "x509: certificate signed by unknown authority", ErrorCategory: "untrusted_root"},
				Proxy:         &model.ProxyReport{Active: false},
			},
		),
	}
}

func TestPlaygroundScenarios_ValidAndSynced(t *testing.T) {
	scenarios := buildPlaygroundScenarios(t)

	expectedEarliest := map[string]string{
		"vpn-route-missing":      "Policy Rule",
		"interface-down":         "Egress Interface",
		"firewall-drop":          "Firewall",
		"dns-resolution-failure": "DNS",
		"arp-resolution-failure": "Neighbor ARP",
		"tls-untrusted-ca":       "TLS Handshake",
	}

	for _, sc := range scenarios {
		wantPrefix := expectedEarliest[sc.ID]
		if !strings.HasPrefix(sc.Comparison.EarliestDivergence, wantPrefix) {
			t.Errorf("scenario %s: earliest_divergence = %q, want prefix %q", sc.ID, sc.Comparison.EarliestDivergence, wantPrefix)
		}
		if sc.Explanation == nil || sc.Explanation.Remediation == nil || sc.Explanation.Remediation.ImmediateBash == "" {
			t.Errorf("scenario %s: missing remediation command", sc.ID)
		}
		if sc.Explanation == nil || sc.Explanation.NextBestProbe == nil {
			t.Errorf("scenario %s: missing next_best_probe", sc.ID)
		}
	}

	rawJSON, err := json.MarshalIndent(scenarios, "", "  ")
	if err != nil {
		t.Fatalf("marshal scenarios: %v", err)
	}
	generatedContent := "// Auto-generated by TestPlaygroundScenarios_ValidAndSynced (UPDATE_SCENARIOS=1)\nwindow.__NETDIFF_SCENARIOS__ = " + string(rawJSON) + ";\n"

	scenariosPath := filepath.Join("..", "..", "site", "scenarios.js")
	if os.Getenv("UPDATE_SCENARIOS") == "1" {
		if err := os.WriteFile(scenariosPath, []byte(generatedContent), 0644); err != nil {
			t.Fatalf("failed writing scenarios.js: %v", err)
		}
	}

	diskBytes, err := os.ReadFile(scenariosPath)
	if err != nil {
		t.Fatalf("failed reading %s: %v", scenariosPath, err)
	}
	diskStr := strings.ReplaceAll(string(diskBytes), "\r\n", "\n")
	if !strings.Contains(diskStr, "window.__NETDIFF_SCENARIOS__") {
		t.Fatalf("scenarios.js missing window.__NETDIFF_SCENARIOS__")
	}

	// Verify disk JSON parses cleanly and matches generated scenarios 1:1
	idx := strings.Index(diskStr, "[")
	end := strings.LastIndex(diskStr, "]")
	if idx == -1 || end <= idx {
		t.Fatalf("scenarios.js does not contain a valid JSON array")
	}
	var diskScenarios []playgroundScenario
	if err := json.Unmarshal([]byte(diskStr[idx:end+1]), &diskScenarios); err != nil {
		t.Fatalf("scenarios.js JSON invalid: %v", err)
	}
	if len(diskScenarios) != len(scenarios) {
		t.Fatalf("scenarios.js count = %d, want %d (run UPDATE_SCENARIOS=1)", len(diskScenarios), len(scenarios))
	}
	for i := range scenarios {
		if diskScenarios[i].ID != scenarios[i].ID {
			t.Errorf("scenario[%d].id = %q, want %q", i, diskScenarios[i].ID, scenarios[i].ID)
		}
		if diskScenarios[i].Comparison.EarliestDivergence != scenarios[i].Comparison.EarliestDivergence {
			t.Errorf("scenario %s earliest_divergence drift on disk: got %q, want %q", scenarios[i].ID, diskScenarios[i].Comparison.EarliestDivergence, scenarios[i].Comparison.EarliestDivergence)
		}
		if strings.Contains(diskStr, `"false ()"`) || strings.Contains(diskStr, `(mac=)`) {
			t.Errorf("scenarios.js contains empty formatting placeholder")
		}
	}
}

func TestWebViewsAndExamplesConsistency(t *testing.T) {
	siteHTML, err := os.ReadFile(filepath.Join("..", "..", "site", "index.html"))
	if err != nil {
		t.Fatalf("failed reading site/index.html: %v", err)
	}
	reportHTML, err := os.ReadFile(filepath.Join("assets", "template.html"))
	if err != nil {
		t.Fatalf("failed reading report template.html: %v", err)
	}
	uiHTML, err := os.ReadFile(filepath.Join("..", "..", "internal", "ui", "assets", "index.html"))
	if err != nil {
		t.Fatalf("failed reading ui/assets/index.html: %v", err)
	}

	// ui embedded asset and report template must remain identical
	normReport := bytes.ReplaceAll(reportHTML, []byte("\r\n"), []byte("\n"))
	normUI := bytes.ReplaceAll(uiHTML, []byte("\r\n"), []byte("\n"))
	if !bytes.Equal(normReport, normUI) {
		t.Errorf("internal/ui/assets/index.html and internal/report/assets/template.html have drifted")
	}

	requiredTokens := []string{
		"tab-overview",
		"tab-diff",
		"tab-reasoning",
		"diff-count-badge",
		"dag-container",
		"inspector-content",
		"runClientSideDiff",
		"isSnapshotFailing",
		"formatIfaceMTU",
	}
	for name, content := range map[string]string{
		"site/index.html":               string(siteHTML),
		"report/assets/template.html":   string(reportHTML),
		"internal/ui/assets/index.html": string(uiHTML),
	} {
		for _, tok := range requiredTokens {
			if !strings.Contains(content, tok) {
				t.Errorf("%s missing required token %q", name, tok)
			}
		}
		if strings.Contains(content, "'1500 B (up)'") {
			t.Errorf("%s still contains fabricated '1500 B (up)' MTU fallback", name)
		}
	}

	// Verify examples/good.ndiff + bad.ndiff load and produce Policy Rule divergence
	good, err := snapshot.Load(filepath.Join("..", "..", "examples", "good.ndiff"))
	if err != nil {
		t.Fatalf("examples/good.ndiff failed to load: %v", err)
	}
	bad, err := snapshot.Load(filepath.Join("..", "..", "examples", "bad.ndiff"))
	if err != nil {
		t.Fatalf("examples/bad.ndiff failed to load: %v", err)
	}
	comp := diff.Compare(good, bad)
	if !strings.HasPrefix(comp.EarliestDivergence, "Policy Rule") {
		t.Errorf("examples good vs bad earliest divergence = %q, want Policy Rule", comp.EarliestDivergence)
	}
}
