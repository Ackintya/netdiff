package dag

import (
	"fmt"
	"strings"

	"netdiff/pkg/model"
)

type NodeType string

const (
	NodeHostname        NodeType = "Hostname"
	NodeDNS             NodeType = "DNS"
	NodeDestinationIP   NodeType = "Destination IP"
	NodePolicyRule      NodeType = "Policy Rule"
	NodeRouteTable      NodeType = "Route Table"
	NodeGateway         NodeType = "Gateway"
	NodeSourceAddress   NodeType = "Source Address"
	NodeEgressInterface NodeType = "Egress Interface"
	NodeMTU             NodeType = "MTU"
	NodeFirewall        NodeType = "Firewall"
	NodeProxy           NodeType = "Proxy"
	NodeNeighbor        NodeType = "Neighbor ARP"
	NodeTCP             NodeType = "TCP Connection"
	NodeTLS             NodeType = "TLS Handshake"
	NodeRouteLookup     NodeType = "Route Lookup"
)

// Node represents a point in the network dependency chain.
type Node struct {
	Type        NodeType `json:"type"`
	WorkingVal  string   `json:"working_val"`
	FailingVal  string   `json:"failing_val"`
	IsDivergent bool     `json:"is_divergent"`
	Children    []*Node  `json:"-"`
}

// DAG represents the evaluated dependency graph for a target connection.
type DAG struct {
	Root               *Node   `json:"root"`
	Nodes              []*Node `json:"nodes"`
	EarliestDivergence *Node   `json:"earliest_divergence,omitempty"`
}

// BuildDAG constructs and evaluates the dependency path between working and failing snapshots.
func BuildDAG(working, failing *model.Snapshot) *DAG {
	if working == nil || failing == nil {
		return nil
	}

	d := &DAG{}

	// 1. Hostname
	wHost := working.Target.Host
	fHost := failing.Target.Host
	nHostname := &Node{
		Type:        NodeHostname,
		WorkingVal:  wHost,
		FailingVal:  fHost,
		IsDivergent: wHost != fHost,
	}

	// 2. DNS
	wDNS := formatDNS(working.DNS)
	fDNS := formatDNS(failing.DNS)
	nDNS := &Node{
		Type:        NodeDNS,
		WorkingVal:  wDNS,
		FailingVal:  fDNS,
		IsDivergent: wDNS != fDNS,
	}

	// 3. Destination IP
	wDest := formatDestIP(working)
	fDest := formatDestIP(failing)
	nDest := &Node{
		Type:        NodeDestinationIP,
		WorkingVal:  wDest,
		FailingVal:  fDest,
		IsDivergent: wDest != fDest,
	}

	// 4. Policy Rule
	wRule := formatRule(working.Route)
	fRule := formatRule(failing.Route)
	nRule := &Node{
		Type:        NodePolicyRule,
		WorkingVal:  wRule,
		FailingVal:  fRule,
		IsDivergent: wRule != fRule,
	}

	// 5. Route Table
	wTable := formatTable(working.Route)
	fTable := formatTable(failing.Route)
	nTable := &Node{
		Type:        NodeRouteTable,
		WorkingVal:  wTable,
		FailingVal:  fTable,
		IsDivergent: wTable != fTable,
	}

	// Route lookup outcome
	wLookup := formatRouteLookup(working.Route)
	fLookup := formatRouteLookup(failing.Route)

	nLookup := &Node{
		Type:        NodeRouteLookup,
		WorkingVal:  wLookup,
		FailingVal:  fLookup,
		IsDivergent: wLookup != fLookup,
	}

	// 6. Gateway
	wGw := formatGw(working.Route)
	fGw := formatGw(failing.Route)
	nGw := &Node{
		Type:        NodeGateway,
		WorkingVal:  wGw,
		FailingVal:  fGw,
		IsDivergent: wGw != fGw,
	}

	// 7. Source Address
	wSrc := formatSrc(working.Route)
	fSrc := formatSrc(failing.Route)
	nSrc := &Node{
		Type:        NodeSourceAddress,
		WorkingVal:  wSrc,
		FailingVal:  fSrc,
		IsDivergent: wSrc != fSrc,
	}

	// 8. Egress Interface
	wIface := formatIface(working.Route, working.Interface)
	fIface := formatIface(failing.Route, failing.Interface)
	nIface := &Node{
		Type:        NodeEgressInterface,
		WorkingVal:  wIface,
		FailingVal:  fIface,
		IsDivergent: wIface != fIface,
	}

	// 9. Neighbor ARP
	wNeigh := formatNeighbor(working.Neighbor)
	fNeigh := formatNeighbor(failing.Neighbor)
	nNeigh := &Node{
		Type:        NodeNeighbor,
		WorkingVal:  wNeigh,
		FailingVal:  fNeigh,
		IsDivergent: wNeigh != fNeigh,
	}

	// 10. MTU
	wMTU := formatMTU(working.Interface)
	fMTU := formatMTU(failing.Interface)
	nMTU := &Node{
		Type:        NodeMTU,
		WorkingVal:  wMTU,
		FailingVal:  fMTU,
		IsDivergent: wMTU != fMTU,
	}

	// 11. TCP
	wTCP := formatTCP(working.TCP)
	fTCP := formatTCP(failing.TCP)
	nTCP := &Node{
		Type:        NodeTCP,
		WorkingVal:  wTCP,
		FailingVal:  fTCP,
		IsDivergent: wTCP != fTCP,
	}

	// Connect chain
	nHostname.Children = []*Node{nDNS}
	nDNS.Children = []*Node{nDest}

	d.Root = nHostname
	d.Nodes = []*Node{nHostname, nDNS, nDest}

	// Optional Proxy (if active on either host)
	if (working.Proxy != nil && working.Proxy.Active) || (failing.Proxy != nil && failing.Proxy.Active) {
		wProxy := formatProxy(working.Proxy)
		fProxy := formatProxy(failing.Proxy)
		nProxy := &Node{
			Type:        NodeProxy,
			WorkingVal:  wProxy,
			FailingVal:  fProxy,
			IsDivergent: wProxy != fProxy,
		}
		nDest.Children = []*Node{nProxy}
		nProxy.Children = []*Node{nRule}
		d.Nodes = append(d.Nodes, nProxy)
	} else {
		nDest.Children = []*Node{nRule}
	}

	nRule.Children = []*Node{nTable}
	nTable.Children = []*Node{nLookup}
	nLookup.Children = []*Node{nGw, nSrc, nIface}
	nIface.Children = []*Node{nNeigh}
	nNeigh.Children = []*Node{nMTU}

	d.Nodes = append(d.Nodes, nRule, nTable, nLookup, nGw, nSrc, nIface, nNeigh, nMTU)

	// Optional Firewall (if active on either host)
	if (working.Firewall != nil && working.Firewall.Active) || (failing.Firewall != nil && failing.Firewall.Active) {
		wFw := formatFirewall(working.Firewall)
		fFw := formatFirewall(failing.Firewall)
		nFw := &Node{
			Type:        NodeFirewall,
			WorkingVal:  wFw,
			FailingVal:  fFw,
			IsDivergent: wFw != fFw,
		}
		nMTU.Children = []*Node{nFw}
		nFw.Children = []*Node{nTCP}
		d.Nodes = append(d.Nodes, nFw)
	} else {
		nMTU.Children = []*Node{nTCP}
	}

	d.Nodes = append(d.Nodes, nTCP)

	// 12. Optional TLS Handshake (for TLS-enabled targets)
	if working.Target.IsTLS() || (working.TLS != nil || failing.TLS != nil) {
		wTLS := formatTLS(working.TLS)
		fTLS := formatTLS(failing.TLS)
		nTLS := &Node{
			Type:        NodeTLS,
			WorkingVal:  wTLS,
			FailingVal:  fTLS,
			IsDivergent: wTLS != fTLS,
		}
		nTCP.Children = []*Node{nTLS}
		d.Nodes = append(d.Nodes, nTLS)
	}

	// Find the earliest divergent node in order of propagation
	for _, n := range d.Nodes {
		if n.IsDivergent && n.Type != NodeHostname && n.Type != NodeTCP {
			d.EarliestDivergence = n
			break
		}
	}

	return d
}

func formatDNS(d *model.DNSReport) string {
	if d == nil {
		return "none"
	}
	if !d.Success {
		return "failed"
	}
	if len(d.ARecords) > 0 {
		return strings.Join(d.ARecords, ",")
	}
	return "resolved"
}

func formatDestIP(s *model.Snapshot) string {
	if s.Target.IsIP {
		return s.Target.Host
	}
	if s.Route != nil && s.Route.DestinationIP != "" {
		return s.Route.DestinationIP
	}
	if s.DNS != nil && len(s.DNS.ARecords) > 0 {
		return s.DNS.ARecords[0]
	}
	return "unknown"
}

func formatRule(r *model.RouteReport) string {
	if r == nil || r.PolicyRule == "" {
		return "default main"
	}
	return r.PolicyRule
}

func formatTable(r *model.RouteReport) string {
	if r == nil {
		return "main"
	}
	if r.TableName != "" {
		return r.TableName
	}
	return fmt.Sprintf("table %d", r.Table)
}

func formatGw(r *model.RouteReport) string {
	if r == nil || r.Gateway == "" {
		return "direct/none"
	}
	return r.Gateway
}

func formatSrc(r *model.RouteReport) string {
	if r == nil || r.PreferredSource == "" {
		return "auto"
	}
	return r.PreferredSource
}

func formatIface(r *model.RouteReport, i *model.InterfaceReport) string {
	name := "unknown"
	if r != nil && r.EgressInterface != "" {
		name = r.EgressInterface
	}
	base := name
	if i != nil && i.Role != "" {
		base = fmt.Sprintf("%s (%s)", name, i.Role)
	}
	if i != nil && strings.EqualFold(i.OperState, "down") {
		return base + " [down]"
	}
	return base
}

func formatFirewall(fw *model.FirewallReport) string {
	if fw == nil || !fw.Active {
		return "inactive"
	}
	if strings.TrimSpace(fw.Backend) != "" {
		return fmt.Sprintf("active (%s)", fw.Backend)
	}
	return "active"
}

func formatProxy(p *model.ProxyReport) string {
	if p == nil || !p.Active {
		return "none"
	}
	if strings.TrimSpace(p.HTTPSProxy) != "" {
		return p.HTTPSProxy
	}
	if strings.TrimSpace(p.HTTPProxy) != "" {
		return p.HTTPProxy
	}
	return "active"
}

func formatMTU(i *model.InterfaceReport) string {
	if i == nil || i.MTU <= 0 {
		return "1500"
	}
	return fmt.Sprintf("%d", i.MTU)
}

func formatTCP(t *model.TCPReport) string {
	if t == nil {
		return "unknown"
	}
	return string(t.Status)
}

func formatRouteLookup(r *model.RouteReport) string {
	if r == nil {
		return "unknown"
	}

	if r.Success {
		return "success"
	}

	if r.Error != "" {
		return "failed: " + r.Error
	}

	return "failed"
}

func formatNeighbor(n *model.NeighborReport) string {
	if n == nil || (n.IP == "" && n.State == "") {
		return "none"
	}
	if !n.Present {
		if n.State != "" {
			return fmt.Sprintf("%s (%s/unresolved)", n.IP, n.State)
		}
		return fmt.Sprintf("%s (incomplete/unresolved)", n.IP)
	}
	if n.State != "" {
		return fmt.Sprintf("%s [%s]", n.IP, n.State)
	}
	if n.MAC != "" {
		return fmt.Sprintf("%s (%s)", n.IP, n.MAC)
	}
	return n.IP
}

func formatTLS(t *model.TLSReport) string {
	if t == nil {
		return "none"
	}
	if !t.HandshakeSuccess {
		if t.ErrorCategory != "" && strings.TrimSpace(t.Error) != "" {
			return fmt.Sprintf("failed (%s: %s)", t.ErrorCategory, t.Error)
		}
		if t.ErrorCategory != "" {
			return fmt.Sprintf("failed (%s)", t.ErrorCategory)
		}
		if strings.TrimSpace(t.Error) != "" {
			return fmt.Sprintf("failed (%s)", t.Error)
		}
		return "failed"
	}
	cert := ""
	if t.Subject != "" {
		cert = fmt.Sprintf(" [%s]", t.Subject)
	}
	return fmt.Sprintf("%s%s", t.Version, cert)
}
