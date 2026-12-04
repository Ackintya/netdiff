package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"netdiff/internal/ai"
	"netdiff/internal/snapshot"
	"netdiff/pkg/model"
)

func TestSanitizeTarget(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"api.corp:443", "api-corp-443"},
		{"10.10.0.2:8080", "10-10-0-2-8080"},
		{"https://example.com:8443/", "https-example-com-8443"},
		{"foo..bar--baz::qux", "foo-bar-baz-qux"},
	}

	for _, tt := range tests {
		got := sanitizeTarget(tt.input)
		if got != tt.expected {
			t.Errorf("sanitizeTarget(%q) = %q, want %q", tt.input, got, tt.expected)
		}
	}
}

func TestDefaultBaselinePath(t *testing.T) {
	path, err := defaultBaselinePath("api.internal.corp:443")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.HasSuffix(path, filepath.Join(".netdiff", "baselines", "api-internal-corp-443.ndiff")) {
		t.Errorf("unexpected baseline path: %s", path)
	}
}

func TestReorderArgs(t *testing.T) {
	args := []string{"api.corp:443", "-o", "out.ndiff", "-v"}
	reordered := reorderArgs(args)
	// Expected flags first: -o out.ndiff -v api.corp:443
	expected := []string{"-o", "out.ndiff", "-v", "api.corp:443"}
	if len(reordered) != len(expected) {
		t.Fatalf("expected length %d, got %d (%v)", len(expected), len(reordered), reordered)
	}
	for i := range expected {
		if reordered[i] != expected[i] {
			t.Errorf("arg[%d] = %q, want %q", i, reordered[i], expected[i])
		}
	}

	// Test baseline flag reordering
	diagArgs := []string{"api.corp:443", "--baseline", "custom.ndiff", "--ai"}
	diagReordered := reorderArgs(diagArgs)
	if diagReordered[0] != "--baseline" || diagReordered[1] != "custom.ndiff" {
		t.Errorf("unexpected reorder for --baseline: %v", diagReordered)
	}

	// Test ask flag reordering
	askArgs := []string{"host-a.ndiff", "host-b.ndiff", "--json", "Why does it fail?"}
	askReordered := reorderArgs(askArgs)
	if askReordered[0] != "--json" {
		t.Errorf("expected --json first, got: %v", askReordered)
	}

	// Test fix and watch flag reordering
	fixArgs := []string{"host-a.ndiff", "host-b.ndiff", "--apply", "--timeout", "15s", "-y"}
	fixReordered := reorderArgs(fixArgs)
	if fixReordered[0] != "--apply" {
		t.Errorf("expected --apply first in fix reorder, got: %v", fixReordered)
	}

	watchArgs := []string{"api.corp:443", "--interval", "10s", "--count", "5", "--json"}
	watchReordered := reorderArgs(watchArgs)
	if watchReordered[0] != "--interval" || watchReordered[1] != "10s" {
		t.Errorf("expected --interval 10s first in watch reorder, got: %v", watchReordered)
	}

	// Test export and remote flag reordering
	exportArgs := []string{"good.ndiff", "bad.ndiff", "--export", "out.svg", "--remote", "staging-host"}
	exportReordered := reorderArgs(exportArgs)
	if exportReordered[0] != "--export" || exportReordered[1] != "out.svg" || exportReordered[2] != "--remote" || exportReordered[3] != "staging-host" {
		t.Errorf("unexpected reorder for --export and --remote: %v", exportReordered)
	}

	// Test --generate flag reordering
	testArgs := []string{"--generate", "api.corp:443", "-o", "netdiff.yaml"}
	testReordered := reorderArgs(testArgs)
	if testReordered[0] != "--generate" || testReordered[1] != "api.corp:443" {
		t.Errorf("unexpected reorder for --generate: %v", testReordered)
	}
}

func TestShouldEnableAI(t *testing.T) {
	withKey := &ai.Reasoner{APIKey: "AIzaSyTest12345"}
	withoutKey := &ai.Reasoner{APIKey: ""}

	// 1. With key, default should be true
	if !shouldEnableAI(false, false, withKey) {
		t.Errorf("expected AI to be enabled by default when key is configured")
	}

	// 2. With key, but --no-ai passed, should be false
	if shouldEnableAI(false, true, withKey) {
		t.Errorf("expected --no-ai to disable AI even if key is configured")
	}

	// 3. Without key, default should be false
	if shouldEnableAI(false, false, withoutKey) {
		t.Errorf("expected AI to be disabled when key is not configured")
	}

	// 4. Without key, even with --ai passed, should return false (after printing prompt)
	if shouldEnableAI(true, false, withoutKey) {
		t.Errorf("expected shouldEnableAI to return false when key is missing")
	}
}

func TestHandleExport(t *testing.T) {
	tmpDir := t.TempDir()
	svgPath := filepath.Join(tmpDir, "test.svg")
	htmlPath := filepath.Join(tmpDir, "test.html")

	comp := &model.ComparisonReport{
		Target: model.Target{
			Raw:  "api.corp:443",
			Host: "api.corp",
			Port: 443,
		},
		WorkingSnapshot: &model.Snapshot{},
		FailingSnapshot: &model.Snapshot{},
	}
	exp := &ai.ExplanationReport{
		Summary: "Summary",
	}

	// 1. Export SVG
	handleExport(svgPath, comp, exp)
	svgData, err := os.ReadFile(svgPath)
	if err != nil {
		t.Fatalf("failed to read exported SVG: %v", err)
	}
	if !strings.Contains(string(svgData), "<svg") {
		t.Errorf("expected exported SVG to contain <svg")
	}

	// 2. Export HTML
	handleExport(htmlPath, comp, exp)
	htmlData, err := os.ReadFile(htmlPath)
	if err != nil {
		t.Fatalf("failed to read exported HTML: %v", err)
	}
	if !strings.Contains(string(htmlData), "<!DOCTYPE html>") {
		t.Errorf("expected exported HTML to contain <!DOCTYPE html>")
	}
}

type mockRemoteSSH struct {
	snap *model.Snapshot
}

func (m *mockRemoteSSH) CaptureSnapshot(ctx context.Context, sshSpec string, target string) (*model.Snapshot, error) {
	return m.snap, nil
}

type mockLocalCap struct {
	snap *model.Snapshot
}

func (m *mockLocalCap) Capture(ctx context.Context, target model.Target) (*model.Snapshot, error) {
	return m.snap, nil
}

func TestResolvePairSnapshotsWith_RemoteAndFiles(t *testing.T) {
	tmpDir := t.TempDir()
	goodFile := filepath.Join(tmpDir, "good.ndiff")
	badFile := filepath.Join(tmpDir, "bad.ndiff")

	goodSnap := &model.Snapshot{
		SchemaVersion: "ndiff/v1",
		Metadata:      model.SnapshotMetadata{Hostname: "local-good"},
		Target:        model.Target{Raw: "api.corp:443", Host: "api.corp", Port: 443},
	}
	badSnap := &model.Snapshot{
		SchemaVersion: "ndiff/v1",
		Metadata:      model.SnapshotMetadata{Hostname: "remote-bad"},
		Target:        model.Target{Raw: "api.corp:443", Host: "api.corp", Port: 443},
	}

	if err := snapshot.Save(goodFile, goodSnap); err != nil {
		t.Fatalf("failed to save good snapshot: %v", err)
	}
	if err := snapshot.Save(badFile, badSnap); err != nil {
		t.Fatalf("failed to save bad snapshot: %v", err)
	}

	// 1. Two files
	a, b, err := resolvePairSnapshotsWith(context.Background(), []string{goodFile, badFile}, "", "", "compare", true, nil, nil)
	if err != nil {
		t.Fatalf("unexpected error for file pair: %v", err)
	}
	if a.Metadata.Hostname != "local-good" || b.Metadata.Hostname != "remote-bad" {
		t.Errorf("unexpected hosts: %s / %s", a.Metadata.Hostname, b.Metadata.Hostname)
	}

	// 2. One file + remote SSH
	sshMock := &mockRemoteSSH{snap: badSnap}
	a, b, err = resolvePairSnapshotsWith(context.Background(), []string{goodFile}, "ops@staging", "", "explain", true, sshMock, nil)
	if err != nil {
		t.Fatalf("unexpected error for file + remote: %v", err)
	}
	if a.Metadata.Hostname != "local-good" || b.Metadata.Hostname != "remote-bad" {
		t.Errorf("unexpected hosts with file + remote: %s / %s", a.Metadata.Hostname, b.Metadata.Hostname)
	}

	// 3. Target + missing baseline fallback to local capture + remote SSH
	localCap := &mockLocalCap{snap: goodSnap}
	missingBaseline := filepath.Join(tmpDir, "nonexistent.ndiff")
	a, b, err = resolvePairSnapshotsWith(context.Background(), []string{"api.corp:443"}, "ops@staging", missingBaseline, "graph", true, sshMock, localCap)
	if err != nil {
		t.Fatalf("unexpected error for target + remote: %v", err)
	}
	if a.Metadata.Hostname != "local-good" || b.Metadata.Hostname != "remote-bad" {
		t.Errorf("unexpected hosts for target + remote: %s / %s", a.Metadata.Hostname, b.Metadata.Hostname)
	}
}

func TestRemoteCaptureEngine_SpecAdapter(t *testing.T) {
	expected := &model.Snapshot{
		SchemaVersion: "ndiff/v1",
		Metadata:      model.SnapshotMetadata{Hostname: "staging-01"},
		Target:        model.Target{Raw: "api.corp:443", Host: "api.corp", Port: 443},
	}
	eng := &remoteCaptureEngine{
		client:  &mockRemoteSSH{snap: expected},
		sshSpec: "ops@staging-01",
	}

	got, err := eng.Capture(context.Background(), expected.Target)
	if err != nil {
		t.Fatalf("unexpected remoteCaptureEngine error: %v", err)
	}
	if got.Metadata.Hostname != "staging-01" {
		t.Errorf("expected hostname staging-01, got %q", got.Metadata.Hostname)
	}
}
