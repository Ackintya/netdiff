package remote

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"netdiff/pkg/model"
)

func TestParseSSHSpec(t *testing.T) {
	tests := []struct {
		input    string
		wantHost string
		wantPort string
		wantErr  bool
	}{
		{
			input:    "staging-box",
			wantHost: "staging-box",
			wantPort: "",
		},
		{
			input:    "root@10.0.0.5",
			wantHost: "root@10.0.0.5",
			wantPort: "",
		},
		{
			input:    "deploy@api.corp.internal:2222",
			wantHost: "deploy@api.corp.internal",
			wantPort: "2222",
		},
		{
			input:    "192.168.1.100:22",
			wantHost: "192.168.1.100",
			wantPort: "22",
		},
		{
			input:    "ops@[::1]:2222",
			wantHost: "ops@::1",
			wantPort: "2222",
		},
		{
			input:    "[2001:db8::1]",
			wantHost: "2001:db8::1",
			wantPort: "",
		},
		{
			input:   "",
			wantErr: true,
		},
		{
			input:   "host:notaport",
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			host, port, err := ParseSSHSpec(tt.input)
			if (err != nil) != tt.wantErr {
				t.Fatalf("ParseSSHSpec(%q) error = %v, wantErr %v", tt.input, err, tt.wantErr)
			}
			if !tt.wantErr {
				if host != tt.wantHost {
					t.Errorf("host = %q, want %q", host, tt.wantHost)
				}
				if port != tt.wantPort {
					t.Errorf("port = %q, want %q", port, tt.wantPort)
				}
			}
		})
	}
}

type fakeRunner struct {
	stdout []byte
	stderr []byte
	err    error
	got    []string
}

func (f *fakeRunner) Run(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
	f.got = append([]string{name}, args...)
	return f.stdout, f.stderr, f.err
}

func TestSystemSSHClient_CaptureSnapshot_WithBannerAndTrailingText(t *testing.T) {
	snap := model.Snapshot{
		SchemaVersion: "ndiff/v1",
		Metadata:      model.SnapshotMetadata{Hostname: "staging-01", OS: "linux"},
		Target:        model.Target{Raw: "api.corp:443", Host: "api.corp", Port: 443},
	}
	payload, _ := json.Marshal(snap)
	wrapped := append([]byte("Welcome to Ubuntu!\n"), payload...)
	wrapped = append(wrapped, []byte("\nConnection closed cleanly.\n")...)

	runner := &fakeRunner{stdout: wrapped}
	client := &SystemSSHClient{Runner: runner}

	got, err := client.CaptureSnapshot(context.Background(), "deploy@staging-01:2222", "api.corp:443")
	if err != nil {
		t.Fatalf("CaptureSnapshot failed: %v", err)
	}
	if got.Metadata.Hostname != "staging-01" {
		t.Errorf("expected hostname staging-01, got %q", got.Metadata.Hostname)
	}

	cmdStr := strings.Join(runner.got, " ")
	if !strings.Contains(cmdStr, "netdiff capture -j 'api.corp:443'") {
		t.Errorf("expected remote command to invoke 'netdiff capture -j', got: %s", cmdStr)
	}
	if !strings.Contains(cmdStr, "-p 2222") {
		t.Errorf("expected -p 2222 in ssh args, got: %s", cmdStr)
	}
}

func TestSystemSSHClient_Errors(t *testing.T) {
	t.Run("missing binary", func(t *testing.T) {
		client := &SystemSSHClient{Runner: &fakeRunner{
			stderr: []byte("bash: line 1: netdiff: command not found"),
			err:    errors.New("exit status 127"),
		}}
		_, err := client.CaptureSnapshot(context.Background(), "staging", "api.corp:443")
		if err == nil || !strings.Contains(err.Error(), "go install") {
			t.Errorf("expected install hint error, got: %v", err)
		}
	})

	t.Run("permission denied", func(t *testing.T) {
		client := &SystemSSHClient{Runner: &fakeRunner{
			stderr: []byte("deploy@staging: Permission denied (publickey)."),
			err:    errors.New("exit status 255"),
		}}
		_, err := client.CaptureSnapshot(context.Background(), "deploy@staging", "api.corp:443")
		if err == nil || !strings.Contains(err.Error(), "authentication failed") {
			t.Errorf("expected auth failed error, got: %v", err)
		}
	})

	t.Run("non-json output", func(t *testing.T) {
		client := &SystemSSHClient{Runner: &fakeRunner{
			stdout: []byte("plain text error instead of json"),
		}}
		_, err := client.CaptureSnapshot(context.Background(), "staging", "api.corp:443")
		if err == nil || !strings.Contains(err.Error(), "no JSON object found") {
			t.Errorf("expected no JSON object error, got: %v", err)
		}
	})
}

type MockSSHClient struct {
	SnapFunc func(ctx context.Context, sshSpec string, target string) (*model.Snapshot, error)
}

func (m *MockSSHClient) CaptureSnapshot(ctx context.Context, sshSpec string, target string) (*model.Snapshot, error) {
	return m.SnapFunc(ctx, sshSpec, target)
}

func TestMockSSHClient(t *testing.T) {
	mock := &MockSSHClient{
		SnapFunc: func(ctx context.Context, sshSpec string, target string) (*model.Snapshot, error) {
			return &model.Snapshot{
				Target: model.Target{
					Raw:  target,
					Host: "example.com",
					Port: 443,
				},
				Metadata: model.SnapshotMetadata{
					Hostname: "remote-staging-node",
				},
			}, nil
		},
	}

	snap, err := mock.CaptureSnapshot(context.Background(), "user@host", "example.com:443")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if snap.Metadata.Hostname != "remote-staging-node" {
		t.Errorf("expected remote hostname, got %s", snap.Metadata.Hostname)
	}
}
