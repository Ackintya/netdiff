package remote

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"netdiff/pkg/model"
)

// SSHClient defines the interface for remote snapshot capture.
type SSHClient interface {
	CaptureSnapshot(ctx context.Context, sshSpec string, target string) (*model.Snapshot, error)
}

// CommandRunner executes the ssh command; abstracted for clean unit testing.
type CommandRunner interface {
	Run(ctx context.Context, name string, args ...string) (stdout []byte, stderr []byte, err error)
}

type osRunner struct{}

func (osRunner) Run(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	return stdout.Bytes(), stderr.Bytes(), err
}

// SystemSSHClient executes remote captures using the local OpenSSH client.
type SystemSSHClient struct {
	Runner CommandRunner
}

// NewClient returns a new default SSH client.
func NewClient() SSHClient {
	return &SystemSSHClient{Runner: osRunner{}}
}

// ParseSSHSpec parses a remote spec like "user@host:2222", "host:22", "[::1]:2222",
// or "user@host" into the ssh destination and optional port.
func ParseSSHSpec(spec string) (host string, port string, err error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return "", "", fmt.Errorf("remote SSH specification cannot be empty")
	}

	userPart := ""
	hostPart := spec
	if at := strings.LastIndex(spec, "@"); at != -1 {
		userPart = spec[:at+1]
		hostPart = spec[at+1:]
	}

	if hostPart == "" {
		return "", "", fmt.Errorf("missing host in SSH specification %q", spec)
	}

	// Check bracketed IPv6 or host:port via net.SplitHostPort
	if h, p, splitErr := net.SplitHostPort(hostPart); splitErr == nil {
		if p != "" {
			if _, numErr := strconv.Atoi(p); numErr != nil {
				return "", "", fmt.Errorf("invalid SSH port %q in %q", p, spec)
			}
		}
		if h == "" {
			return "", "", fmt.Errorf("missing host in SSH specification %q", spec)
		}
		return userPart + h, p, nil
	}

	// Handle bare bracketed IPv6 without port like "[::1]"
	if strings.HasPrefix(hostPart, "[") && strings.HasSuffix(hostPart, "]") {
		h := strings.TrimSuffix(strings.TrimPrefix(hostPart, "["), "]")
		return userPart + h, "", nil
	}

	return spec, "", nil
}

// shellQuote wraps a value in POSIX single quotes safely for remote sh execution.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'"
}

// BuildSSHArgs builds the OpenSSH CLI arguments and remote capture command.
func BuildSSHArgs(host, port, target string) []string {
	args := []string{
		"-o", "BatchMode=yes",
		"-o", "ConnectTimeout=8",
	}
	if port != "" {
		args = append(args, "-p", port)
	}

	remoteCmd := fmt.Sprintf(`PATH="$PATH:/usr/local/bin:/usr/bin:$HOME/.local/bin:$HOME/go/bin" netdiff capture -j %s`, shellQuote(target))
	return append(args, host, remoteCmd)
}

// CaptureSnapshot connects to the remote host via SSH, executes 'netdiff capture -j <target>',
// and parses the resulting JSON snapshot directly from stdout.
func (c *SystemSSHClient) CaptureSnapshot(ctx context.Context, sshSpec string, target string) (*model.Snapshot, error) {
	host, port, err := ParseSSHSpec(sshSpec)
	if err != nil {
		return nil, err
	}

	if ctx == nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.Background(), 25*time.Second)
		defer cancel()
	}

	runner := c.Runner
	if runner == nil {
		runner = osRunner{}
	}

	args := BuildSSHArgs(host, port, target)
	stdout, stderr, runErr := runner.Run(ctx, "ssh", args...)
	if runErr != nil {
		errOutput := strings.TrimSpace(string(stderr))
		if strings.Contains(errOutput, "netdiff: command not found") || strings.Contains(errOutput, "netdiff: not found") {
			return nil, fmt.Errorf("remote host '%s' does not have 'netdiff' installed in PATH.\nInstall on remote host with: ssh %s 'go install github.com/Ackintya/netdiff/cmd/netdiff@latest'", host, host)
		}
		if strings.Contains(errOutput, "Permission denied") {
			return nil, fmt.Errorf("ssh authentication failed for '%s': %s", host, errOutput)
		}
		if strings.Contains(errOutput, "Connection refused") {
			return nil, fmt.Errorf("ssh connection refused to '%s': %s", host, errOutput)
		}
		if errOutput != "" {
			return nil, fmt.Errorf("ssh command failed on '%s': %s", host, errOutput)
		}
		return nil, fmt.Errorf("ssh execution failed: %w", runErr)
	}

	if len(stdout) == 0 {
		return nil, fmt.Errorf("remote host '%s' returned empty output for target '%s'", host, target)
	}

	// Skip any SSH MOTD/banner lines prior to JSON object and decode cleanly
	firstBrace := bytes.IndexByte(stdout, '{')
	if firstBrace == -1 {
		return nil, fmt.Errorf("invalid response from remote netdiff: no JSON object found in output:\n%s", string(stdout))
	}

	var snap model.Snapshot
	dec := json.NewDecoder(bytes.NewReader(stdout[firstBrace:]))
	if err := dec.Decode(&snap); err != nil {
		return nil, fmt.Errorf("failed to parse remote snapshot JSON: %w", err)
	}

	return &snap, nil
}
