package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"netdiff/internal/ai"
	"netdiff/internal/config"
	"netdiff/internal/diff"
	"netdiff/internal/printer"
	"netdiff/internal/probe"
	"netdiff/internal/remediation"
	"netdiff/internal/remote"
	"netdiff/internal/report"
	"netdiff/internal/snapshot"
	"netdiff/internal/spec"
	"netdiff/internal/target"
	"netdiff/internal/ui"
	"netdiff/internal/watch"
	"netdiff/pkg/model"
	"netdiff/pkg/version"
	"os/signal"
	"syscall"
)

var appVersion = version.Version

func printUsage() {
	fmt.Printf(`NetDiff v%s - Explain why a network connection works in one environment and fails in another.

Usage:
  netdiff <command> [arguments]

Commands:
  diagnose <target>       Diagnose target connectivity against saved baseline (single-command workflow)
  check <target>          Fast reachability probe with one-line summary
  capture <target>        Capture relevant network state for a target (e.g. host:port)
  compare <good> <bad>    Compare two .ndiff captures and rank causal path differences
  graph <good> <bad>      Render terminal ASCII/Unicode causal dependency graph
  explain <good> <bad>    Synthesize diagnosis hypotheses and recommend next validation probe
  ask <good> <bad> "<q>"  Ask natural language debugging questions grounded in snapshot evidence
  fix <good> <bad>        Guarded automated remediation with canary probe & rollback protection
  fix <target>            Guarded automated remediation for target using baseline snapshot
  watch <target>          Proactive baseline drift monitor auditing network state continuously
  test [spec.yaml]        Execute declarative network assertions for CI/CD gates
  report <good> <bad>     Generate incident report in markdown, interactive HTML, or vector SVG
  ui <good> <bad>         Launch interactive web dashboard visualizing the dual dependency DAGs
  probe <name> [param]    Execute a bounded validation probe from the catalog
  auth [key]              Configure Gemini API key for AI reasoning and diagnosis
  config <subcommand>     Manage NetDiff configuration (show, set-key, clear)
  version                 Display version information

Flags for 'diagnose':
  -b, --baseline <file>   Use custom baseline .ndiff snapshot (default: ~/.netdiff/baselines/<target>.ndiff)
  -u, --update            Update/record baseline snapshot with current network state
  -g, --graph             Render terminal causal dependency graph
  --html <file>           Export standalone interactive HTML report to file
  --ai                    Force Gemini AI reasoning synthesis layer
  --no-ai                 Disable Gemini AI reasoning and use local deterministic engine
  --validate              Immediately execute recommended validation probe against target

Flags for 'check':
  (none - fast reachability test)

Flags for 'capture':
  -o, --output <file>     Path to output .ndiff snapshot file (default: prints summary)
  -j, --json              Output raw .ndiff JSON snapshot directly to stdout
  --remote <host>         Capture network state remotely via SSH (e.g. user@staging)

Flags for 'compare':
  -g, --graph             Render terminal causal dependency graph
  -v, --verbose           Show lower-priority path differences
  -j, --json              Output machine-readable JSON comparison
  --remote <host>         Capture second snapshot remotely via SSH
  --export, -o <file>     Export visual graph to file (.svg vector or .html)
  -b, --baseline <file>   Use custom baseline snapshot
  --ai                    Force Gemini AI reasoning synthesis layer
  --no-ai                 Disable Gemini AI reasoning

Flags for 'graph':
  --export, -o <file>     Export visual graph to file (.svg vector or .html)
  --remote <host>         Capture second snapshot remotely via SSH
  -b, --baseline <file>   Use custom baseline snapshot
  --ai                    Force Gemini AI reasoning synthesis layer
  --no-ai                 Disable Gemini AI reasoning

Flags for 'explain':
  --remote <host>         Capture second snapshot remotely via SSH
  -b, --baseline <file>   Use custom baseline snapshot (when used with --remote)
  --ai                    Force Gemini AI reasoning synthesis layer
  --no-ai                 Disable Gemini AI reasoning and use local deterministic engine
  --validate              Immediately execute recommended validation probe against target

Flags for 'ask':
  -b, --baseline <file>   Use custom baseline .ndiff snapshot (when target is used)
  --remote <host>         Capture failing snapshot remotely via SSH
  -j, --json              Output answer as JSON

Flags for 'fix':
  --dry-run               Simulate and display remediation without modifying system (default)
  --apply                 Execute verified remediation command
  -y, --yes               Skip confirmation prompt when running with --apply
  -b, --baseline <file>   Use custom baseline .ndiff snapshot (when target is used)
  --remote <host>         Capture failing snapshot remotely via SSH for comparison
  --timeout <dur>         Timeout for remediation & canary verification (default: 10s)
  --no-rollback           Disable automated rollback if canary probe fails
  --ai                    Force Gemini AI reasoning synthesis layer
  --no-ai                 Disable Gemini AI reasoning and use local deterministic engine

Flags for 'watch':
  -b, --baseline <file>   Custom baseline snapshot (default: ~/.netdiff/baselines/<target>.ndiff)
  --interval <duration>   Audit polling interval (default: 30s)
  --count <n>             Stop after N audits (default: 0, runs indefinitely until Ctrl+C)
  --alert-on-divergence   Trigger audio bell alert on drift detection
  --json                  Stream events as line-delimited JSON (NDJSON)
  --once                  Audit baseline drift once and exit (exit 0: healthy, 2: drift detected)

Flags for 'test':
  --generate <target|file> Generate starter netdiff.yaml assertions from live target or .ndiff snapshot
  -o, --output <file>      Write generated assertion spec to file (when using --generate)
  -j, --json               Output structured JSON test suite results
  --remote <host>          Execute live assertions or --generate capture remotely via SSH
  --timeout <dur>          Per-target assertion capture timeout (default: 10s, or 25s with --remote)

Flags for 'report':
  -o, --output <file>     Output report to file instead of stdout (.md, .html, or .svg)
  --html                  Generate standalone interactive HTML report (offline-capable)
  --remote <host>         Capture second snapshot remotely via SSH
  -b, --baseline <file>   Use custom baseline snapshot (when used with --remote)
  --ai                    Force Gemini AI reasoning synthesis layer
  --no-ai                 Disable Gemini AI reasoning

Flags for 'ui':
  -p, --port <port>       Local HTTP port to serve UI on (default: 8080)
  --remote <host>         Capture second snapshot remotely via SSH
  -b, --baseline <file>   Use custom baseline snapshot (when used with --remote)
  --no-browser            Do not automatically open default web browser
  --ai                    Enable Gemini AI reasoning synthesis in UI

Flags for 'probe':
  -t, --target <host:port> Target connection to validate

Examples:
  netdiff auth AIzaSy...                         # Configure Gemini API key once
  netdiff auth                                   # Interactive prompt to enter API key
  netdiff config show                            # Display current configuration & AI status
  netdiff diagnose api.internal.corp:443
  netdiff diagnose api.internal.corp:443 --validate
  netdiff check api.internal.corp:443
  netdiff capture api.internal.corp:443 -o host-a.ndiff
  netdiff capture api.internal.corp:443 -j       # JSON snapshot to stdout
  netdiff compare host-a.ndiff host-b.ndiff
  netdiff compare api.internal.corp:443 --remote deploy@staging
  netdiff graph host-a.ndiff host-b.ndiff --export incident.svg
  netdiff explain host-a.ndiff host-b.ndiff
  netdiff ask host-a.ndiff host-b.ndiff "Why is the connection timing out?"
  netdiff fix host-a.ndiff host-b.ndiff --dry-run
  netdiff fix host-a.ndiff host-b.ndiff --apply -y
  netdiff watch api.internal.corp:443 --interval 15s
  netdiff test --generate api.internal.corp:443 -o netdiff.yaml
  netdiff test netdiff.yaml
  netdiff test netdiff.yaml --remote deploy@staging
  netdiff report host-a.ndiff host-b.ndiff -o incident.html
  netdiff ui host-a.ndiff host-b.ndiff -p 8080
  netdiff probe TEST_INTERFACE_STATE eth0
  netdiff probe TEST_TCP_BIND_INTERFACE tun0 -t api.internal.corp:443
`, appVersion)
}

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	command := os.Args[1]
	switch command {
	case "help", "-h", "--help":
		printUsage()

	case "version", "-v", "--version":
		fmt.Printf("netdiff version %s\n", appVersion)

	case "auth":
		runAuth(os.Args[2:])

	case "config":
		runConfig(os.Args[2:])

	case "diagnose":
		runDiagnose(os.Args[2:])

	case "check":
		runCheck(os.Args[2:])

	case "capture":
		runCapture(os.Args[2:])

	case "compare":
		runCompare(os.Args[2:])

	case "graph":
		runGraph(os.Args[2:])

	case "explain":
		runExplain(os.Args[2:])

	case "ask":
		runAsk(os.Args[2:])

	case "fix":
		runFix(os.Args[2:])

	case "watch":
		runWatch(os.Args[2:])

	case "test":
		runTest(os.Args[2:])

	case "report":
		runReport(os.Args[2:])

	case "ui":
		runUI(os.Args[2:])

	case "probe":
		runProbe(os.Args[2:])

	default:
		fmt.Fprintf(os.Stderr, "Unknown command: %s\n\n", command)
		printUsage()
		os.Exit(1)
	}
}

func runDiagnose(args []string) {
	fs := flag.NewFlagSet("diagnose", flag.ExitOnError)
	baselineFile := fs.String("b", "", "Custom baseline .ndiff snapshot file")
	fs.StringVar(baselineFile, "baseline", "", "Custom baseline .ndiff snapshot file")
	updateBaseline := fs.Bool("u", false, "Update baseline with current network state")
	fs.BoolVar(updateBaseline, "update", false, "Update baseline with current network state")
	htmlOutput := fs.String("html", "", "Export standalone interactive HTML report to file")
	graphFlag := fs.Bool("g", false, "Render terminal causal dependency graph")
	fs.BoolVar(graphFlag, "graph", false, "Render terminal causal dependency graph")
	aiFlag := fs.Bool("ai", false, "Force Gemini AI reasoning synthesis layer")
	noAIFlag := fs.Bool("no-ai", false, "Disable Gemini AI reasoning and use local deterministic engine")
	validateFlag := fs.Bool("validate", false, "Immediately execute recommended validation probe against target")

	args = reorderArgs(args)
	if err := fs.Parse(args); err != nil {
		os.Exit(1)
	}

	remaining := fs.Args()
	if len(remaining) < 1 {
		fmt.Fprintln(os.Stderr, "Error: diagnose requires a target in 'host:port' format (e.g., netdiff diagnose api.corp:443)")
		os.Exit(1)
	}

	tgt, err := target.Parse(remaining[0])
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error parsing target %q: %v\n", remaining[0], err)
		os.Exit(1)
	}

	bPath := *baselineFile
	if bPath == "" {
		var err error
		bPath, err = defaultBaselinePath(tgt.Raw)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error determining baseline path: %v\n", err)
			os.Exit(1)
		}
	}

	p := printer.New()
	engine := probe.NewEngine()

	// If updating or baseline does not exist yet: capture baseline
	_, statErr := os.Stat(bPath)
	if *updateBaseline || os.IsNotExist(statErr) {
		fmt.Printf("Capturing baseline network state for %s...\n", tgt.Raw)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		snap, err := engine.Capture(ctx, tgt)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error capturing baseline: %v\n", err)
			os.Exit(1)
		}

		if err := os.MkdirAll(filepath.Dir(bPath), 0755); err != nil {
			fmt.Fprintf(os.Stderr, "Error creating baseline directory: %v\n", err)
			os.Exit(1)
		}

		if err := snapshot.Save(bPath, snap); err != nil {
			fmt.Fprintf(os.Stderr, "Error saving baseline: %v\n", err)
			os.Exit(1)
		}

		p.PrintCapturePath(snap)
		fmt.Printf("✓ Baseline captured and saved to %s\n", bPath)
		fmt.Printf("To diagnose connection issues in the future, run:\n  netdiff diagnose %s\n\n", tgt.Raw)
		return
	}

	// Baseline exists: load baseline, capture current state, compare and explain
	baseSnap, err := snapshot.Load(bPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error loading baseline %s: %v\n", bPath, err)
		os.Exit(1)
	}

	fmt.Printf("Capturing current network state for %s...\n", tgt.Raw)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	currSnap, err := engine.Capture(ctx, tgt)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error capturing current state: %v\n", err)
		os.Exit(1)
	}

	comparison := diff.Compare(baseSnap, currSnap)
	reasoner := ai.NewReasoner()
	useAI := shouldEnableAI(*aiFlag, *noAIFlag, reasoner)
	explanation, err := reasoner.Explain(ctx, comparison, useAI)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error generating explanation: %v\n", err)
		os.Exit(1)
	}

	if *graphFlag {
		p.PrintGraph(comparison, explanation)
	} else {
		p.PrintDiagnosis(comparison, explanation)
	}

	if *htmlOutput != "" {
		htmlContent := report.GenerateHTML(comparison, explanation)
		if err := os.WriteFile(*htmlOutput, []byte(htmlContent), 0644); err != nil {
			fmt.Fprintf(os.Stderr, "Error writing HTML report: %v\n", err)
		} else {
			fmt.Printf("✓ Standalone interactive HTML report saved to %s\n", *htmlOutput)
		}
	}

	// Active validation probe
	if *validateFlag && explanation.NextBestProbe != nil {
		fmt.Printf("%s%s=== Executing Active Validation Probe: %s(%s) ===%s\n",
			printer.ColorBold, printer.ColorMagenta, explanation.NextBestProbe.ProbeName, explanation.NextBestProbe.Parameter, printer.ColorReset)
		fmt.Printf("%s[Notice] Validation probe executes in the current local environment. If snapshots were captured inside a network namespace or remote host, run probe in that environment (e.g. 'ip netns exec <ns> netdiff probe ...').%s\n",
			printer.ColorYellow, printer.ColorReset)
		fmt.Printf("Testing against %s...\n", comparison.Target.Raw)

		probeCtx, pCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer pCancel()

		res, err := probe.ExecuteProbe(probeCtx, comparison.Target, explanation.NextBestProbe.ProbeName, explanation.NextBestProbe.Parameter)
		if err != nil {
			fmt.Printf("%sValidation probe failed to execute: %v%s\n\n", printer.ColorRed, err, printer.ColorReset)
			return
		}

		statusColor := printer.ColorGreen
		statusSymbol := "✓ VALIDATION SUCCESS"
		if !res.Success {
			statusColor = printer.ColorRed
			statusSymbol = "✗ VALIDATION FAILED"
		}

		fmt.Printf("\n%s%s=== Probe Result: %s ===%s\n", printer.ColorBold, statusColor, statusSymbol, printer.ColorReset)
		fmt.Printf("%s\n", res.Output)
		renderProbeAssessment(explanation.NextBestProbe.ProbeName, res)
	}

	if (currSnap.TCP != nil && currSnap.TCP.Status != model.TCPStatusConnected) || (currSnap.TLS != nil && !currSnap.TLS.HandshakeSuccess) {
		os.Exit(1)
	}
}

func runCheck(args []string) {
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "Error: check requires a target in 'host:port' format (e.g., netdiff check api.corp:443)")
		os.Exit(1)
	}

	tgt, err := target.Parse(args[0])
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error parsing target %q: %v\n", args[0], err)
		os.Exit(1)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	engine := probe.NewEngine()
	snap, err := engine.Capture(ctx, tgt)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Check failed: %v\n", err)
		os.Exit(1)
	}

	p := printer.New()
	p.PrintCheck(snap)

	if snap.TCP == nil || snap.TCP.Status != model.TCPStatusConnected || (snap.TLS != nil && !snap.TLS.HandshakeSuccess) {
		os.Exit(1)
	}
}

func runCapture(args []string) {
	fs := flag.NewFlagSet("capture", flag.ExitOnError)
	outputFile := fs.String("o", "", "Path to output .ndiff snapshot file")
	fs.StringVar(outputFile, "output", "", "Path to output .ndiff snapshot file")
	asJSON := fs.Bool("j", false, "Output raw .ndiff JSON snapshot directly to stdout")
	fs.BoolVar(asJSON, "json", false, "Output raw .ndiff JSON snapshot directly to stdout")
	remoteHost := fs.String("remote", "", "Execute capture remotely via SSH (e.g. user@staging)")

	args = reorderArgs(args)
	if err := fs.Parse(args); err != nil {
		os.Exit(1)
	}

	remaining := fs.Args()
	if len(remaining) < 1 {
		fmt.Fprintln(os.Stderr, "Error: capture requires a target in 'host:port' format (e.g., netdiff capture api.corp:443)")
		os.Exit(1)
	}

	tgt, err := target.Parse(remaining[0])
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error parsing target %q: %v\n", remaining[0], err)
		os.Exit(1)
	}

	var snap *model.Snapshot
	if *remoteHost != "" {
		if !*asJSON {
			fmt.Printf("Capturing remote network state for %s via ssh to %s...\n", tgt.Raw, *remoteHost)
		}
		sshClient := remote.NewClient()
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		defer cancel()
		snap, err = sshClient.CaptureSnapshot(ctx, *remoteHost, tgt.Raw)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Remote capture error: %v\n", err)
			os.Exit(1)
		}
	} else {
		if !*asJSON {
			fmt.Printf("Capturing target-specific network state for %s...\n", tgt.Raw)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		engine := probe.NewEngine()
		snap, err = engine.Capture(ctx, tgt)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error during capture: %v\n", err)
			os.Exit(1)
		}
	}

	if *outputFile != "" {
		if err := snapshot.Save(*outputFile, snap); err != nil {
			fmt.Fprintf(os.Stderr, "Error saving snapshot: %v\n", err)
			os.Exit(1)
		}
		if !*asJSON {
			p := printer.New()
			p.PrintCapturePath(snap)
			fmt.Printf("✓ Saved snapshot to %s\n", *outputFile)
		}
	} else if !*asJSON {
		p := printer.New()
		p.PrintCapturePath(snap)
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(snap); err != nil {
			fmt.Fprintf(os.Stderr, "Error encoding snapshot JSON: %v\n", err)
			os.Exit(1)
		}
	}
}

type localCapturer interface {
	Capture(ctx context.Context, target model.Target) (*model.Snapshot, error)
}

// resolvePairSnapshots loads working & failing snapshots from local files or streams the
// second snapshot remotely over SSH when remoteHost is provided.
func resolvePairSnapshots(args []string, remoteHost, baselineFile, cmdName string, quiet bool) (*model.Snapshot, *model.Snapshot, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	return resolvePairSnapshotsWith(ctx, args, remoteHost, baselineFile, cmdName, quiet, remote.NewClient(), probe.NewEngine())
}

func resolvePairSnapshotsWith(ctx context.Context, args []string, remoteHost, baselineFile, cmdName string, quiet bool, sshClient remote.SSHClient, engine localCapturer) (*model.Snapshot, *model.Snapshot, error) {
	if remoteHost != "" {
		if len(args) < 1 {
			return nil, nil, fmt.Errorf("%s with --remote requires a target or local snapshot (e.g. netdiff %s api.corp:443 --remote staging)", cmdName, cmdName)
		}

		var snapA *model.Snapshot
		var targetRaw string

		if _, statErr := os.Stat(args[0]); statErr == nil {
			var err error
			snapA, err = snapshot.Load(args[0])
			if err != nil {
				return nil, nil, fmt.Errorf("loading %s: %w", args[0], err)
			}
			targetRaw = snapA.Target.Raw
		} else {
			tgt, parseErr := target.Parse(args[0])
			if parseErr != nil {
				return nil, nil, fmt.Errorf("parsing target %q: %w", args[0], parseErr)
			}
			targetRaw = tgt.Raw

			bPath := baselineFile
			if bPath == "" {
				bPath, _ = defaultBaselinePath(tgt.Raw)
			}
			if _, statErr := os.Stat(bPath); statErr == nil {
				var err error
				snapA, err = snapshot.Load(bPath)
				if err != nil {
					return nil, nil, fmt.Errorf("loading baseline %s: %w", bPath, err)
				}
			} else {
				if !quiet {
					fmt.Printf("Capturing local snapshot for %s...\n", tgt.Raw)
				}
				var err error
				snapA, err = engine.Capture(ctx, tgt)
				if err != nil {
					return nil, nil, fmt.Errorf("capturing local snapshot: %w", err)
				}
			}
		}

		if !quiet {
			fmt.Printf("Capturing remote snapshot for %s via ssh to %s...\n", targetRaw, remoteHost)
		}
		snapB, err := sshClient.CaptureSnapshot(ctx, remoteHost, targetRaw)
		if err != nil {
			return nil, nil, fmt.Errorf("remote capture error: %w", err)
		}
		return snapA, snapB, nil
	}

	if len(args) < 2 {
		return nil, nil, fmt.Errorf("%s requires two snapshot files: netdiff %s <good.ndiff> <bad.ndiff>", cmdName, cmdName)
	}

	snapA, err := snapshot.Load(args[0])
	if err != nil {
		return nil, nil, fmt.Errorf("loading %s: %w", args[0], err)
	}

	snapB, err := snapshot.Load(args[1])
	if err != nil {
		return nil, nil, fmt.Errorf("loading %s: %w", args[1], err)
	}

	return snapA, snapB, nil
}

func runCompare(args []string) {
	fs := flag.NewFlagSet("compare", flag.ExitOnError)
	verbose := fs.Bool("v", false, "Show lower-priority differences")
	fs.BoolVar(verbose, "verbose", false, "Show lower-priority differences")
	asJSON := fs.Bool("j", false, "Output machine-readable JSON")
	fs.BoolVar(asJSON, "json", false, "Output machine-readable JSON")
	graphFlag := fs.Bool("g", false, "Render terminal causal dependency graph")
	fs.BoolVar(graphFlag, "graph", false, "Render terminal causal dependency graph")
	exportFile := fs.String("export", "", "Export visual graph to file (.svg or .html)")
	fs.StringVar(exportFile, "o", "", "Export visual graph to file (.svg or .html)")
	remoteHost := fs.String("remote", "", "Capture second snapshot remotely via SSH (e.g. user@staging)")
	baselineFile := fs.String("b", "", "Custom baseline snapshot")
	fs.StringVar(baselineFile, "baseline", "", "Custom baseline snapshot")
	aiFlag := fs.Bool("ai", false, "Force Gemini AI reasoning synthesis layer")
	noAIFlag := fs.Bool("no-ai", false, "Disable Gemini AI reasoning and use local deterministic engine")

	args = reorderArgs(args)
	if err := fs.Parse(args); err != nil {
		os.Exit(1)
	}

	snapA, snapB, err := resolvePairSnapshots(fs.Args(), *remoteHost, *baselineFile, "compare", *asJSON)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}

	comparison := diff.Compare(snapA, snapB)
	reasoner := ai.NewReasoner()
	useAI := false
	if *exportFile != "" || *graphFlag {
		useAI = shouldEnableAI(*aiFlag, *noAIFlag, reasoner)
	}
	explanation, expErr := reasoner.Explain(context.Background(), comparison, useAI)
	if expErr != nil && !*asJSON {
		fmt.Fprintf(os.Stderr, "Warning: reasoning fallback used (%v)\n", expErr)
	}

	if *exportFile != "" {
		handleExport(*exportFile, comparison, explanation)
		return
	}

	p := printer.New()
	if *graphFlag {
		p.PrintGraph(comparison, explanation)
		return
	}

	if err := p.PrintComparison(comparison, *asJSON, *verbose); err != nil {
		fmt.Fprintf(os.Stderr, "Error rendering comparison: %v\n", err)
		os.Exit(1)
	}
}

func runGraph(args []string) {
	fs := flag.NewFlagSet("graph", flag.ExitOnError)
	aiFlag := fs.Bool("ai", false, "Force Gemini AI reasoning synthesis layer")
	noAIFlag := fs.Bool("no-ai", false, "Disable Gemini AI reasoning and use local deterministic engine")
	exportFile := fs.String("export", "", "Export visual graph to file (.svg or .html)")
	fs.StringVar(exportFile, "o", "", "Export visual graph to file (.svg or .html)")
	remoteHost := fs.String("remote", "", "Capture second snapshot remotely via SSH (e.g. user@staging)")
	baselineFile := fs.String("b", "", "Custom baseline snapshot")
	fs.StringVar(baselineFile, "baseline", "", "Custom baseline snapshot")

	args = reorderArgs(args)
	if err := fs.Parse(args); err != nil {
		os.Exit(1)
	}

	snapA, snapB, err := resolvePairSnapshots(fs.Args(), *remoteHost, *baselineFile, "graph", false)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}

	comparison := diff.Compare(snapA, snapB)
	reasoner := ai.NewReasoner()
	useAI := shouldEnableAI(*aiFlag, *noAIFlag, reasoner)
	explanation, expErr := reasoner.Explain(context.Background(), comparison, useAI)
	if expErr != nil {
		fmt.Fprintf(os.Stderr, "Error generating graph explanation: %v\n", expErr)
		os.Exit(1)
	}

	if *exportFile != "" {
		handleExport(*exportFile, comparison, explanation)
		return
	}

	p := printer.New()
	p.PrintGraph(comparison, explanation)
}

func handleExport(exportPath string, comparison *model.ComparisonReport, explanation *ai.ExplanationReport) {
	lower := strings.ToLower(exportPath)
	if strings.HasSuffix(lower, ".svg") {
		svgData := printer.RenderSVG(comparison, explanation)
		if err := os.WriteFile(exportPath, []byte(svgData), 0644); err != nil {
			fmt.Fprintf(os.Stderr, "Error saving SVG to %s: %v\n", exportPath, err)
			os.Exit(1)
		}
		fmt.Printf("✓ Saved Causal DAG vector SVG to %s\n", exportPath)
	} else if strings.HasSuffix(lower, ".html") || strings.HasSuffix(lower, ".htm") {
		htmlData := report.GenerateHTML(comparison, explanation)
		if err := os.WriteFile(exportPath, []byte(htmlData), 0644); err != nil {
			fmt.Fprintf(os.Stderr, "Error saving HTML to %s: %v\n", exportPath, err)
			os.Exit(1)
		}
		fmt.Printf("✓ Saved interactive HTML report to %s\n", exportPath)
	} else {
		fmt.Fprintf(os.Stderr, "Error: unsupported export format for %q (expected .svg or .html)\n", exportPath)
		os.Exit(1)
	}
}

func runExplain(args []string) {
	fs := flag.NewFlagSet("explain", flag.ExitOnError)
	aiFlag := fs.Bool("ai", false, "Force Gemini AI reasoning layer")
	noAIFlag := fs.Bool("no-ai", false, "Disable Gemini AI reasoning and use local deterministic engine")
	validateFlag := fs.Bool("validate", false, "Immediately execute recommended validation probe against target")
	graphFlag := fs.Bool("g", false, "Render terminal causal dependency graph")
	fs.BoolVar(graphFlag, "graph", false, "Render terminal causal dependency graph")
	remoteHost := fs.String("remote", "", "Capture second snapshot remotely via SSH (e.g. user@staging)")
	baselineFile := fs.String("b", "", "Custom baseline snapshot")
	fs.StringVar(baselineFile, "baseline", "", "Custom baseline snapshot")

	args = reorderArgs(args)
	if err := fs.Parse(args); err != nil {
		os.Exit(1)
	}

	snapA, snapB, err := resolvePairSnapshots(fs.Args(), *remoteHost, *baselineFile, "explain", false)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}

	comparison := diff.Compare(snapA, snapB)

	reasoner := ai.NewReasoner()
	useAI := shouldEnableAI(*aiFlag, *noAIFlag, reasoner)
	explanation, err := reasoner.Explain(context.Background(), comparison, useAI)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error generating explanation: %v\n", err)
		os.Exit(1)
	}

	p := printer.New()
	if *graphFlag {
		p.PrintGraph(comparison, explanation)
	} else {
		p.PrintDiagnosis(comparison, explanation)
	}

	// Active closed-loop validation
	if *validateFlag && explanation.NextBestProbe != nil {
		fmt.Printf("%s%s=== Executing Active Validation Probe: %s(%s) ===%s\n",
			printer.ColorBold, printer.ColorMagenta, explanation.NextBestProbe.ProbeName, explanation.NextBestProbe.Parameter, printer.ColorReset)
		fmt.Printf("%s[Notice] Validation probe executes in the current local environment. If snapshots were captured inside a network namespace or remote host, run probe in that environment (e.g. 'ip netns exec <ns> netdiff probe ...').%s\n",
			printer.ColorYellow, printer.ColorReset)
		fmt.Printf("Testing against %s...\n", comparison.Target.Raw)

		probeCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		res, err := probe.ExecuteProbe(probeCtx, comparison.Target, explanation.NextBestProbe.ProbeName, explanation.NextBestProbe.Parameter)
		if err != nil {
			fmt.Printf("%sValidation probe failed to execute: %v%s\n\n", printer.ColorRed, err, printer.ColorReset)
			return
		}

		statusColor := printer.ColorGreen
		statusSymbol := "✓ VALIDATION SUCCESS"
		if !res.Success {
			statusColor = printer.ColorRed
			statusSymbol = "✗ VALIDATION FAILED"
		}

		fmt.Printf("\n%s%s=== Probe Result: %s ===%s\n", printer.ColorBold, statusColor, statusSymbol, printer.ColorReset)
		fmt.Printf("%s\n", res.Output)
		renderProbeAssessment(explanation.NextBestProbe.ProbeName, res)
	}
}

func renderProbeAssessment(probeName string, res *probe.ProbeResult) {
	switch probeName {
	case "TEST_INTERFACE_STATE":
		if res.Success {
			fmt.Printf("%sAssessment:%s Interface exists and is administratively UP. Route lookup failure is likely due to missing routing table entry or policy rule rather than a disabled interface.\n\n",
				printer.ColorBold, printer.ColorReset)
		} else {
			fmt.Printf("%sAssessment:%s Confirms hypothesis — interface is down or missing in this environment, explaining route lookup failure.\n\n",
				printer.ColorBold, printer.ColorReset)
		}
	case "TEST_TCP_BIND_INTERFACE":
		if res.Success {
			fmt.Printf("%sAssessment:%s Confirms hypothesis — route/interface bypass establishes connection successfully.\n\n",
				printer.ColorBold, printer.ColorReset)
		} else {
			fmt.Printf("%sAssessment:%s Probe failed; link or upstream hop itself may be down.\n\n",
				printer.ColorBold, printer.ColorReset)
		}
	case "TEST_TCP_BIND_SOURCE":
		if res.Success {
			fmt.Printf("%sAssessment:%s Confirms hypothesis — binding to source address succeeds.\n\n",
				printer.ColorBold, printer.ColorReset)
		} else {
			fmt.Printf("%sAssessment:%s Probe failed with bound source address.\n\n",
				printer.ColorBold, printer.ColorReset)
		}
	case "TEST_DNS_WITH_RESOLVER":
		if res.Success {
			fmt.Printf("%sAssessment:%s Confirms hypothesis — target resolves with specified resolver.\n\n",
				printer.ColorBold, printer.ColorReset)
		} else {
			fmt.Printf("%sAssessment:%s Target name failed to resolve with specified resolver.\n\n",
				printer.ColorBold, printer.ColorReset)
		}
	case "TEST_PROXY_DISABLED":
		if res.Success {
			fmt.Printf("%sAssessment:%s Confirms hypothesis — direct connection succeeds with proxy disabled.\n\n",
				printer.ColorBold, printer.ColorReset)
		} else {
			fmt.Printf("%sAssessment:%s Direct connection without proxy still failed.\n\n",
				printer.ColorBold, printer.ColorReset)
		}
	case "TEST_DIRECT_IP":
		if res.Success {
			fmt.Printf("%sAssessment:%s Confirms hypothesis — direct IP connection succeeds; name resolution or routing was the blocker.\n\n",
				printer.ColorBold, printer.ColorReset)
		} else {
			fmt.Printf("%sAssessment:%s Direct IP connection also failed; transport/network layer is blocked.\n\n",
				printer.ColorBold, printer.ColorReset)
		}
	default:
		if res.Success {
			fmt.Printf("%sAssessment:%s Probe succeeded.\n\n", printer.ColorBold, printer.ColorReset)
		} else {
			fmt.Printf("%sAssessment:%s Probe failed.\n\n", printer.ColorBold, printer.ColorReset)
		}
	}
}

func runAsk(args []string) {
	fs := flag.NewFlagSet("ask", flag.ExitOnError)
	baselineFile := fs.String("b", "", "Custom baseline .ndiff snapshot file")
	fs.StringVar(baselineFile, "baseline", "", "Custom baseline .ndiff snapshot file")
	remoteHost := fs.String("remote", "", "Capture failing snapshot remotely via SSH (e.g. user@staging)")
	asJSON := fs.Bool("j", false, "Output response as JSON")
	fs.BoolVar(asJSON, "json", false, "Output response as JSON")

	args = reorderArgs(args)
	if err := fs.Parse(args); err != nil {
		os.Exit(1)
	}

	remaining := fs.Args()
	if len(remaining) < 2 {
		fmt.Fprintln(os.Stderr, "Error: 'ask' requires either:")
		fmt.Fprintln(os.Stderr, "  netdiff ask <good.ndiff> <bad.ndiff> \"<question>\"")
		fmt.Fprintln(os.Stderr, "  netdiff ask <target> \"<question>\" [--remote user@host]")
		os.Exit(1)
	}

	reasoner := ai.NewReasoner()
	if !reasoner.HasAPIKey() && !*asJSON {
		fmt.Printf("%s[NetDiff AI] Running Q&A with built-in causal engine (no Gemini API key detected).%s\n", printer.ColorMuted, printer.ColorReset)
		fmt.Printf("%sTo enable freeform Gemini conversational reasoning:%s\n", printer.ColorMuted, printer.ColorReset)
		fmt.Printf("  Run: %snetdiff auth <your-gemini-key>%s\n\n", printer.ColorBold+printer.ColorGreen, printer.ColorReset)
	}
	p := printer.New()
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	var comparison *model.ComparisonReport
	var question string

	if *remoteHost != "" {
		question = remaining[len(remaining)-1]
		pairArgs := remaining[:len(remaining)-1]
		snapA, snapB, err := resolvePairSnapshots(pairArgs, *remoteHost, *baselineFile, "ask", *asJSON)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}
		comparison = diff.Compare(snapA, snapB)
	} else if len(remaining) >= 3 {
		question = remaining[2]
		snapA, snapB, err := resolvePairSnapshots(remaining[:2], "", *baselineFile, "ask", *asJSON)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}
		comparison = diff.Compare(snapA, snapB)
	} else {
		// 2 arguments: <target> <question> against local baseline
		targetArg := remaining[0]
		question = remaining[1]

		tgt, err := target.Parse(targetArg)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error parsing target %q: %v\n", targetArg, err)
			os.Exit(1)
		}

		bPath := *baselineFile
		if bPath == "" {
			bPath, err = defaultBaselinePath(tgt.Raw)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Error determining baseline path: %v\n", err)
				os.Exit(1)
			}
		}

		if _, err := os.Stat(bPath); os.IsNotExist(err) {
			fmt.Fprintf(os.Stderr, "Baseline snapshot not found at %s.\nRun 'netdiff diagnose %s' first to capture a working baseline, or pass two snapshots:\n  netdiff ask <good.ndiff> <bad.ndiff> %q\n", bPath, tgt.Raw, question)
			os.Exit(1)
		}

		baseSnap, err := snapshot.Load(bPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error loading baseline %s: %v\n", bPath, err)
			os.Exit(1)
		}

		engine := probe.NewEngine()
		currSnap, err := engine.Capture(ctx, tgt)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error capturing current state: %v\n", err)
			os.Exit(1)
		}
		comparison = diff.Compare(baseSnap, currSnap)
	}

	answer, err := reasoner.Ask(ctx, comparison, question)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error answering question: %v\n", err)
		os.Exit(1)
	}

	if *asJSON {
		out := map[string]string{
			"target":   comparison.Target.Raw,
			"question": question,
			"answer":   answer,
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(out)
		return
	}

	p.PrintAsk(comparison.Target.Raw, question, answer)
}

func runFix(args []string) {
	fs := flag.NewFlagSet("fix", flag.ExitOnError)
	dryRun := fs.Bool("dry-run", false, "Simulate and display remediation without modifying system")
	apply := fs.Bool("apply", false, "Execute verified remediation command")
	yes := fs.Bool("y", false, "Skip confirmation prompt when running with --apply")
	fs.BoolVar(yes, "yes", false, "Skip confirmation prompt when running with --apply")
	baselineFile := fs.String("b", "", "Custom baseline .ndiff snapshot file")
	fs.StringVar(baselineFile, "baseline", "", "Custom baseline .ndiff snapshot file")
	remoteHost := fs.String("remote", "", "Capture failing snapshot remotely via SSH for comparison")
	timeout := fs.Duration("timeout", 10*time.Second, "Timeout for remediation & canary verification")
	noRollback := fs.Bool("no-rollback", false, "Disable automated rollback if canary probe fails")
	aiFlag := fs.Bool("ai", false, "Force Gemini AI reasoning synthesis layer")
	noAIFlag := fs.Bool("no-ai", false, "Disable Gemini AI reasoning and use local deterministic engine")

	args = reorderArgs(args)
	if err := fs.Parse(args); err != nil {
		os.Exit(1)
	}

	remaining := fs.Args()
	if len(remaining) < 1 {
		fmt.Fprintln(os.Stderr, "Error: 'fix' requires either:")
		fmt.Fprintln(os.Stderr, "  netdiff fix <good.ndiff> <bad.ndiff> [--dry-run|--apply]")
		fmt.Fprintln(os.Stderr, "  netdiff fix <target> [--dry-run|--apply]")
		os.Exit(1)
	}

	ctx := context.Background()
	reasoner := ai.NewReasoner()
	useAI := shouldEnableAI(*aiFlag, *noAIFlag, reasoner)
	p := printer.New()

	var comparison *model.ComparisonReport
	var tgt model.Target

	if *remoteHost != "" || len(remaining) >= 2 {
		snapA, snapB, err := resolvePairSnapshots(remaining, *remoteHost, *baselineFile, "fix", false)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}
		comparison = diff.Compare(snapA, snapB)
		tgt = comparison.Target
	} else {
		// Single argument: target (e.g. host:port)
		var err error
		tgt, err = target.Parse(remaining[0])
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error parsing target %q: %v\n", remaining[0], err)
			os.Exit(1)
		}

		bPath := *baselineFile
		if bPath == "" {
			bPath, err = defaultBaselinePath(tgt.Raw)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Error determining baseline path: %v\n", err)
				os.Exit(1)
			}
		}

		if _, err := os.Stat(bPath); os.IsNotExist(err) {
			fmt.Fprintf(os.Stderr, "Baseline snapshot not found at %s.\nRun 'netdiff diagnose %s' first to capture a working baseline, or pass two snapshots:\n  netdiff fix <good.ndiff> <bad.ndiff> --apply\n", bPath, tgt.Raw)
			os.Exit(1)
		}

		baseSnap, err := snapshot.Load(bPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error loading baseline %s: %v\n", bPath, err)
			os.Exit(1)
		}

		fmt.Printf("Capturing current network state for %s...\n", tgt.Raw)
		capCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()

		engine := probe.NewEngine()
		currSnap, err := engine.Capture(capCtx, tgt)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error capturing current state: %v\n", err)
			os.Exit(1)
		}

		comparison = diff.Compare(baseSnap, currSnap)
	}

	explanation, err := reasoner.Explain(ctx, comparison, useAI)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error synthesizing remediation plan: %v\n", err)
		os.Exit(1)
	}

	if explanation.Remediation == nil || strings.TrimSpace(explanation.Remediation.ImmediateBash) == "" {
		fmt.Printf("\n%sNo actionable remediation required — network path to %s matches baseline.%s\n\n", printer.ColorGreen, tgt.Raw, printer.ColorReset)
		return
	}

	isApply := *apply
	// Confirmation prompt if apply is requested without -y / --yes
	if isApply && !*yes {
		fmt.Printf("\n%s%sProposed Remediation Plan for %s:%s\n", printer.ColorBold, printer.ColorCyan, tgt.Raw, printer.ColorReset)
		fmt.Printf("  Command:  $ %s%s%s\n", printer.ColorBold, explanation.Remediation.ImmediateBash, printer.ColorReset)
		if explanation.Remediation.RollbackBash != "" && !strings.HasPrefix(explanation.Remediation.RollbackBash, "#") {
			fmt.Printf("  Rollback: $ %s%s%s\n", printer.ColorYellow, explanation.Remediation.RollbackBash, printer.ColorReset)
		}
		if explanation.Remediation.Explanation != "" {
			fmt.Printf("  Why:      %s\n", explanation.Remediation.Explanation)
		}
		fmt.Print("\nApply this remediation command with automatic rollback protection? [y/N]: ")
		var answer string
		_, _ = fmt.Scanln(&answer)
		answer = strings.ToLower(strings.TrimSpace(answer))
		if answer != "y" && answer != "yes" {
			fmt.Println("Remediation aborted by operator.")
			return
		}
	}

	executor := remediation.NewExecutor(remediation.FixOptions{
		DryRun:       *dryRun || !isApply,
		Apply:        isApply,
		AutoRollback: !*noRollback,
		Timeout:      *timeout,
	})

	fixRes, fixErr := executor.Execute(ctx, explanation.Remediation, tgt)
	if fixRes != nil {
		p.PrintFixResult(fixRes)
	}

	if fixErr != nil {
		os.Exit(1)
	}
	if fixRes != nil && fixRes.Status == remediation.FixStatusCanaryFailedRolledBack {
		os.Exit(2)
	}
}

func runWatch(args []string) {
	fs := flag.NewFlagSet("watch", flag.ExitOnError)
	baselineFile := fs.String("b", "", "Custom baseline .ndiff snapshot file")
	fs.StringVar(baselineFile, "baseline", "", "Custom baseline .ndiff snapshot file")
	interval := fs.Duration("interval", 30*time.Second, "Audit polling interval")
	count := fs.Int("count", 0, "Stop after N audits (0 = continuous)")
	alertOnDiv := fs.Bool("alert-on-divergence", false, "Trigger audio bell alert on drift detection")
	asJSON := fs.Bool("json", false, "Stream events as line-delimited JSON")
	once := fs.Bool("once", false, "Audit baseline drift once and exit")

	args = reorderArgs(args)
	if err := fs.Parse(args); err != nil {
		os.Exit(1)
	}

	remaining := fs.Args()
	if len(remaining) < 1 {
		fmt.Fprintln(os.Stderr, "Error: watch requires a target in 'host:port' format (e.g. netdiff watch api.corp:443)")
		os.Exit(1)
	}

	tgt, err := target.Parse(remaining[0])
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error parsing target %q: %v\n", remaining[0], err)
		os.Exit(1)
	}

	bPath := *baselineFile
	if bPath == "" {
		bPath, err = defaultBaselinePath(tgt.Raw)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error determining baseline path: %v\n", err)
			os.Exit(1)
		}
	}

	engine := probe.NewEngine()

	// If baseline file does not exist, capture initial baseline now!
	if _, err := os.Stat(bPath); os.IsNotExist(err) {
		if !*asJSON {
			fmt.Printf("Baseline not found at %s.\nCapturing initial baseline snapshot for %s...\n", bPath, tgt.Raw)
		}
		capCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		snap, err := engine.Capture(capCtx, tgt)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error capturing baseline: %v\n", err)
			os.Exit(1)
		}

		if err := os.MkdirAll(filepath.Dir(bPath), 0755); err != nil {
			fmt.Fprintf(os.Stderr, "Error creating baseline directory: %v\n", err)
			os.Exit(1)
		}
		if err := snapshot.Save(bPath, snap); err != nil {
			fmt.Fprintf(os.Stderr, "Error saving baseline: %v\n", err)
			os.Exit(1)
		}
		if !*asJSON {
			fmt.Printf("✓ Baseline snapshot saved to %s\n\n", bPath)
		}
	}

	baseSnap, err := snapshot.Load(bPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error loading baseline %s: %v\n", bPath, err)
		os.Exit(1)
	}

	cfg := watch.WatchConfig{
		Target:            tgt,
		Baseline:          baseSnap,
		BaselinePath:      bPath,
		Interval:          *interval,
		Count:             *count,
		AlertOnDivergence: *alertOnDiv,
		JSONOutput:        *asJSON,
		Engine:            engine,
		Writer:            os.Stdout,
	}

	if *once {
		auditCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		event, err := watch.AuditOnce(auditCtx, cfg)
		if err != nil && event.Status == "CAPTURE_ERROR" {
			if *asJSON {
				data, _ := json.Marshal(event)
				fmt.Println(string(data))
			} else {
				fmt.Fprintf(os.Stderr, "Audit error: %v\n", err)
			}
			os.Exit(1)
		} else if err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}

		if *asJSON {
			data, _ := json.Marshal(event)
			fmt.Println(string(data))
			if !event.Healthy {
				os.Exit(2)
			}
		} else {
			ts := event.Timestamp.Format("2006-01-02 15:04:05")
			if event.Healthy {
				fmt.Printf("[%s] %s[OK]%s %s - %s\n", ts, printer.ColorBold+printer.ColorGreen, printer.ColorReset, event.Target, event.Summary)
			} else {
				fmt.Printf("[%s] %s[ALERT - DRIFT DETECTED]%s %s\n", ts, printer.ColorBold+printer.ColorRed, printer.ColorReset, event.Target)
				if event.EarliestDivergence != "" {
					fmt.Printf("  Earliest Divergence: %s\n", event.EarliestDivergence)
				}
				for _, d := range event.Differences {
					fmt.Printf("  • [%s] %s: working=%q failing=%q\n", d.Category, d.Field, d.WorkingValue, d.FailingValue)
				}
				if event.RemediationCmd != "" {
					fmt.Printf("  Remediation: $ %s\n", event.RemediationCmd)
				}
				os.Exit(2)
			}
		}
		return
	}

	// Continuous watch with graceful signal handling
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := watch.Watch(ctx, cfg); err != nil {
		fmt.Fprintf(os.Stderr, "Watch error: %v\n", err)
		os.Exit(1)
	}
}

func runReport(args []string) {
	fs := flag.NewFlagSet("report", flag.ExitOnError)
	outputFile := fs.String("o", "", "Path to output report file")
	fs.StringVar(outputFile, "output", "", "Path to output report file")
	htmlFlag := fs.Bool("html", false, "Generate standalone interactive HTML report")
	remoteHost := fs.String("remote", "", "Capture second snapshot remotely via SSH (e.g. user@staging)")
	baselineFile := fs.String("b", "", "Custom baseline snapshot")
	fs.StringVar(baselineFile, "baseline", "", "Custom baseline snapshot")
	aiFlag := fs.Bool("ai", false, "Force Gemini AI reasoning synthesis layer")
	noAIFlag := fs.Bool("no-ai", false, "Disable Gemini AI reasoning and use local deterministic engine")

	args = reorderArgs(args)
	if err := fs.Parse(args); err != nil {
		os.Exit(1)
	}

	snapA, snapB, err := resolvePairSnapshots(fs.Args(), *remoteHost, *baselineFile, "report", *outputFile == "")
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}

	comparison := diff.Compare(snapA, snapB)
	reasoner := ai.NewReasoner()
	useAI := shouldEnableAI(*aiFlag, *noAIFlag, reasoner)
	explanation, expErr := reasoner.Explain(context.Background(), comparison, useAI)
	if expErr != nil {
		fmt.Fprintf(os.Stderr, "Error synthesizing report explanation: %v\n", expErr)
		os.Exit(1)
	}

	isHTML := *htmlFlag
	isSVG := false
	if *outputFile != "" {
		lower := strings.ToLower(*outputFile)
		if strings.HasSuffix(lower, ".svg") {
			isSVG = true
		} else if strings.HasSuffix(lower, ".html") || strings.HasSuffix(lower, ".htm") {
			isHTML = true
		}
	}

	var content string
	if isSVG {
		content = printer.RenderSVG(comparison, explanation)
	} else if isHTML {
		content = report.GenerateHTML(comparison, explanation)
	} else {
		content = report.GenerateMarkdown(comparison, explanation)
	}

	if *outputFile != "" {
		if err := os.WriteFile(*outputFile, []byte(content), 0644); err != nil {
			fmt.Fprintf(os.Stderr, "Error writing report file: %v\n", err)
			os.Exit(1)
		}
		if isSVG {
			fmt.Printf("✓ Saved Causal DAG vector SVG to %s\n", *outputFile)
		} else if isHTML {
			fmt.Printf("✓ Saved interactive HTML report to %s\n", *outputFile)
		} else {
			fmt.Printf("✓ Saved incident report to %s\n", *outputFile)
		}
	} else {
		fmt.Print(content)
	}
}

func runUI(args []string) {
	fs := flag.NewFlagSet("ui", flag.ExitOnError)
	port := fs.Int("p", 8080, "Local HTTP port to serve UI on")
	fs.IntVar(port, "port", 8080, "Local HTTP port to serve UI on")
	remoteHost := fs.String("remote", "", "Capture second snapshot remotely via SSH (e.g. user@staging)")
	baselineFile := fs.String("b", "", "Custom baseline snapshot")
	fs.StringVar(baselineFile, "baseline", "", "Custom baseline snapshot")
	noBrowser := fs.Bool("no-browser", false, "Do not automatically launch web browser")
	aiFlag := fs.Bool("ai", false, "Enable Gemini AI reasoning synthesis in UI")

	args = reorderArgs(args)
	if err := fs.Parse(args); err != nil {
		os.Exit(1)
	}

	snapA, snapB, err := resolvePairSnapshots(fs.Args(), *remoteHost, *baselineFile, "ui", false)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}

	comparison := diff.Compare(snapA, snapB)
	reasoner := ai.NewReasoner()
	explanation, expErr := reasoner.Explain(context.Background(), comparison, *aiFlag)
	if expErr != nil {
		fmt.Fprintf(os.Stderr, "Warning: reasoning fallback used (%v)\n", expErr)
	}

	if err := ui.StartServer(comparison, explanation, *port, !*noBrowser); err != nil {
		fmt.Fprintf(os.Stderr, "UI server error: %v\n", err)
		os.Exit(1)
	}
}

type remoteCaptureEngine struct {
	client  remote.SSHClient
	sshSpec string
}

func (r *remoteCaptureEngine) Capture(ctx context.Context, tgt model.Target) (*model.Snapshot, error) {
	return r.client.CaptureSnapshot(ctx, r.sshSpec, tgt.Raw)
}

func buildSpecEngine(remoteHost string) spec.CaptureEngine {
	if strings.TrimSpace(remoteHost) != "" {
		return &remoteCaptureEngine{
			client:  remote.NewClient(),
			sshSpec: remoteHost,
		}
	}
	return probe.NewEngine()
}

func runTest(args []string) {
	fs := flag.NewFlagSet("test", flag.ExitOnError)
	generateFrom := fs.String("generate", "", "Generate starter netdiff.yaml assertions from target host:port or .ndiff snapshot")
	outputFile := fs.String("o", "", "Output path for generated assertion spec")
	fs.StringVar(outputFile, "output", "", "Output path for generated assertion spec")
	asJSON := fs.Bool("j", false, "Output test results as JSON")
	fs.BoolVar(asJSON, "json", false, "Output test results as JSON")
	remoteHost := fs.String("remote", "", "Execute capture remotely via SSH (e.g. user@staging)")
	timeout := fs.Duration("timeout", 10*time.Second, "Per-target capture timeout")

	args = reorderArgs(args)
	if err := fs.Parse(args); err != nil {
		os.Exit(1)
	}

	timeoutSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "timeout" {
			timeoutSet = true
		}
	})
	if *remoteHost != "" && !timeoutSet {
		*timeout = 25 * time.Second
	}

	captureEngine := buildSpecEngine(*remoteHost)

	if *generateFrom != "" {
		var snap *model.Snapshot
		var err error
		if _, statErr := os.Stat(*generateFrom); statErr == nil && *remoteHost == "" {
			snap, err = snapshot.Load(*generateFrom)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Error loading snapshot %s: %v\n", *generateFrom, err)
				os.Exit(1)
			}
		} else {
			tgt, parseErr := target.Parse(*generateFrom)
			if parseErr != nil {
				fmt.Fprintf(os.Stderr, "Error parsing target %q: %v\n", *generateFrom, parseErr)
				os.Exit(1)
			}
			ctx, cancel := context.WithTimeout(context.Background(), *timeout)
			defer cancel()
			snap, err = captureEngine.Capture(ctx, tgt)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Error capturing %s: %v\n", tgt.Raw, err)
				os.Exit(1)
			}
		}

		yamlText := spec.GenerateFromSnapshot(snap, "")
		if *outputFile != "" {
			if err := os.WriteFile(*outputFile, []byte(yamlText), 0644); err != nil {
				fmt.Fprintf(os.Stderr, "Error writing %s: %v\n", *outputFile, err)
				os.Exit(1)
			}
			fmt.Printf("✓ Generated assertion spec at %s\n", *outputFile)
		} else {
			fmt.Print(yamlText)
		}
		return
	}

	specPath := ""
	if remaining := fs.Args(); len(remaining) > 0 {
		specPath = remaining[0]
	} else {
		for _, candidate := range []string{"netdiff.yaml", "netdiff.yml", "netdiff.json"} {
			if _, err := os.Stat(candidate); err == nil {
				specPath = candidate
				break
			}
		}
	}

	if specPath == "" {
		fmt.Fprintln(os.Stderr, "Error: no assertion spec found (expected netdiff.yaml or pass path: netdiff test <spec.yaml>)")
		fmt.Fprintln(os.Stderr, "Tip: Generate one from a healthy endpoint: netdiff test --generate api.corp:443 -o netdiff.yaml")
		os.Exit(1)
	}

	raw, err := os.ReadFile(specPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error reading %s: %v\n", specPath, err)
		os.Exit(1)
	}

	sf, err := spec.Parse(raw)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error parsing %s: %v\n", specPath, err)
		os.Exit(1)
	}

	if !*asJSON {
		fmt.Printf("\n%s%s=== NetDiff Network Assertion Runner ===%s\n", printer.ColorBold, printer.ColorCyan, printer.ColorReset)
		if *remoteHost != "" {
			fmt.Printf("Running %d assertion(s) from %s via SSH (%s)...\n\n", len(sf.Assertions), specPath, *remoteHost)
		} else {
			fmt.Printf("Running %d assertion(s) from %s...\n\n", len(sf.Assertions), specPath)
		}
	}

	suite := spec.Run(context.Background(), sf, captureEngine, *timeout)

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(suite)
		if suite.Failed > 0 {
			os.Exit(1)
		}
		return
	}

	for _, r := range suite.Results {
		if r.Passed {
			fmt.Printf("  %sPASS%s  %s (%s) [%dms]\n", printer.ColorBold+printer.ColorGreen, printer.ColorReset, r.Name, r.Target, r.DurationMs)
			if r.Summary != "" {
				fmt.Printf("        %s%s%s\n", printer.ColorMuted, r.Summary, printer.ColorReset)
			}
		} else {
			fmt.Printf("  %sFAIL%s  %s (%s) [%dms]\n", printer.ColorBold+printer.ColorRed, printer.ColorReset, r.Name, r.Target, r.DurationMs)
			for _, f := range r.Failures {
				fmt.Printf("        %s• %s%s\n", printer.ColorRed, f, printer.ColorReset)
			}
		}
	}

	fmt.Println()
	if suite.Failed == 0 {
		fmt.Printf("%s✓ PASS: %d/%d assertions passed (%dms)%s\n\n", printer.ColorBold+printer.ColorGreen, suite.Passed, suite.Total, suite.DurationMs, printer.ColorReset)
		return
	}
	fmt.Printf("%s✗ FAIL: %d/%d assertions passed, %d failed (%dms)%s\n\n", printer.ColorBold+printer.ColorRed, suite.Passed, suite.Total, suite.Failed, suite.DurationMs, printer.ColorReset)
	os.Exit(1)
}

func runProbe(args []string) {
	fs := flag.NewFlagSet("probe", flag.ExitOnError)
	targetStr := fs.String("target", "", "Target connection in host:port format")
	fs.StringVar(targetStr, "t", "", "Target connection in host:port format")

	args = reorderArgs(args)
	if err := fs.Parse(args); err != nil {
		os.Exit(1)
	}

	remaining := fs.Args()
	if len(remaining) < 1 {
		fmt.Fprintln(os.Stderr, "Error: probe requires a probe name (e.g. netdiff probe TEST_TCP_BIND_INTERFACE tun0 -t api.corp:443)")
		os.Exit(1)
	}

	probeName := remaining[0]
	param := ""
	if len(remaining) > 1 {
		param = remaining[1]
	}

	var tgt model.Target
	if *targetStr != "" {
		var err error
		tgt, err = target.Parse(*targetStr)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error parsing target %q: %v\n", *targetStr, err)
			os.Exit(1)
		}
	} else if probeName == "TEST_INTERFACE_STATE" {
		tgt = model.Target{Raw: "local", Host: "localhost"}
	} else {
		fmt.Fprintln(os.Stderr, "Error: missing --target flag (e.g. -t api.internal:443)")
		os.Exit(1)
	}

	if tgt.Raw == "local" {
		fmt.Printf("Executing validation probe %s(%s)...\n", probeName, param)
	} else {
		fmt.Printf("Executing validation probe %s(%s) on %s...\n", probeName, param, tgt.Raw)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	result, err := probe.ExecuteProbe(ctx, tgt, probeName, param)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Probe execution failed: %v\n", err)
		os.Exit(1)
	}

	statusColor := printer.ColorGreen
	statusSymbol := "✓ SUCCESS"
	if !result.Success {
		statusColor = printer.ColorRed
		statusSymbol = "✗ FAILED"
	}

	fmt.Printf("\n%s%s=== Probe Result: %s ===%s\n", printer.ColorBold, statusColor, statusSymbol, printer.ColorReset)
	fmt.Printf("%s\n\n", result.Output)
}

func defaultBaselinePath(targetRaw string) (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	name := sanitizeTarget(targetRaw)
	if name == "" {
		name = "target"
	}
	return filepath.Join(home, ".netdiff", "baselines", name+".ndiff"), nil
}

func sanitizeTarget(raw string) string {
	s := strings.Map(func(r rune) rune {
		switch r {
		case ':', '/', '@', '.', ' ':
			return '-'
		default:
			if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
				return r
			}
			return '-'
		}
	}, raw)
	for strings.Contains(s, "--") {
		s = strings.ReplaceAll(s, "--", "-")
	}
	return strings.Trim(s, "-")
}

// reorderArgs moves flag arguments ahead of positional arguments so standard flag.FlagSet can parse them
func reorderArgs(args []string) []string {
	var flags []string
	var nonFlags []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if strings.HasPrefix(arg, "-") {
			flags = append(flags, arg)
			if (arg == "-o" || arg == "--output" || arg == "--export" || arg == "--remote" || arg == "--generate" || arg == "-t" || arg == "--target" || arg == "-p" || arg == "--port" || arg == "-b" || arg == "--baseline" || arg == "--interval" || arg == "--count" || arg == "--timeout") && i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
				i++
				flags = append(flags, args[i])
			}
		} else {
			nonFlags = append(nonFlags, arg)
		}
	}
	return append(flags, nonFlags...)
}

// shouldEnableAI decides whether to run Gemini AI reasoning based on flags and key availability.
func shouldEnableAI(forceAI, noAI bool, reasoner *ai.Reasoner) bool {
	if noAI {
		return false
	}
	if reasoner.HasAPIKey() {
		return true
	}
	if forceAI {
		fmt.Printf("%s[NetDiff AI] No Gemini API key detected.%s\n", printer.ColorYellow, printer.ColorReset)
		fmt.Printf("  To activate AI reasoning & deep root cause pinpointing:\n")
		fmt.Printf("    1. Get a free API key at: %shttps://aistudio.google.com/app/apikey%s\n", printer.ColorCyan, printer.ColorReset)
		fmt.Printf("    2. Save it once: %snetdiff auth <your-key>%s\n", printer.ColorBold+printer.ColorGreen, printer.ColorReset)
		fmt.Printf("  (Continuing with local deterministic causal engine...)\n\n")
	}
	return false
}

func runAuth(args []string) {
	if len(args) > 0 && strings.TrimSpace(args[0]) != "" {
		key := strings.TrimSpace(args[0])
		if err := config.SetAPIKey(key); err != nil {
			fmt.Fprintf(os.Stderr, "Error saving API key: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("\n%s✓ Successfully saved Gemini API key to ~/.netdiff/config.json%s\n", printer.ColorGreen, printer.ColorReset)
		fmt.Printf("AI reasoning and deep root cause pinpointing are now %sACTIVE%s by default across all NetDiff commands.\n\n",
			printer.ColorBold+printer.ColorGreen, printer.ColorReset)
		return
	}

	fmt.Printf("\n%sNetDiff AI Authentication Setup%s\n", printer.ColorBold+printer.ColorCyan, printer.ColorReset)
	fmt.Println("To enable Gemini AI reasoning and deep root-cause pinpointing, get a free API key at:")
	fmt.Printf("  %shttps://aistudio.google.com/app/apikey%s\n\n", printer.ColorCyan, printer.ColorReset)
	fmt.Print("Enter your Gemini API Key: ")

	var inputKey string
	if _, err := fmt.Scanln(&inputKey); err != nil || strings.TrimSpace(inputKey) == "" {
		fmt.Fprintln(os.Stderr, "\nNo key entered. Configuration aborted.")
		os.Exit(1)
	}

	inputKey = strings.TrimSpace(inputKey)
	if err := config.SetAPIKey(inputKey); err != nil {
		fmt.Fprintf(os.Stderr, "Error saving API key: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("\n%s✓ Successfully saved Gemini API key to ~/.netdiff/config.json%s\n", printer.ColorGreen, printer.ColorReset)
	fmt.Printf("AI reasoning and deep root cause pinpointing are now %sACTIVE%s by default across all NetDiff commands.\n\n",
		printer.ColorBold+printer.ColorGreen, printer.ColorReset)
}

func runConfig(args []string) {
	if len(args) == 0 || args[0] == "show" {
		cfg, _ := config.Load()
		activeKey := config.GetAPIKey()
		source := "not configured"
		if os.Getenv("GEMINI_API_KEY") != "" {
			source = "environment (GEMINI_API_KEY)"
		} else if cfg != nil && cfg.GeminiAPIKey != "" {
			source = "~/.netdiff/config.json"
		}

		p, _ := config.Path()
		fmt.Printf("\n%sNetDiff Configuration%s\n", printer.ColorBold+printer.ColorCyan, printer.ColorReset)
		fmt.Printf("  Config File:    %s\n", p)
		fmt.Printf("  Gemini API Key: %s  (%s)\n", config.MaskKey(activeKey), source)
		model := "gemini-2.5-flash"
		if cfg != nil && cfg.GeminiModel != "" {
			model = cfg.GeminiModel
		}
		if envModel := os.Getenv("GEMINI_MODEL"); envModel != "" {
			model = envModel + " (env)"
		}
		fmt.Printf("  Gemini Model:   %s\n", model)
		if activeKey != "" {
			fmt.Printf("  AI Status:      %sACTIVE%s (automatic AI reasoning enabled by default)\n\n", printer.ColorGreen, printer.ColorReset)
		} else {
			fmt.Printf("  AI Status:      %sINACTIVE%s (running local deterministic causal engine)\n", printer.ColorYellow, printer.ColorReset)
			fmt.Printf("                  Run 'netdiff auth <key>' to enable AI reasoning.\n\n")
		}
		return
	}

	sub := args[0]
	switch sub {
	case "set-key":
		if len(args) < 2 || strings.TrimSpace(args[1]) == "" {
			fmt.Fprintln(os.Stderr, "Error: set-key requires an API key argument: netdiff config set-key <key>")
			os.Exit(1)
		}
		if err := config.SetAPIKey(args[1]); err != nil {
			fmt.Fprintf(os.Stderr, "Error saving key: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("✓ Gemini API key saved to ~/.netdiff/config.json\n")
	case "clear", "remove-key":
		if err := config.ClearAPIKey(); err != nil {
			fmt.Fprintf(os.Stderr, "Error clearing key: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("✓ Saved API key removed from ~/.netdiff/config.json\n")
	default:
		fmt.Fprintf(os.Stderr, "Unknown config subcommand %q. Use 'show', 'set-key', or 'clear'.\n", sub)
		os.Exit(1)
	}
}
