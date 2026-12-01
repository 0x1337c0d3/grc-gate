package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/0x1337c0d3/grc-gate/internal/core"
	"github.com/0x1337c0d3/grc-gate/internal/mcp"
	"github.com/0x1337c0d3/grc-gate/internal/observer"
	"github.com/0x1337c0d3/grc-gate/internal/reviewer"
	"github.com/0x1337c0d3/grc-gate/internal/scanners"
)

const version = "0.1.0"

type doctorReport struct {
	GraphValid          bool                           `json:"graph_valid"`
	ObligationsCount    int                            `json:"obligations_count"`
	ControlsCount       int                            `json:"controls_count"`
	ApplicationsCount   int                            `json:"applications_count"`
	ComponentsCount     int                            `json:"components_count"`
	ImmutableTestsCount int                            `json:"immutable_tests_count"`
	KillswitchState     core.KillswitchState           `json:"killswitch_state"`
	Scanners            []scanners.ScannerAvailability `json:"scanners"`
}

type verifyReport struct {
	Passed              bool                             `json:"passed"`
	WarnOnly            bool                             `json:"warn_only"`
	DeterministicCoreMs int64                            `json:"deterministic_core_ms"`
	TotalDurationMs     int64                            `json:"total_duration_ms"`
	Plan                *core.ChangePlan                 `json:"plan"`
	CIContext           CiPullRequestContext             `json:"ci_context"`
	TestLocks           *core.TestLockVerificationReport `json:"test_locks,omitempty"`
	IntentValidation    *core.IntentValidationReport     `json:"intent_validation,omitempty"`
	LoopedReview        *reviewer.LoopedReviewReport     `json:"looped_review,omitempty"`
	ScannerResults      []scanners.ScannerRunResult      `json:"scanner_results"`
	GateFailures        []string                         `json:"gate_failures"`
}

func main() {
	code := runCLI(os.Args[1:], os.Stdout, os.Stderr)
	os.Exit(code)
}

func runCLI(args []string, stdout, stderr io.Writer) int {
	repoArg, rest := extractGlobalRepoFlag(args)
	if len(rest) == 0 || rest[0] == "-h" || rest[0] == "--help" || rest[0] == "help" {
		printUsage(stdout)
		return 0
	}
	if rest[0] == "-v" || rest[0] == "--version" || rest[0] == "version" {
		fmt.Fprintf(stdout, "grc-gate %s\n", version)
		return 0
	}

	repoRoot := repoArg
	if abs, err := filepath.Abs(repoRoot); err == nil {
		repoRoot = abs
	}

	subcmd := rest[0]
	subArgs := rest[1:]

	var err error
	var code int
	switch subcmd {
	case "init":
		code, err = cmdInit(repoRoot, subArgs, stdout, stderr)
	case "doctor":
		code, err = cmdDoctor(repoRoot, subArgs, stdout, stderr)
	case "lock":
		code, err = cmdLock(repoRoot, subArgs, stdout, stderr)
	case "plan":
		code, err = cmdPlan(repoRoot, subArgs, stdout, stderr)
	case "guide":
		code, err = cmdGuide(repoRoot, subArgs, stdout, stderr)
	case "verify":
		code, err = cmdVerify(repoRoot, subArgs, stdout, stderr)
	case "review":
		code, err = cmdReview(repoRoot, subArgs, stdout, stderr)
	case "attest":
		code, err = cmdAttest(repoRoot, subArgs, stdout, stderr)
	case "keygen":
		code, err = cmdKeygen(subArgs, stdout, stderr)
	case "observe":
		code, err = cmdObserve(repoRoot, subArgs, stdout, stderr)
	case "reset":
		code, err = cmdReset(repoRoot, subArgs, stdout, stderr)
	case "mcp":
		srv := mcp.NewServer(repoRoot)
		if err = srv.ServeStdio(); err != nil {
			code = 2
		}
	default:
		fmt.Fprintf(stderr, "error: unknown subcommand '%s'\n\n", subcmd)
		printUsage(stderr)
		return 2
	}

	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		if code == 0 {
			return 2
		}
		return code
	}
	return code
}

func extractGlobalRepoFlag(args []string) (string, []string) {
	repo := "."
	var remaining []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--repo" && i+1 < len(args) {
			repo = args[i+1]
			i++
			continue
		}
		if strings.HasPrefix(a, "--repo=") {
			repo = strings.TrimPrefix(a, "--repo=")
			continue
		}
		remaining = append(remaining, a)
	}
	return repo, remaining
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, `grc-gate — Continuous Compliance-as-Code compiler, MCP server, and pre-merge gatekeeper

Usage:
  grc-gate [--repo <dir>] <command> [flags]

Commands:
  init      Initialize a git-native .grc/ directory with starter control & obligation packs
  doctor    Validate .grc/ graph integrity and inspect installed security scanner binaries
  lock      Compute or verify SHA-256 digests in .grc/test-locks.json for immutable_tests
  plan      Evaluate changed files, compute PR risk tier (low vs high), and list triggered controls
  guide     Generate a Markdown PR Reviewer Guide template (Mermaid + pseudocode + Control Impact Table)
  verify    Run deterministic compliance gates (graph, SHA-256 test locks, PR intent, scanners, CI PR gates)
  review    Execute 3 isolated LLM compliance passes (ISO 27001, ISO 42001, SOC 2 + intent discrepancy check)
  attest    Bundle & sign Ed25519 JSON or NIST OSCAL 1.1.2 compliance attestations (or verify bundles)
  keygen    Generate an Ed25519 signing keypair for grc-gate attest
  observe   Monitor runtime/repo SBOM, IaC, policy, and agent behavioral drift & trip killswitch
  reset     Reset a tripped drift killswitch back to active with a required human incident note
  mcp       Start the stdio JSON-RPC 2.0 Model Context Protocol (MCP) server for coding agents`)
}

func cmdInit(repoRoot string, args []string, stdout, stderr io.Writer) (int, error) {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(stderr)
	pack := fs.String("pack", "iso27001,iso42001,soc2,nist", "Comma-separated starter packs (iso27001,iso42001,soc2,nist)")
	force := fs.Bool("force", false, "Overwrite existing .grc/ starter files")
	if err := fs.Parse(args); err != nil {
		return 2, err
	}

	written, err := initializeGrcScaffold(repoRoot, *pack, *force)
	if err != nil {
		return 2, err
	}
	g, err := core.LoadGraph(repoRoot)
	if err != nil {
		return 2, err
	}
	locks, err := core.ComputeTestLocks(repoRoot, g)
	if err != nil {
		return 2, err
	}
	if err := core.WriteTestLocks(repoRoot, locks); err != nil {
		return 2, err
	}

	fmt.Fprintln(stdout, "Initialized .grc/ governance scaffold:")
	for _, f := range written {
		fmt.Fprintf(stdout, "  + %s\n", f)
	}
	fmt.Fprintln(stdout, "  + .grc/test-locks.json")
	return 0, nil
}

func cmdDoctor(repoRoot string, args []string, stdout, stderr io.Writer) (int, error) {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(stderr)
	jsonOut := fs.Bool("json", false, "Emit machine-readable JSON output")
	if err := fs.Parse(args); err != nil {
		return 2, err
	}

	g, err := core.LoadGraph(repoRoot)
	if err != nil {
		return 2, err
	}
	for _, app := range g.Applications {
		for _, comp := range app.Components {
			for _, rawSpec := range comp.Enforcement.Scanners {
				if _, perr := scanners.ParseSpec(rawSpec); perr != nil {
					return 2, fmt.Errorf("invalid scanner in component '%s:%s': %v", app.ID, comp.ID, perr)
				}
			}
		}
	}

	immutable := core.CollectDeclaredImmutableTests(g)
	rep := doctorReport{
		GraphValid:          true,
		ObligationsCount:    len(g.Obligations),
		ControlsCount:       len(g.Controls),
		ApplicationsCount:   len(g.Applications),
		ComponentsCount:     len(g.CompiledComponents),
		ImmutableTestsCount: len(immutable),
		KillswitchState:     g.Vision.Killswitch.State,
		Scanners:            scanners.CheckStandardScanners(),
	}

	if *jsonOut {
		b, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Fprintln(stdout, string(b))
		return 0, nil
	}

	fmt.Fprintln(stdout, "GRC Graph: VALID")
	fmt.Fprintf(stdout, "  Obligations: %d | Controls: %d | Applications: %d (%d components)\n",
		rep.ObligationsCount, rep.ControlsCount, rep.ApplicationsCount, rep.ComponentsCount)
	fmt.Fprintf(stdout, "  Locked Immutable Tests: %d | Killswitch: %s\n\n",
		rep.ImmutableTestsCount, rep.KillswitchState)
	fmt.Fprintln(stdout, "Scanner Toolchain:")
	for _, s := range rep.Scanners {
		status := "MISSING"
		if s.Installed {
			status = "INSTALLED"
		}
		ver := s.Version
		if ver == "" {
			ver = "-"
		}
		fmt.Fprintf(stdout, "  [%-9s] %-14s (%s)\n", status, s.Binary, ver)
	}
	return 0, nil
}

func cmdLock(repoRoot string, args []string, stdout, stderr io.Writer) (int, error) {
	fs := flag.NewFlagSet("lock", flag.ContinueOnError)
	fs.SetOutput(stderr)
	check := fs.Bool("check", false, "Verify existing .grc/test-locks.json without modifying it")
	jsonOut := fs.Bool("json", false, "Emit machine-readable JSON output")
	if err := fs.Parse(args); err != nil {
		return 2, err
	}

	g, err := core.LoadGraph(repoRoot)
	if err != nil {
		return 2, err
	}

	if *check {
		baseRef := core.ResolveBaseRef(repoRoot, "")
		rep, err := core.VerifyTestLocks(repoRoot, g, baseRef, "")
		if err != nil {
			return 2, err
		}
		if *jsonOut {
			b, _ := json.MarshalIndent(rep, "", "  ")
			fmt.Fprintln(stdout, string(b))
		} else if rep.Passed {
			fmt.Fprintf(stdout, "SHA-256 Test Locks: PASSED (%d immutable test(s) verified)\n", rep.VerifiedCount)
		} else {
			fmt.Fprintln(stderr, "SHA-256 Test Locks: FAILED")
			for _, v := range rep.Violations {
				fmt.Fprintf(stderr, "  - [%s] %s: %s\n", strings.Join(v.Controls, ","), v.Path, v.Message)
			}
		}
		if rep.Passed {
			return 0, nil
		}
		return 1, nil
	}

	locks, err := core.ComputeTestLocks(repoRoot, g)
	if err != nil {
		return 2, err
	}
	if err := core.WriteTestLocks(repoRoot, locks); err != nil {
		return 2, err
	}

	if *jsonOut {
		b, _ := json.MarshalIndent(locks, "", "  ")
		fmt.Fprintln(stdout, string(b))
		return 0, nil
	}

	paths := make([]string, 0, len(locks.Locks))
	for p := range locks.Locks {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	fmt.Fprintf(stdout, "Updated .grc/test-locks.json with %d SHA-256 locked test(s).\n", len(paths))
	for _, p := range paths {
		sum := locks.Locks[p].SHA256
		if len(sum) > 12 {
			sum = sum[:12]
		}
		fmt.Fprintf(stdout, "  🔒 %s (%s)\n", p, sum)
	}
	return 0, nil
}

func cmdPlan(repoRoot string, args []string, stdout, stderr io.Writer) (int, error) {
	fs := flag.NewFlagSet("plan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	base := fs.String("base", "", "Git base ref to diff against")
	staged := fs.Bool("staged", false, "Inspect only staged index changes")
	jsonOut := fs.Bool("json", false, "Emit machine-readable JSON output")
	if err := fs.Parse(args); err != nil {
		return 2, err
	}

	g, err := core.LoadGraph(repoRoot)
	if err != nil {
		return 2, err
	}
	plan, err := core.ComputePlan(repoRoot, g, core.DiffScope{
		Staged: *staged,
		Base:   *base,
	})
	if err != nil {
		return 2, err
	}

	if *jsonOut {
		b, _ := json.MarshalIndent(plan, "", "  ")
		fmt.Fprintln(stdout, string(b))
	} else {
		printPlanHuman(stdout, plan)
	}
	return 0, nil
}

func cmdGuide(repoRoot string, args []string, stdout, stderr io.Writer) (int, error) {
	fs := flag.NewFlagSet("guide", flag.ContinueOnError)
	fs.SetOutput(stderr)
	base := fs.String("base", "", "Git base ref to diff against")
	staged := fs.Bool("staged", false, "Inspect only staged index changes")
	output := fs.String("output", "", "Optional output file path")
	outputShort := fs.String("o", "", "Optional output file path (shorthand)")
	if err := fs.Parse(args); err != nil {
		return 2, err
	}

	outFile := *output
	if outFile == "" {
		outFile = *outputShort
	}

	g, err := core.LoadGraph(repoRoot)
	if err != nil {
		return 2, err
	}
	plan, err := core.ComputePlan(repoRoot, g, core.DiffScope{
		Staged: *staged,
		Base:   *base,
	})
	if err != nil {
		return 2, err
	}

	md := core.GenerateReviewerGuideTemplate(g, plan)
	if outFile != "" {
		target := outFile
		if !filepath.IsAbs(target) {
			target = filepath.Join(repoRoot, target)
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return 2, err
		}
		if err := os.WriteFile(target, []byte(md), 0o644); err != nil {
			return 2, err
		}
		fmt.Fprintf(stdout, "Wrote PR Reviewer Guide template to %s\n", target)
		return 0, nil
	}

	fmt.Fprint(stdout, md)
	return 0, nil
}

func cmdVerify(repoRoot string, args []string, stdout, stderr io.Writer) (int, error) {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	base := fs.String("base", "", "Git base ref to diff against")
	staged := fs.Bool("staged", false, "Inspect only staged index changes")
	testsOnly := fs.Bool("tests-only", false, "Run only SHA-256 test immutability verification")
	scannersOnly := fs.Bool("scanners-only", false, "Run only security scanners")
	intent := fs.Bool("intent", false, "Enforce PR Reviewer Guide validation")
	intentOnly := fs.Bool("intent-only", false, "Run only PR Reviewer Guide validation")
	intentFile := fs.String("intent-file", "", "Path to PR Reviewer Guide Markdown file")
	runReview := fs.Bool("review", false, "Also execute the 3-pass isolated LLM compliance review")
	provider := fs.String("provider", "auto", "LLM provider when --review is enabled (auto, gemini, openai, anthropic, ollama)")
	model := fs.String("model", "", "Override LLM model name when --review is enabled")
	endpoint := fs.String("endpoint", "", "Custom LLM base URL when --review is enabled")
	allScanners := fs.Bool("all-scanners", false, "Run all scanners declared across applications")
	recordTelemetry := fs.Bool("record-telemetry", false, "Record pass/rejection outcome in .grc/evidence/agent-telemetry.json")
	warnOnly := fs.Bool("warn-only", false, "Audit mode: report violations without failing exit code")
	overrideReason := fs.String("override-reason", "", "Explicit human override justification for locked-test updates")
	ciEventFile := fs.String("ci-event-file", "", "Optional GitHub Actions event JSON payload path")
	jsonOut := fs.Bool("json", false, "Emit machine-readable JSON output")
	if err := fs.Parse(args); err != nil {
		return 2, err
	}

	totalStart := time.Now()
	coreStart := time.Now()

	g, err := core.LoadGraph(repoRoot)
	if err != nil {
		return 2, err
	}
	ciCtx, err := DetectCIContext(*ciEventFile)
	if err != nil {
		return 2, err
	}

	plan, err := core.ComputePlan(repoRoot, g, core.DiffScope{
		Staged: *staged,
		Base:   *base,
	})
	if err != nil {
		return 2, err
	}

	effectiveOverride := *overrideReason
	if effectiveOverride == "" && ciCtx.TestOverrideApproved {
		effectiveOverride = fmt.Sprintf("CI PR label '%s'", LabelTestOverrideApproved)
	}

	gateFailures := []string{}

	// 1. Test Immutability Verification
	var testLocks *core.TestLockVerificationReport
	if !*scannersOnly && !*intentOnly {
		lockRep, err := core.VerifyTestLocks(repoRoot, g, plan.BaseRef, effectiveOverride)
		if err != nil {
			return 2, err
		}
		if lockRep.OverrideUsed {
			plan.RiskTier = core.RiskHigh
			plan.Routing = core.RoutingHumanGate
			plan.RiskReasons = append(plan.RiskReasons, "immutable compliance test lock override used (escalated to high-risk human gate)")
		}
		if !lockRep.Passed {
			for _, v := range lockRep.Violations {
				gateFailures = append(gateFailures, fmt.Sprintf("test-lock violation on '%s': %s", v.Path, v.Message))
			}
		}
		testLocks = lockRep
	}

	// 2. PR Reviewer Guide / Intent Verification
	var intentRep *core.IntentValidationReport
	if *intent || *intentOnly || *intentFile != "" {
		rep := evaluateIntentSource(repoRoot, plan, ciCtx, *intentFile)
		if !rep.Passed {
			for _, v := range rep.Violations {
				gateFailures = append(gateFailures, fmt.Sprintf("intent violation (%s): %s", rep.SourceLabel, v.Message))
			}
		}
		intentRep = rep
	}

	// 3. High-Risk Human-in-the-Loop Gate Check in CI PRs
	if ciCtx.IsPullRequest && plan.RiskTier == core.RiskHigh && !ciCtx.HumanApproved {
		reasons := "high-risk policy"
		if len(plan.RiskReasons) > 0 {
			reasons = strings.Join(plan.RiskReasons, "; ")
		}
		gateFailures = append(gateFailures, fmt.Sprintf(
			"PR is classified as HIGH risk (%s) and requires human sign-off label '%s' before merge",
			reasons, LabelHumanApproved,
		))
	}

	coreMs := time.Since(coreStart).Milliseconds()

	// 4. Security Scanner Orchestration
	scannerResults := []scanners.ScannerRunResult{}
	if !*testsOnly && !*intentOnly {
		specSet := make(map[string]struct{})
		for _, s := range plan.RequiredScanners {
			specSet[s] = struct{}{}
		}
		if *allScanners || len(plan.ChangedFiles) == 0 {
			for _, app := range g.Applications {
				for _, comp := range app.Components {
					for _, s := range comp.Enforcement.Scanners {
						specSet[s] = struct{}{}
					}
				}
			}
		}
		specs := make([]string, 0, len(specSet))
		for s := range specSet {
			specs = append(specs, s)
		}
		sort.Strings(specs)

		for _, rawSpec := range specs {
			spec, err := scanners.ParseSpec(rawSpec)
			if err != nil {
				return 2, err
			}
			res := scanners.RunScanner(repoRoot, spec)
			if !res.Passed {
				if res.Error != "" {
					gateFailures = append(gateFailures, fmt.Sprintf("scanner '%s' failed: %s", res.Label, res.Error))
				} else {
					gateFailures = append(gateFailures, fmt.Sprintf("scanner '%s' reported %d finding(s)", res.Label, len(res.Findings)))
				}
			}
			scannerResults = append(scannerResults, res)
		}
	}

	// 5. Optional 3-Pass Isolated LLM Review (--review)
	var reviewRep *reviewer.LoopedReviewReport
	if *runReview {
		diffScope := core.DiffScope{Staged: *staged, Base: *base}
		diff, err := reviewer.CollectGitDiff(repoRoot, diffScope)
		if err != nil {
			return 2, err
		}
		client, err := reviewer.NewHTTPClientFromEnv(reviewer.ClientConfig{
			Provider: reviewer.ProviderKind(strings.ToLower(strings.TrimSpace(*provider))),
			Model:    *model,
			Endpoint: *endpoint,
		})
		if err != nil {
			return 2, err
		}
		eng := reviewer.NewEngine(client)
		rRep, err := eng.RunAllPasses(context.Background(), reviewer.ReviewInput{
			Vision:               g.Vision,
			Plan:                 plan,
			Diff:                 diff,
			ReviewerGuideContent: readGuideMarkdownOptional(repoRoot, ciCtx, *intentFile),
		})
		if err != nil {
			return 2, err
		}
		if !rRep.Passed {
			gateFailures = append(gateFailures, "3-pass looped LLM compliance review reported violations or intent discrepancy")
		}
		reviewRep = rRep
	}

	passed := len(gateFailures) == 0
	if *recordTelemetry {
		outOfScope := false
		for _, f := range plan.ChangedFiles {
			if core.HardcodedSandboxReason(f) != "" {
				outOfScope = true
				break
			}
		}
		_, _ = observer.RecordAgentOutcome(repoRoot, passed, outOfScope, strings.Join(gateFailures, "; "))
	}

	rep := verifyReport{
		Passed:              passed,
		WarnOnly:            *warnOnly,
		DeterministicCoreMs: coreMs,
		TotalDurationMs:     time.Since(totalStart).Milliseconds(),
		Plan:                plan,
		CIContext:           ciCtx,
		TestLocks:           testLocks,
		IntentValidation:    intentRep,
		LoopedReview:        reviewRep,
		ScannerResults:      scannerResults,
		GateFailures:        gateFailures,
	}

	if *jsonOut {
		b, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Fprintln(stdout, string(b))
	} else {
		printVerifyHuman(stdout, &rep)
	}

	if rep.Passed || *warnOnly {
		return 0, nil
	}
	return 1, nil
}

func evaluateIntentSource(repoRoot string, plan *core.ChangePlan, ciCtx CiPullRequestContext, explicitFile string) *core.IntentValidationReport {
	if explicitFile != "" {
		target := explicitFile
		if !filepath.IsAbs(target) {
			target = filepath.Join(repoRoot, target)
		}
		data, err := os.ReadFile(target)
		if err != nil {
			return missingGuideReport(explicitFile, fmt.Sprintf("unable to read '%s': %v", explicitFile, err))
		}
		return core.ValidateReviewerGuide(explicitFile, string(data), plan)
	}

	if ciCtx.IsPullRequest && strings.TrimSpace(ciCtx.PRBody) != "" {
		return core.ValidateReviewerGuide(fmt.Sprintf("PR#%d", ciCtx.PRNumber), ciCtx.PRBody, plan)
	}

	defPath := filepath.Join(repoRoot, core.DefaultPRGuideRelPath)
	if data, err := os.ReadFile(defPath); err == nil {
		return core.ValidateReviewerGuide(core.DefaultPRGuideRelPath, string(data), plan)
	}

	return missingGuideReport(
		core.DefaultPRGuideRelPath,
		fmt.Sprintf("no PR Reviewer Guide found (provide PR description body in CI, write `%s` via `grc-gate guide -o %s`, or pass `--intent-file`)", core.DefaultPRGuideRelPath, core.DefaultPRGuideRelPath),
	)
}

func missingGuideReport(sourceLabel, msg string) *core.IntentValidationReport {
	return &core.IntentValidationReport{
		SourceLabel:           sourceLabel,
		Passed:                false,
		VerifiedObligationIDs: []string{},
		VerifiedControlIDs:    []string{},
		Violations: []core.IntentViolation{
			{
				Kind:    core.IntentMissingGuide,
				Message: msg,
			},
		},
	}
}

func printPlanHuman(w io.Writer, plan *core.ChangePlan) {
	baseLabel := plan.BaseRef
	if baseLabel == "" {
		baseLabel = "(unborn)"
	}
	fmt.Fprintf(w, "GRC Plan  | Base: %s | Changed Files: %d\n", baseLabel, len(plan.ChangedFiles))
	fmt.Fprintf(w, "Risk Tier : %s  -->  Routing: %s\n", strings.ToUpper(string(plan.RiskTier)), plan.Routing)

	if len(plan.RiskReasons) > 0 {
		fmt.Fprintln(w, "\nRisk Escalation Reasons:")
		for _, r := range plan.RiskReasons {
			fmt.Fprintf(w, "  ! %s\n", r)
		}
	}
	if len(plan.TriggeredObligations) > 0 {
		fmt.Fprintln(w, "\nTriggered Obligations:")
		for _, o := range plan.TriggeredObligations {
			fmt.Fprintf(w, "  - %s (%s) [%s]: %s\n", o.ID, o.Authority, o.RiskTier, o.Summary)
		}
	}
	if len(plan.TriggeredControls) > 0 {
		fmt.Fprintln(w, "\nTriggered Controls:")
		for _, c := range plan.TriggeredControls {
			fmt.Fprintf(w, "  - %s [%s] %s\n", c.ID, c.Framework, c.Title)
		}
	}
	if len(plan.RequiredScanners) > 0 {
		fmt.Fprintf(w, "\nRequired Scanners: %s\n", strings.Join(plan.RequiredScanners, ", "))
	}
	if len(plan.ImmutableTestsInScope) > 0 {
		fmt.Fprintf(w, "Immutable Tests in Scope: %s\n", strings.Join(plan.ImmutableTestsInScope, ", "))
	}
	if len(plan.UnmappedFiles) > 0 {
		fmt.Fprintf(w, "\nUnmapped Files (%d): %s\n", len(plan.UnmappedFiles), strings.Join(plan.UnmappedFiles, ", "))
	}
}

func printVerifyHuman(w io.Writer, rep *verifyReport) {
	headline := "FAILED"
	if rep.Passed {
		headline = "PASSED"
	} else if rep.WarnOnly {
		headline = "WARN-ONLY (Audit Mode — Violations Recorded)"
	}

	fmt.Fprintf(w, "GRC Verify: %s  (core: %dms, total: %dms)\n", headline, rep.DeterministicCoreMs, rep.TotalDurationMs)
	fmt.Fprintf(w, "Risk Tier : %s  -->  Routing: %s\n", strings.ToUpper(string(rep.Plan.RiskTier)), rep.Plan.Routing)

	if rep.TestLocks != nil {
		status := "FAILED"
		if rep.TestLocks.Passed {
			status = "PASSED"
		}
		extra := ""
		if rep.TestLocks.OverrideUsed {
			extra = ", human override active"
		}
		fmt.Fprintf(w, "Test Locks: %s (%d verified%s)\n", status, rep.TestLocks.VerifiedCount, extra)
	}

	if rep.IntentValidation != nil {
		status := "FAILED"
		if rep.IntentValidation.Passed {
			status = "PASSED"
		}
		pStatus := "missing"
		if rep.IntentValidation.PseudocodeFound {
			pStatus = "ok"
		}
		fmt.Fprintf(w, "PR Intent : %s (source: %s, mermaid: %d, pseudocode: %s, controls: %d)\n",
			status, rep.IntentValidation.SourceLabel, rep.IntentValidation.MermaidBlocksFound, pStatus, len(rep.IntentValidation.VerifiedControlIDs))
	}

	if len(rep.ScannerResults) > 0 {
		fmt.Fprintln(w, "Scanners  :")
		for _, s := range rep.ScannerResults {
			st := "FAIL"
			if s.Passed {
				st = "PASS"
			}
			fmt.Fprintf(w, "  - [%s] %s (%dms, %d finding(s))\n", st, s.Label, s.DurationMs, len(s.Findings))
			limit := len(s.Findings)
			if limit > 10 {
				limit = 10
			}
			for _, f := range s.Findings[:limit] {
				loc := "-"
				if f.File != "" && f.Line > 0 {
					loc = fmt.Sprintf("%s:%d", f.File, f.Line)
				} else if f.File != "" {
					loc = f.File
				}
				fmt.Fprintf(w, "      * [%s] %s @ %s: %s\n", f.Level, f.RuleID, loc, f.Message)
			}
		}
	}

	if len(rep.GateFailures) > 0 {
		fmt.Fprintln(w, "\nGate Violations:")
		for _, fail := range rep.GateFailures {
			fmt.Fprintf(w, "  ✗ %s\n", fail)
		}
	}
}
