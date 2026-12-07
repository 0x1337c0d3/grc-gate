package scanners

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const (
	DefaultScannerTimeout = 5 * time.Minute
	probeBinaryTimeout    = 10 * time.Second
)

type ScannerKind string

const (
	KindGitleaks    ScannerKind = "gitleaks"
	KindSemgrep     ScannerKind = "semgrep"
	KindGovulncheck ScannerKind = "govulncheck"
	KindCargoAudit  ScannerKind = "cargo_audit"
	KindTrivy       ScannerKind = "trivy"
	KindCustom      ScannerKind = "custom"
)

type ScannerSpec struct {
	Kind    ScannerKind `json:"kind"`
	Config  string      `json:"config,omitempty"`
	Name    string      `json:"name,omitempty"`
	Command string      `json:"command,omitempty"`
}

func ParseSpec(raw string) (ScannerSpec, error) {
	t := strings.TrimSpace(raw)
	lower := strings.ToLower(t)
	switch {
	case lower == "gitleaks":
		return ScannerSpec{Kind: KindGitleaks}, nil
	case lower == "semgrep":
		return ScannerSpec{Kind: KindSemgrep, Config: "auto"}, nil
	case strings.HasPrefix(t, "semgrep:"):
		cfg := strings.TrimSpace(strings.TrimPrefix(t, "semgrep:"))
		if cfg == "" {
			return ScannerSpec{}, fmt.Errorf("semgrep:<config> requires a non-empty config path or rule pack")
		}
		return ScannerSpec{Kind: KindSemgrep, Config: cfg}, nil
	case lower == "govulncheck":
		return ScannerSpec{Kind: KindGovulncheck}, nil
	case lower == "cargo-audit" || lower == "cargo_audit":
		return ScannerSpec{Kind: KindCargoAudit}, nil
	case lower == "trivy":
		return ScannerSpec{Kind: KindTrivy}, nil
	case strings.HasPrefix(t, "custom:"):
		rest := strings.TrimPrefix(t, "custom:")
		parts := strings.SplitN(rest, ":", 2)
		if len(parts) != 2 || strings.TrimSpace(parts[0]) == "" || strings.TrimSpace(parts[1]) == "" {
			return ScannerSpec{}, fmt.Errorf("custom scanner must have format 'custom:<name>:<shell_command>'")
		}
		return ScannerSpec{
			Kind:    KindCustom,
			Name:    strings.TrimSpace(parts[0]),
			Command: strings.TrimSpace(parts[1]),
		}, nil
	default:
		return ScannerSpec{}, fmt.Errorf("unsupported scanner specification '%s' (expected gitleaks, semgrep[:<config>], govulncheck, trivy, cargo-audit, or custom:<name>:<cmd>)", t)
	}
}

func (s ScannerSpec) BinaryName() string {
	switch s.Kind {
	case KindGitleaks:
		return "gitleaks"
	case KindSemgrep:
		return "semgrep"
	case KindGovulncheck:
		return "govulncheck"
	case KindCargoAudit:
		return "cargo-audit"
	case KindTrivy:
		return "trivy"
	case KindCustom:
		fields := strings.Fields(s.Command)
		if len(fields) > 0 {
			return fields[0]
		}
		return "sh"
	default:
		return ""
	}
}

func (s ScannerSpec) DisplayLabel() string {
	switch s.Kind {
	case KindSemgrep:
		return "semgrep:" + s.Config
	case KindCustom:
		return "custom:" + s.Name
	case KindCargoAudit:
		return "cargo-audit"
	default:
		return string(s.Kind)
	}
}

type NormalizedFinding struct {
	Scanner string `json:"scanner"`
	RuleID  string `json:"rule_id"`
	Level   string `json:"level"`
	Message string `json:"message"`
	File    string `json:"file,omitempty"`
	Line    int    `json:"line,omitempty"`
}

type ScannerAvailability struct {
	Binary    string `json:"binary"`
	Installed bool   `json:"installed"`
	Version   string `json:"version,omitempty"`
}

type ScannerRunResult struct {
	Label      string              `json:"label"`
	Binary     string              `json:"binary"`
	Installed  bool                `json:"installed"`
	Passed     bool                `json:"passed"`
	DurationMs int64               `json:"duration_ms"`
	Findings   []NormalizedFinding `json:"findings"`
	Error      string              `json:"error,omitempty"`
}

func CheckStandardScanners() []ScannerAvailability {
	bins := []string{"gitleaks", "semgrep", "govulncheck", "trivy"}
	out := make([]ScannerAvailability, 0, len(bins))
	for _, b := range bins {
		out = append(out, ProbeBinary(b))
	}
	return out
}

func ProbeBinary(binary string) ScannerAvailability {
	path, err := exec.LookPath(binary)
	if err != nil || path == "" {
		return ScannerAvailability{Binary: binary, Installed: false}
	}
	for _, flag := range []string{"--version", "-version", "version"} {
		ctx, cancel := context.WithTimeout(context.Background(), probeBinaryTimeout)
		cmd := exec.CommandContext(ctx, binary, flag)
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		err := cmd.Run()
		cancel()
		if err == nil {
			combined := stdout.String() + "\n" + stderr.String()
			for _, l := range strings.Split(combined, "\n") {
				if strings.TrimSpace(l) != "" {
					return ScannerAvailability{
						Binary:    binary,
						Installed: true,
						Version:   strings.TrimSpace(l),
					}
				}
			}
			return ScannerAvailability{Binary: binary, Installed: true}
		}
	}
	return ScannerAvailability{Binary: binary, Installed: true}
}

func RunScanner(repoRoot string, spec ScannerSpec) ScannerRunResult {
	start := time.Now()
	label := spec.DisplayLabel()
	binary := spec.BinaryName()

	if spec.Kind != KindCustom && !ProbeBinary(binary).Installed {
		return ScannerRunResult{
			Label:      label,
			Binary:     binary,
			Installed:  false,
			Passed:     false,
			DurationMs: time.Since(start).Milliseconds(),
			Findings:   []NormalizedFinding{},
			Error:      fmt.Sprintf("required scanner binary '%s' is not installed (run `grc-gate doctor` or pass `--warn-only`)", binary),
		}
	}

	switch spec.Kind {
	case KindGitleaks:
		return runGitleaks(repoRoot, start)
	case KindSemgrep:
		return runSemgrep(repoRoot, spec.Config, start)
	case KindGovulncheck:
		return runGovulncheck(repoRoot, start)
	case KindCargoAudit:
		return runCargoAudit(repoRoot, start)
	case KindTrivy:
		return runTrivy(repoRoot, start)
	case KindCustom:
		return runCustom(repoRoot, spec.Name, spec.Command, start)
	default:
		return ScannerRunResult{
			Label:      label,
			Binary:     binary,
			Passed:     false,
			DurationMs: time.Since(start).Milliseconds(),
			Findings:   []NormalizedFinding{},
			Error:      "unsupported scanner kind",
		}
	}
}

func runGitleaks(repoRoot string, start time.Time) ScannerRunResult {
	tmp, err := os.CreateTemp("", "grc-gitleaks-*.sarif")
	if err != nil {
		return ioErrResult("gitleaks", "gitleaks", start, err)
	}
	tmpPath := tmp.Name()
	_ = tmp.Close()
	defer os.Remove(tmpPath)

	ctx, cancel := context.WithTimeout(context.Background(), DefaultScannerTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, "gitleaks", "dir", repoRoot,
		"--report-format", "sarif",
		"--report-path", tmpPath,
		"--no-banner",
		"--exit-code", "1",
	)
	if _, statErr := os.Stat(filepath.Join(repoRoot, ".gitleaks.toml")); os.IsNotExist(statErr) && os.Getenv("GITLEAKS_CONFIG") == "" {
		cmd.Env = append(os.Environ(),
			"GITLEAKS_CONFIG_TOML=[extend]\nuseDefault = true\n\n[allowlist]\npaths = ['''(^|/)bin/''', '''(^|/)target/''', '''(^|/)node_modules/''', '''(^|/)\\.git/''']\n",
		)
	}

	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	runErr := cmd.Run()
	findings, _ := parseSARIFFile(tmpPath, "gitleaks")
	passed := runErr == nil && len(findings) == 0
	errMsg := formatRunErr(ctx, "gitleaks", runErr, len(findings), stderr.String())
	return ScannerRunResult{
		Label:      "gitleaks",
		Binary:     "gitleaks",
		Installed:  true,
		Passed:     passed,
		DurationMs: time.Since(start).Milliseconds(),
		Findings:   ensureSlice(findings),
		Error:      errMsg,
	}
}

func runSemgrep(repoRoot, config string, start time.Time) ScannerRunResult {
	label := "semgrep:" + config
	tmp, err := os.CreateTemp("", "grc-semgrep-*.sarif")
	if err != nil {
		return ioErrResult(label, "semgrep", start, err)
	}
	tmpPath := tmp.Name()
	_ = tmp.Close()
	defer os.Remove(tmpPath)

	resolvedCfg := config
	localCandidate := filepath.Join(repoRoot, config)
	isLocal := false
	if _, statErr := os.Stat(localCandidate); statErr == nil {
		resolvedCfg = localCandidate
		isLocal = true
	}

	args := []string{
		"scan",
		"--sarif",
		"--sarif-output", tmpPath,
		"--error",
		"--exclude", "bin",
		"--exclude", "target",
		"--exclude", ".git",
		"--config", resolvedCfg,
	}
	if isLocal {
		args = append(args, "--metrics=off")
	}
	args = append(args, repoRoot)

	ctx, cancel := context.WithTimeout(context.Background(), DefaultScannerTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, "semgrep", args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	runErr := cmd.Run()
	findings, _ := parseSARIFFile(tmpPath, label)
	passed := runErr == nil && len(findings) == 0
	errMsg := formatRunErr(ctx, label, runErr, len(findings), stderr.String())
	return ScannerRunResult{
		Label:      label,
		Binary:     "semgrep",
		Installed:  true,
		Passed:     passed,
		DurationMs: time.Since(start).Milliseconds(),
		Findings:   ensureSlice(findings),
		Error:      errMsg,
	}
}

func runGovulncheck(repoRoot string, start time.Time) ScannerRunResult {
	ctx, cancel := context.WithTimeout(context.Background(), DefaultScannerTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, "govulncheck", "-format", "sarif", "./...")
	cmd.Dir = repoRoot
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	runErr := cmd.Run()

	findings, _ := ParseSARIFBytes(stdout.Bytes(), "govulncheck")
	passed := runErr == nil && len(findings) == 0
	errMsg := formatRunErr(ctx, "govulncheck", runErr, len(findings), stderr.String())
	return ScannerRunResult{
		Label:      "govulncheck",
		Binary:     "govulncheck",
		Installed:  true,
		Passed:     passed,
		DurationMs: time.Since(start).Milliseconds(),
		Findings:   ensureSlice(findings),
		Error:      errMsg,
	}
}

func runCargoAudit(repoRoot string, start time.Time) ScannerRunResult {
	ctx, cancel := context.WithTimeout(context.Background(), DefaultScannerTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, "cargo-audit", "audit", "--json", "--file", filepath.Join(repoRoot, "Cargo.lock"))
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	runErr := cmd.Run()

	var findings []NormalizedFinding
	var doc map[string]any
	if json.Unmarshal(stdout.Bytes(), &doc) == nil {
		if vulns, ok := doc["vulnerabilities"].(map[string]any); ok {
			if list, ok := vulns["list"].([]any); ok {
				for _, item := range list {
					m, _ := item.(map[string]any)
					adv, _ := m["advisory"].(map[string]any)
					id, _ := adv["id"].(string)
					title, _ := adv["title"].(string)
					if id == "" {
						id = "RUSTSEC-UNKNOWN"
					}
					findings = append(findings, NormalizedFinding{
						Scanner: "cargo-audit",
						RuleID:  id,
						Level:   "error",
						Message: title,
						File:    "Cargo.lock",
					})
				}
			}
		}
	}
	passed := runErr == nil && len(findings) == 0
	errMsg := formatRunErr(ctx, "cargo-audit", runErr, len(findings), stderr.String())
	return ScannerRunResult{
		Label:      "cargo-audit",
		Binary:     "cargo-audit",
		Installed:  true,
		Passed:     passed,
		DurationMs: time.Since(start).Milliseconds(),
		Findings:   ensureSlice(findings),
		Error:      errMsg,
	}
}

func runTrivy(repoRoot string, start time.Time) ScannerRunResult {
	tmp, err := os.CreateTemp("", "grc-trivy-*.sarif")
	if err != nil {
		return ioErrResult("trivy", "trivy", start, err)
	}
	tmpPath := tmp.Name()
	_ = tmp.Close()
	defer os.Remove(tmpPath)

	ctx, cancel := context.WithTimeout(context.Background(), DefaultScannerTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, "trivy", "fs",
		"--format", "sarif",
		"--output", tmpPath,
		"--exit-code", "1",
		"--skip-dirs", "bin,target",
		repoRoot,
	)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	runErr := cmd.Run()
	findings, _ := parseSARIFFile(tmpPath, "trivy")
	passed := runErr == nil && len(findings) == 0
	errMsg := formatRunErr(ctx, "trivy", runErr, len(findings), stderr.String())
	return ScannerRunResult{
		Label:      "trivy",
		Binary:     "trivy",
		Installed:  true,
		Passed:     passed,
		DurationMs: time.Since(start).Milliseconds(),
		Findings:   ensureSlice(findings),
		Error:      errMsg,
	}
}

func runCustom(repoRoot, name, command string, start time.Time) ScannerRunResult {
	label := "custom:" + name
	ctx, cancel := context.WithTimeout(context.Background(), DefaultScannerTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, "sh", "-c", command)
	cmd.Dir = repoRoot
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	runErr := cmd.Run()

	var findings []NormalizedFinding
	errMsg := ""
	if ctx.Err() == context.DeadlineExceeded {
		errMsg = fmt.Sprintf("custom scanner '%s' timed out after %s", label, DefaultScannerTimeout)
	} else if runErr != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = strings.TrimSpace(stdout.String())
		}
		if msg == "" {
			msg = fmt.Sprintf("custom command '%s' exited with non-zero status", command)
		}
		lines := strings.Split(msg, "\n")
		if len(lines) > 5 {
			lines = lines[:5]
		}
		findings = append(findings, NormalizedFinding{
			Scanner: label,
			RuleID:  "custom." + name,
			Level:   "error",
			Message: strings.Join(lines, " | "),
		})
	}
	return ScannerRunResult{
		Label:      label,
		Binary:     "sh",
		Installed:  true,
		Passed:     runErr == nil && ctx.Err() == nil,
		DurationMs: time.Since(start).Milliseconds(),
		Findings:   ensureSlice(findings),
		Error:      errMsg,
	}
}

type sarifDoc struct {
	Runs []struct {
		Results []struct {
			RuleID  string `json:"ruleId"`
			Level   string `json:"level"`
			Message struct {
				Text string `json:"text"`
			} `json:"message"`
			Locations []struct {
				PhysicalLocation struct {
					ArtifactLocation struct {
						URI string `json:"uri"`
					} `json:"artifactLocation"`
					Region struct {
						StartLine int `json:"startLine"`
					} `json:"region"`
				} `json:"physicalLocation"`
			} `json:"locations"`
		} `json:"results"`
	} `json:"runs"`
}

func ParseSARIFBytes(data []byte, scannerLabel string) ([]NormalizedFinding, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return []NormalizedFinding{}, nil
	}
	var doc sarifDoc
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("invalid SARIF JSON: %w", err)
	}
	var findings []NormalizedFinding
	for _, run := range doc.Runs {
		for _, r := range run.Results {
			ruleID := r.RuleID
			if ruleID == "" {
				ruleID = "unknown-rule"
			}
			level := r.Level
			if level == "" {
				level = "warning"
			}
			msg := r.Message.Text
			if msg == "" {
				msg = "security finding"
			}
			var file string
			var line int
			if len(r.Locations) > 0 {
				file = r.Locations[0].PhysicalLocation.ArtifactLocation.URI
				line = r.Locations[0].PhysicalLocation.Region.StartLine
			}
			findings = append(findings, NormalizedFinding{
				Scanner: scannerLabel,
				RuleID:  ruleID,
				Level:   level,
				Message: msg,
				File:    file,
				Line:    line,
			})
		}
	}
	return ensureSlice(findings), nil
}

func parseSARIFFile(path, scannerLabel string) ([]NormalizedFinding, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseSARIFBytes(data, scannerLabel)
}

func ensureSlice(in []NormalizedFinding) []NormalizedFinding {
	if in == nil {
		return []NormalizedFinding{}
	}
	return in
}

func formatRunErr(ctx context.Context, label string, runErr error, findingsCount int, stderrStr string) string {
	if ctx.Err() == context.DeadlineExceeded {
		return fmt.Sprintf("scanner '%s' timed out after %s", label, DefaultScannerTimeout)
	}
	if runErr != nil && findingsCount == 0 {
		return strings.TrimSpace(stderrStr)
	}
	return ""
}

func ioErrResult(label, binary string, start time.Time, err error) ScannerRunResult {
	return ScannerRunResult{
		Label:      label,
		Binary:     binary,
		Installed:  false,
		Passed:     false,
		DurationMs: time.Since(start).Milliseconds(),
		Findings:   []NormalizedFinding{},
		Error:      err.Error(),
	}
}
