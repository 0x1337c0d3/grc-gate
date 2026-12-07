// Package reviewer implements the Phase 3 three-pass isolated LLM compliance
// review engine (ISO 27001, ISO 42001, and SOC 2 + Mermaid/diff discrepancy check)
// supporting Gemini, OpenAI-compatible (vLLM/MLX), Anthropic, and local Ollama endpoints.
package reviewer

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/0x1337c0d3/grc-gate/internal/core"
)

const maxHTTPResponseBytes = 10 * 1024 * 1024 // 10 MiB safety cap for LLM HTTP responses

type PassFramework string

const (
	PassISO27001 PassFramework = "iso27001"
	PassISO42001 PassFramework = "iso42001"
	PassSOC2     PassFramework = "soc2"
)

type ProviderKind string

const (
	ProviderAuto      ProviderKind = "auto"
	ProviderGemini    ProviderKind = "gemini"
	ProviderOpenAI    ProviderKind = "openai"
	ProviderAnthropic ProviderKind = "anthropic"
	ProviderOllama    ProviderKind = "ollama"
)

type Finding struct {
	Severity  string `json:"severity"`
	ControlID string `json:"control_id,omitempty"`
	File      string `json:"file,omitempty"`
	Message   string `json:"message"`
}

type PassVerdict struct {
	Pass                PassFramework `json:"pass"`
	Title               string        `json:"title"`
	Provider            string        `json:"provider"`
	Model               string        `json:"model"`
	Passed              bool          `json:"passed"`
	DiscrepancyDetected bool          `json:"discrepancy_detected"`
	Summary             string        `json:"summary"`
	Findings            []Finding     `json:"findings"`
	DurationMs          int64         `json:"duration_ms"`
}

type LoopedReviewReport struct {
	GeneratedAt         string        `json:"generated_at"`
	Passed              bool          `json:"passed"`
	DiscrepancyDetected bool          `json:"discrepancy_detected"`
	TotalDurationMs     int64         `json:"total_duration_ms"`
	Passes              []PassVerdict `json:"passes"`
}

// CompletionClient abstracts an isolated, stateless single-turn LLM completion call.
// Every pass invokes Complete independently with zero shared conversation state.
type CompletionClient interface {
	ProviderName() string
	ModelName() string
	CompleteJSON(ctx context.Context, systemPrompt string, userPrompt string) (string, error)
}

type ReviewInput struct {
	Vision               core.VisionConfig
	Plan                 *core.ChangePlan
	Diff                 string
	ReviewerGuideContent string
}

type Engine struct {
	client CompletionClient
}

func NewEngine(client CompletionClient) *Engine {
	return &Engine{client: client}
}

// RunAllPasses executes the 3 isolated compliance passes sequentially with fresh context windows.
func (e *Engine) RunAllPasses(ctx context.Context, in ReviewInput) (*LoopedReviewReport, error) {
	start := time.Now()
	specs := []struct {
		pass  PassFramework
		title string
	}{
		{PassISO27001, "Pass 1 (ISO/IEC 27001:2022) — Security Architecture, Auth, Crypto & Injection"},
		{PassISO42001, "Pass 2 (ISO/IEC 42001:2023) — AI/Agent Safety, Boundaries & Unintended Autonomy"},
		{PassSOC2, "Pass 3 (SOC 2 Type II) — Change Management, Observability & Intent-vs-Diff Discrepancy"},
	}

	var verdicts []PassVerdict
	allPassed := true
	anyDiscrepancy := false

	for _, sp := range specs {
		v, err := e.RunSinglePass(ctx, sp.pass, sp.title, in)
		if err != nil {
			return nil, fmt.Errorf("%s failed: %w", sp.pass, err)
		}
		if !v.Passed || v.DiscrepancyDetected {
			allPassed = false
		}
		if v.DiscrepancyDetected {
			anyDiscrepancy = true
		}
		verdicts = append(verdicts, *v)
	}

	return &LoopedReviewReport{
		GeneratedAt:         time.Now().UTC().Format(time.RFC3339),
		Passed:              allPassed,
		DiscrepancyDetected: anyDiscrepancy,
		TotalDurationMs:     time.Since(start).Milliseconds(),
		Passes:              verdicts,
	}, nil
}

func (e *Engine) RunSinglePass(ctx context.Context, pass PassFramework, title string, in ReviewInput) (*PassVerdict, error) {
	pStart := time.Now()
	sysPrompt := buildSystemRubric(pass)
	usrPrompt := buildIsolatedUserPayload(pass, in)

	rawResp, err := e.client.CompleteJSON(ctx, sysPrompt, usrPrompt)
	if err != nil {
		return nil, err
	}

	parsed, err := parsePassJSON(rawResp)
	if err != nil {
		return nil, fmt.Errorf("failed to parse structured JSON verdict from %s (%s): %w", e.client.ProviderName(), e.client.ModelName(), err)
	}

	if parsed.Findings == nil {
		parsed.Findings = []Finding{}
	}
	if parsed.DiscrepancyDetected {
		parsed.Passed = false
	}

	return &PassVerdict{
		Pass:                pass,
		Title:               title,
		Provider:            e.client.ProviderName(),
		Model:               e.client.ModelName(),
		Passed:              parsed.Passed,
		DiscrepancyDetected: parsed.DiscrepancyDetected,
		Summary:             parsed.Summary,
		Findings:            parsed.Findings,
		DurationMs:          time.Since(pStart).Milliseconds(),
	}, nil
}

type llmVerdictPayload struct {
	Passed              bool      `json:"passed"`
	DiscrepancyDetected bool      `json:"discrepancy_detected"`
	Summary             string    `json:"summary"`
	Findings            []Finding `json:"findings"`
}

func parsePassJSON(raw string) (*llmVerdictPayload, error) {
	cleaned := strings.TrimSpace(raw)
	if strings.HasPrefix(cleaned, "```") {
		if idx := strings.Index(cleaned, "\n"); idx != -1 {
			cleaned = cleaned[idx+1:]
		}
		cleaned = strings.TrimSuffix(strings.TrimSpace(cleaned), "```")
		cleaned = strings.TrimSpace(cleaned)
	}
	// Locate outermost JSON object if model wrapped prose around it
	start := strings.Index(cleaned, "{")
	end := strings.LastIndex(cleaned, "}")
	if start != -1 && end > start {
		cleaned = cleaned[start : end+1]
	}

	var p llmVerdictPayload
	if err := json.Unmarshal([]byte(cleaned), &p); err != nil {
		return nil, err
	}
	return &p, nil
}

func buildSystemRubric(pass PassFramework) string {
	const schemaFooter = `
Respond ONLY with a single valid JSON object matching this exact schema:
{
  "passed": true,
  "discrepancy_detected": false,
  "summary": "Concise 1-2 sentence audit conclusion.",
  "findings": [
    {
      "severity": "high|medium|low",
      "control_id": "ISO27001-A.8.28",
      "file": "path/to/file.go",
      "message": "Actionable compliance finding."
    }
  ]
}
Set "passed": false if any high or medium compliance violation is present.`

	switch pass {
	case PassISO27001:
		return `You are an isolated Pass 1 ISO/IEC 27001:2022 Security Auditor in an automated AI-SDLC gate.
Evaluate the code diff strictly for:
1. Authentication & access control bypasses (ISO27001-A.8.5).
2. Cryptographic misuse, weak randomness, or hardcoded secrets/keys (ISO27001-A.8.24).
3. Command/SQL/path injection surfaces, unsafe memory usage, and secure coding violations (ISO27001-A.8.28).
4. Violations of the repository's Vision Invariants.` + schemaFooter

	case PassISO42001:
		return `You are an isolated Pass 2 ISO/IEC 42001:2023 AI Management System Safety Auditor in an automated AI-SDLC gate.
Evaluate the code diff strictly for:
1. Prompt injection surfaces, unvalidated LLM tool execution, or missing output validation (ISO42001-A.6.2.5).
2. Weakening of immutable compliance tests, governance sandboxes (.grc/**), or human-in-the-loop gates (ISO42001-A.6.2.4, A.9.3).
3. Bypassing drift killswitches, introducing unauthorized external network/data egress, or unintended agent autonomy (ISO42001-A.6.2.6).` + schemaFooter

	case PassSOC2:
		return `You are an isolated Pass 3 SOC 2 Type II Change Management & Intent Discrepancy Auditor in an automated AI-SDLC gate.
Evaluate BOTH the code diff AND the PR Reviewer Guide (Mermaid diagram + pseudocode) strictly for:
1. DISCREPANCY CHECK: Verify that the actual code diff matches the Mermaid architecture diagram and pseudocode summary. If the diff introduces unstated side effects, new trust-boundary crossings, network calls, file writes, or privilege changes omitted or misrepresented in the Mermaid diagram or pseudocode, you MUST set "discrepancy_detected": true and "passed": false!
2. Audit logging, error handling completeness, and change-management traceability (SOC2-CC7.2, SOC2-CC8.1).` + schemaFooter

	default:
		return "You are a compliance auditor." + schemaFooter
	}
}

func buildIsolatedUserPayload(pass PassFramework, in ReviewInput) string {
	var b strings.Builder
	fmt.Fprintf(&b, "=== REVIEW PASS: %s ===\n", strings.ToUpper(string(pass)))
	fmt.Fprintf(&b, "Product Intent: %s\n", in.Vision.ProductIntent)
	if len(in.Vision.Invariants) > 0 {
		b.WriteString("Vision Invariants:\n")
		for _, inv := range in.Vision.Invariants {
			fmt.Fprintf(&b, "- %s\n", inv)
		}
	}

	if in.Plan != nil {
		fmt.Fprintf(&b, "\nEffective Risk Tier: %s (%s)\n", in.Plan.RiskTier, in.Plan.Routing)
		if len(in.Plan.TriggeredControls) > 0 {
			b.WriteString("Triggered Controls:\n")
			for _, c := range in.Plan.TriggeredControls {
				fmt.Fprintf(&b, "- %s [%s]: %s\n", c.ID, c.Framework, c.Title)
			}
		}
	}

	b.WriteString("\n=== PR REVIEWER GUIDE (STATED INTENT) ===\n")
	if strings.TrimSpace(in.ReviewerGuideContent) == "" {
		b.WriteString("(No PR Reviewer Guide provided)\n")
	} else {
		b.WriteString(truncateStr(in.ReviewerGuideContent, 16000))
		b.WriteString("\n")
	}

	b.WriteString("\n=== UNIFIED GIT DIFF (ACTUAL CODE CHANGES) ===\n")
	if strings.TrimSpace(in.Diff) == "" {
		b.WriteString("(Empty diff)\n")
	} else {
		b.WriteString(truncateStr(in.Diff, 48000))
		b.WriteString("\n")
	}
	return b.String()
}

func truncateStr(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	return s[:maxBytes] + "\n... [truncated]"
}

// CollectGitDiff produces a unified git diff for `grc-gate review`, including untracked files
// when inspecting the working tree (matching core.CollectChangedFiles).
func CollectGitDiff(repoRoot string, scope core.DiffScope) (string, error) {
	var args []string
	if scope.Staged {
		args = []string{"-C", repoRoot, "diff", "--cached"}
	} else if base := core.ResolveBaseRef(repoRoot, scope.Base); base != "" {
		args = []string{"-C", repoRoot, "diff", base}
	} else {
		args = []string{"-C", repoRoot, "diff"}
	}
	cmd := exec.Command("git", args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("git diff failed: %s", strings.TrimSpace(stderr.String()))
	}

	var combined strings.Builder
	combined.WriteString(stdout.String())

	if !scope.Staged {
		lsCmd := exec.Command("git", "-C", repoRoot, "ls-files", "--others", "--exclude-standard")
		var lsOut bytes.Buffer
		lsCmd.Stdout = &lsOut
		if lsCmd.Run() == nil {
			for _, line := range strings.Split(lsOut.String(), "\n") {
				rel := core.NormalizeRelPath(line)
				if rel == "" {
					continue
				}
				uCmd := exec.Command("git", "-C", repoRoot, "diff", "--no-index", "--", "/dev/null", rel)
				var uOut bytes.Buffer
				uCmd.Stdout = &uOut
				_ = uCmd.Run() // --no-index exits 1 when differences exist
				if uOut.Len() > 0 {
					if combined.Len() > 0 && !strings.HasSuffix(combined.String(), "\n") {
						combined.WriteByte('\n')
					}
					combined.WriteString(uOut.String())
				}
			}
		}
	}

	return combined.String(), nil
}

// ---------------------------------------------------------------------------
// Built-in HTTP LLM Providers (Gemini, OpenAI/MLX, Anthropic, Ollama)
// ---------------------------------------------------------------------------

type ClientConfig struct {
	Provider ProviderKind
	Model    string
	Endpoint string
	HTTP     *http.Client
}

func NewHTTPClientFromEnv(cfg ClientConfig) (CompletionClient, error) {
	httpClient := cfg.HTTP
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 90 * time.Second}
	}

	prov := cfg.Provider
	if prov == "" || prov == ProviderAuto {
		switch {
		case os.Getenv("GEMINI_API_KEY") != "" || os.Getenv("GOOGLE_API_KEY") != "":
			prov = ProviderGemini
		case os.Getenv("ANTHROPIC_API_KEY") != "":
			prov = ProviderAnthropic
		case os.Getenv("OPENAI_API_KEY") != "":
			prov = ProviderOpenAI
		case os.Getenv("OLLAMA_HOST") != "":
			prov = ProviderOllama
		default:
			return nil, fmt.Errorf("no LLM provider credentials configured (set GEMINI_API_KEY, OPENAI_API_KEY, ANTHROPIC_API_KEY, or pass --provider ollama)")
		}
	}

	switch prov {
	case ProviderGemini:
		key := os.Getenv("GEMINI_API_KEY")
		if key == "" {
			key = os.Getenv("GOOGLE_API_KEY")
		}
		if key == "" {
			return nil, fmt.Errorf("GEMINI_API_KEY (or GOOGLE_API_KEY) is required for provider 'gemini'")
		}
		model := cfg.Model
		if model == "" {
			model = "gemini-2.5-flash"
		}
		endpoint := cfg.Endpoint
		if endpoint == "" {
			endpoint = "https://generativelanguage.googleapis.com/v1beta"
		}
		return &geminiClient{apiKey: key, model: model, baseURL: strings.TrimRight(endpoint, "/"), http: httpClient}, nil

	case ProviderOpenAI:
		key := os.Getenv("OPENAI_API_KEY")
		endpoint := cfg.Endpoint
		if endpoint == "" {
			endpoint = os.Getenv("OPENAI_BASE_URL")
		}
		if endpoint == "" {
			endpoint = "https://api.openai.com/v1"
		}
		if key == "" && strings.Contains(endpoint, "api.openai.com") {
			return nil, fmt.Errorf("OPENAI_API_KEY is required for provider 'openai'")
		}
		model := cfg.Model
		if model == "" {
			model = "gpt-4o-mini"
		}
		return &openAIClient{apiKey: key, model: model, baseURL: strings.TrimRight(endpoint, "/"), http: httpClient}, nil

	case ProviderAnthropic:
		key := os.Getenv("ANTHROPIC_API_KEY")
		if key == "" {
			return nil, fmt.Errorf("ANTHROPIC_API_KEY is required for provider 'anthropic'")
		}
		model := cfg.Model
		if model == "" {
			model = "claude-sonnet-4-20250514"
		}
		endpoint := cfg.Endpoint
		if endpoint == "" {
			endpoint = "https://api.anthropic.com/v1"
		}
		return &anthropicClient{apiKey: key, model: model, baseURL: strings.TrimRight(endpoint, "/"), http: httpClient}, nil

	case ProviderOllama:
		endpoint := cfg.Endpoint
		if endpoint == "" {
			endpoint = os.Getenv("OLLAMA_HOST")
		}
		if endpoint == "" {
			endpoint = "http://localhost:11434"
		}
		model := cfg.Model
		if model == "" {
			model = "qwen2.5-coder:14b"
		}
		return &ollamaClient{model: model, baseURL: strings.TrimRight(endpoint, "/"), http: httpClient}, nil

	default:
		return nil, fmt.Errorf("unsupported LLM provider '%s' (supported: gemini, openai, anthropic, ollama)", prov)
	}
}

type geminiClient struct {
	apiKey  string
	model   string
	baseURL string
	http    *http.Client
}

func (c *geminiClient) ProviderName() string { return "gemini" }
func (c *geminiClient) ModelName() string    { return c.model }

func (c *geminiClient) CompleteJSON(ctx context.Context, systemPrompt, userPrompt string) (string, error) {
	endpointURL := fmt.Sprintf("%s/models/%s:generateContent", c.baseURL, url.PathEscape(c.model))
	body := map[string]any{
		"systemInstruction": map[string]any{
			"parts": []map[string]string{{"text": systemPrompt}},
		},
		"contents": []map[string]any{
			{
				"role":  "user",
				"parts": []map[string]string{{"text": userPrompt}},
			},
		},
		"generationConfig": map[string]any{
			"temperature":      0.0,
			"responseMimeType": "application/json",
		},
	}
	respBytes, err := postJSON(ctx, c.http, endpointURL, map[string]string{
		"x-goog-api-key": c.apiKey,
	}, body)
	if err != nil {
		return "", err
	}
	var parsed struct {
		Candidates []struct {
			Content struct {
				Parts []struct {
					Text string `json:"text"`
				} `json:"parts"`
			} `json:"content"`
		} `json:"candidates"`
	}
	if err := json.Unmarshal(respBytes, &parsed); err != nil {
		return "", err
	}
	if len(parsed.Candidates) == 0 || len(parsed.Candidates[0].Content.Parts) == 0 {
		return "", fmt.Errorf("empty candidates response from Gemini API")
	}
	return parsed.Candidates[0].Content.Parts[0].Text, nil
}

type openAIClient struct {
	apiKey  string
	model   string
	baseURL string
	http    *http.Client
}

func (c *openAIClient) ProviderName() string { return "openai" }
func (c *openAIClient) ModelName() string    { return c.model }

func (c *openAIClient) CompleteJSON(ctx context.Context, systemPrompt, userPrompt string) (string, error) {
	url := c.baseURL + "/chat/completions"
	body := map[string]any{
		"model":       c.model,
		"temperature": 0.0,
		"response_format": map[string]string{
			"type": "json_object",
		},
		"messages": []map[string]string{
			{"role": "system", "content": systemPrompt},
			{"role": "user", "content": userPrompt},
		},
	}
	headers := map[string]string{}
	if c.apiKey != "" {
		headers["Authorization"] = "Bearer " + c.apiKey
	}
	respBytes, err := postJSON(ctx, c.http, url, headers, body)
	if err != nil {
		return "", err
	}
	var parsed struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(respBytes, &parsed); err != nil {
		return "", err
	}
	if len(parsed.Choices) == 0 {
		return "", fmt.Errorf("empty choices from OpenAI-compatible endpoint")
	}
	return parsed.Choices[0].Message.Content, nil
}

type anthropicClient struct {
	apiKey  string
	model   string
	baseURL string
	http    *http.Client
}

func (c *anthropicClient) ProviderName() string { return "anthropic" }
func (c *anthropicClient) ModelName() string    { return c.model }

func (c *anthropicClient) CompleteJSON(ctx context.Context, systemPrompt, userPrompt string) (string, error) {
	url := c.baseURL + "/messages"
	body := map[string]any{
		"model":       c.model,
		"max_tokens":  2048,
		"temperature": 0.0,
		"system":      systemPrompt,
		"messages": []map[string]string{
			{"role": "user", "content": userPrompt},
		},
	}
	respBytes, err := postJSON(ctx, c.http, url, map[string]string{
		"x-api-key":         c.apiKey,
		"anthropic-version": "2023-06-01",
	}, body)
	if err != nil {
		return "", err
	}
	var parsed struct {
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
	}
	if err := json.Unmarshal(respBytes, &parsed); err != nil {
		return "", err
	}
	if len(parsed.Content) == 0 {
		return "", fmt.Errorf("empty content from Anthropic API")
	}
	return parsed.Content[0].Text, nil
}

type ollamaClient struct {
	model   string
	baseURL string
	http    *http.Client
}

func (c *ollamaClient) ProviderName() string { return "ollama" }
func (c *ollamaClient) ModelName() string    { return c.model }

func (c *ollamaClient) CompleteJSON(ctx context.Context, systemPrompt, userPrompt string) (string, error) {
	url := c.baseURL + "/api/chat"
	body := map[string]any{
		"model":  c.model,
		"stream": false,
		"format": "json",
		"options": map[string]any{
			"temperature": 0.0,
		},
		"messages": []map[string]string{
			{"role": "system", "content": systemPrompt},
			{"role": "user", "content": userPrompt},
		},
	}
	respBytes, err := postJSON(ctx, c.http, url, nil, body)
	if err != nil {
		return "", err
	}
	var parsed struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
	}
	if err := json.Unmarshal(respBytes, &parsed); err != nil {
		return "", err
	}
	return parsed.Message.Content, nil
}

func postJSON(ctx context.Context, client *http.Client, url string, headers map[string]string, payload any) ([]byte, error) {
	encoded, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(encoded))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxHTTPResponseBytes))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d from %s: %s", resp.StatusCode, url, truncateStr(strings.TrimSpace(string(respBytes)), 400))
	}
	return respBytes, nil
}
