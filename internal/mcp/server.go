package mcp

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/0x1337c0d3/grc-gate/internal/core"
	"github.com/0x1337c0d3/grc-gate/internal/observer"
)

const maxMCPMessageBytes = 10 * 1024 * 1024 // 10 MiB safety cap for Content-Length framing

const (
	DefaultProtocolVersion = "2025-03-26"
	ServerVersion          = "0.1.0"
	serverInstructions     = "Continuous Compliance-as-Code MCP server (grc-gate). " +
		"Before editing files, call `get_invariants` or `check_plan_risk` with your planned repository-relative file paths " +
		"to inspect product invariants, triggered ISO 27001 / ISO 42001 / SOC 2 controls, SHA-256 locked immutable tests, " +
		"and whether your change triggers a Low-risk (agent_merge) or High-risk (human_gate) review. " +
		"Before opening or updating a PR, call `generate_reviewer_guide_template` and verify your filled guide with `validate_reviewer_guide`."
)

type Server struct {
	repoRoot string
}

func NewServer(repoRoot string) *Server {
	return &Server{repoRoot: repoRoot}
}

func (s *Server) ServeStdio() error {
	return s.ServeStreams(os.Stdin, os.Stdout)
}

func (s *Server) ServeStreams(r io.Reader, w io.Writer) error {
	reader := bufio.NewReader(r)
	bw := bufio.NewWriter(w)

	for {
		line, err := reader.ReadString('\n')
		if err != nil && err != io.EOF {
			return err
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			if err == io.EOF {
				return nil
			}
			continue
		}

		payload := trimmed
		if strings.HasPrefix(trimmed, "Content-Length:") {
			lenStr := strings.TrimSpace(strings.TrimPrefix(trimmed, "Content-Length:"))
			n, perr := strconv.Atoi(lenStr)
			if perr != nil || n <= 0 || n > maxMCPMessageBytes {
				return fmt.Errorf("invalid Content-Length header %q (must be 1..%d)", lenStr, maxMCPMessageBytes)
			}
			// Consume any additional header lines (e.g. Content-Type) until the blank separator line
			for {
				hdrLine, herr := reader.ReadString('\n')
				if herr != nil {
					return herr
				}
				if strings.TrimSpace(hdrLine) == "" {
					break
				}
			}
			buf := make([]byte, n)
			if _, rerr := io.ReadFull(reader, buf); rerr != nil {
				return rerr
			}
			payload = string(buf)
		}

		if resp := s.HandleJSONRPC(payload); resp != nil {
			encoded, merr := json.Marshal(resp)
			if merr != nil {
				return merr
			}
			if _, werr := bw.Write(encoded); werr != nil {
				return werr
			}
			if werr := bw.WriteByte('\n'); werr != nil {
				return werr
			}
			if ferr := bw.Flush(); ferr != nil {
				return ferr
			}
		}

		if err == io.EOF {
			return nil
		}
	}
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

func (s *Server) HandleJSONRPC(raw string) map[string]any {
	var req rpcRequest
	if err := json.Unmarshal([]byte(raw), &req); err != nil {
		return rpcError(nil, -32700, "Parse error: "+err.Error())
	}

	// JSON-RPC notifications omit `id` and receive no response
	if len(req.ID) == 0 {
		return nil
	}
	var idVal any
	_ = json.Unmarshal(req.ID, &idVal)

	if req.Method == "" {
		return rpcError(idVal, -32600, "Invalid Request: missing method")
	}

	var params map[string]any
	if len(req.Params) > 0 {
		_ = json.Unmarshal(req.Params, &params)
	}
	if params == nil {
		params = map[string]any{}
	}

	res, code, errMsg := s.dispatch(req.Method, params)
	if errMsg != "" {
		return rpcError(idVal, code, errMsg)
	}
	return map[string]any{
		"jsonrpc": "2.0",
		"id":      idVal,
		"result":  res,
	}
}

func (s *Server) dispatch(method string, params map[string]any) (any, int, string) {
	switch method {
	case "initialize":
		requested, _ := params["protocolVersion"].(string)
		negotiated := DefaultProtocolVersion
		if requested == "2024-11-05" || requested == "2025-03-26" {
			negotiated = requested
		}
		return map[string]any{
			"protocolVersion": negotiated,
			"capabilities": map[string]any{
				"resources": map[string]any{
					"subscribe":   false,
					"listChanged": false,
				},
				"tools": map[string]any{
					"listChanged": false,
				},
			},
			"serverInfo": map[string]any{
				"name":    "grc-gate",
				"version": ServerVersion,
			},
			"instructions": serverInstructions,
		}, 0, ""

	case "ping":
		return map[string]any{}, 0, ""

	case "resources/list":
		return map[string]any{
			"resources": []map[string]any{
				{
					"uri":         "grc://vision",
					"name":        "GRC Vision & Killswitch",
					"description": "Machine-readable product intent, architectural invariants, and active drift killswitch status from .grc/vision.yaml.",
					"mimeType":    "application/json",
				},
				{
					"uri":         "grc://graph",
					"name":        "GRC Obligations, Controls & Applications Graph",
					"description": "Complete resolved mapping of Obligations -> Controls -> Application Components and SHA-256 locked immutable tests.",
					"mimeType":    "application/json",
				},
			},
		}, 0, ""

	case "resources/read":
		uri, _ := params["uri"].(string)
		if uri == "" {
			return nil, -32602, "Missing required parameter 'uri'"
		}
		return s.readResource(uri)

	case "tools/list":
		return map[string]any{
			"tools": toolDefinitions(),
		}, 0, ""

	case "tools/call":
		name, _ := params["name"].(string)
		if name == "" {
			return nil, -32602, "Missing required parameter 'name'"
		}
		args, _ := params["arguments"].(map[string]any)
		if args == nil {
			args = map[string]any{}
		}
		return s.callTool(name, args), 0, ""

	default:
		return nil, -32601, fmt.Sprintf("Method not found: %s", method)
	}
}

func (s *Server) readResource(uri string) (any, int, string) {
	g, err := core.LoadGraph(s.repoRoot)
	if err != nil {
		return nil, -32000, err.Error()
	}

	switch uri {
	case "grc://vision":
		payload, _ := json.MarshalIndent(map[string]any{
			"vision": g.Vision,
			"summary": map[string]any{
				"obligations_count":  len(g.Obligations),
				"controls_count":     len(g.Controls),
				"applications_count": len(g.Applications),
			},
		}, "", "  ")
		return map[string]any{
			"contents": []map[string]any{
				{
					"uri":      uri,
					"mimeType": "application/json",
					"text":     string(payload),
				},
			},
		}, 0, ""

	case "grc://graph":
		immutable := core.CollectDeclaredImmutableTests(g)
		payload, _ := json.MarshalIndent(map[string]any{
			"vision":          g.Vision,
			"obligations":     g.Obligations,
			"controls":        g.Controls,
			"applications":    g.Applications,
			"immutable_tests": immutable,
		}, "", "  ")
		return map[string]any{
			"contents": []map[string]any{
				{
					"uri":      uri,
					"mimeType": "application/json",
					"text":     string(payload),
				},
			},
		}, 0, ""

	default:
		return nil, -32602, fmt.Sprintf("Unknown resource URI: %s", uri)
	}
}

func (s *Server) callTool(name string, args map[string]any) map[string]any {
	text, err := s.executeTool(name, args)
	if err != nil {
		return map[string]any{
			"content": []map[string]any{
				{"type": "text", "text": err.Error()},
			},
			"isError": true,
		}
	}
	return map[string]any{
		"content": []map[string]any{
			{"type": "text", "text": text},
		},
		"isError": false,
	}
}

func (s *Server) executeTool(name string, args map[string]any) (string, error) {
	g, err := core.LoadGraph(s.repoRoot)
	if err != nil {
		return "", err
	}

	switch name {
	case "get_invariants":
		paths, ok := extractStringArray(args, "file_paths")
		if !ok {
			return "", fmt.Errorf("missing required array argument 'file_paths'")
		}
		rep := g.InvariantsForFiles(paths)
		b, err := json.MarshalIndent(rep, "", "  ")
		return string(b), err

	case "check_plan_risk":
		plan, err := s.resolvePlanFromArgs(g, args)
		if err != nil {
			return "", err
		}
		b, err := json.MarshalIndent(plan, "", "  ")
		return string(b), err

	case "generate_reviewer_guide_template":
		plan, err := s.resolvePlanFromArgs(g, args)
		if err != nil {
			return "", err
		}
		return core.GenerateReviewerGuideTemplate(g, plan), nil

	case "validate_reviewer_guide":
		md, ok := args["markdown"].(string)
		if !ok {
			return "", fmt.Errorf("missing required string argument 'markdown'")
		}
		plan, err := s.resolvePlanFromArgs(g, args)
		if err != nil {
			return "", err
		}
		rep := core.ValidateReviewerGuide("mcp:validate_reviewer_guide", md, plan)
		b, err := json.MarshalIndent(rep, "", "  ")
		return string(b), err

	case "check_drift":
		sbom, _ := args["sbom_file"].(string)
		iac, _ := args["iac_drift_file"].(string)
		if sbom != "" {
			safeSBOM, err := confineToRepo(s.repoRoot, sbom)
			if err != nil {
				return "", fmt.Errorf("invalid sbom_file: %w", err)
			}
			sbom = safeSBOM
		}
		if iac != "" {
			safeIaC, err := confineToRepo(s.repoRoot, iac)
			if err != nil {
				return "", fmt.Errorf("invalid iac_drift_file: %w", err)
			}
			iac = safeIaC
		}
		rep, err := observer.Evaluate(s.repoRoot, g, observer.ObserveOptions{
			SBOMFile:     sbom,
			IaCDriftFile: iac,
			DryRun:       true,
		})
		if err != nil {
			return "", err
		}
		b, err := json.MarshalIndent(rep, "", "  ")
		return string(b), err

	default:
		return "", fmt.Errorf("unknown tool '%s'", name)
	}
}

func (s *Server) resolvePlanFromArgs(g *core.Graph, args map[string]any) (*core.ChangePlan, error) {
	base, _ := args["base"].(string)
	if paths, ok := extractStringArray(args, "file_paths"); ok {
		return core.EvaluateFiles(g, base, paths), nil
	}
	staged, _ := args["staged"].(bool)
	return core.ComputePlan(s.repoRoot, g, core.DiffScope{
		Staged: staged,
		Base:   base,
	})
}

func extractStringArray(args map[string]any, key string) ([]string, bool) {
	raw, exists := args[key]
	if !exists {
		return nil, false
	}
	arr, ok := raw.([]any)
	if !ok {
		return nil, false
	}
	out := make([]string, 0, len(arr))
	for _, item := range arr {
		if str, ok := item.(string); ok {
			out = append(out, str)
		}
	}
	return out, true
}

func confineToRepo(repoRoot, rawPath string) (string, error) {
	absRoot, err := filepath.Abs(repoRoot)
	if err != nil {
		return "", err
	}
	var candidate string
	if filepath.IsAbs(rawPath) {
		candidate = filepath.Clean(rawPath)
	} else {
		candidate = filepath.Clean(filepath.Join(absRoot, rawPath))
	}
	rel, err := filepath.Rel(absRoot, candidate)
	if err != nil {
		return "", err
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("path %q escapes repository root", rawPath)
	}
	return candidate, nil
}

func rpcError(id any, code int, message string) map[string]any {
	return map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"error": map[string]any{
			"code":    code,
			"message": message,
		},
	}
}

func toolDefinitions() []map[string]any {
	return []map[string]any{
		{
			"name":        "get_invariants",
			"description": "Returns the product vision, architectural invariants, triggered GRC obligations & controls, SHA-256 locked immutable tests, required scanners, and effective risk tier (low vs high) governing the target repository file paths.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"file_paths": map[string]any{
						"type":        "array",
						"items":       map[string]any{"type": "string"},
						"description": "Repository-relative file paths the agent plans to inspect or edit (e.g. ['internal/core/plan.go']).",
					},
				},
				"required": []string{"file_paths"},
			},
		},
		{
			"name":        "check_plan_risk",
			"description": "Evaluates either a list of planned file_paths or the live Git working-tree diff and returns the full ChangePlan, risk tier (low = agent_merge vs high = human_gate), risk escalation reasons, and triggered obligations/controls.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"file_paths": map[string]any{
						"type":        "array",
						"items":       map[string]any{"type": "string"},
						"description": "Optional list of planned repository-relative file paths. Omit to inspect the live Git working tree.",
					},
					"base": map[string]any{
						"type":        "string",
						"description": "Optional Git base ref when inspecting the live working tree (defaults to main).",
					},
					"staged": map[string]any{
						"type":        "boolean",
						"description": "When true (and file_paths is omitted), inspect only staged Git index changes.",
					},
				},
			},
		},
		{
			"name":        "generate_reviewer_guide_template",
			"description": "Generates a standardized Markdown PR Reviewer Guide template pre-populated with a Mermaid architecture diagram scaffold, pseudocode section, and complete Control Impact Table for all triggered Obligations and Controls.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"file_paths": map[string]any{
						"type":        "array",
						"items":       map[string]any{"type": "string"},
						"description": "Optional list of repository-relative file paths. Omit to compute from the live Git diff.",
					},
					"base": map[string]any{
						"type":        "string",
						"description": "Optional Git base ref.",
					},
				},
			},
		},
		{
			"name":        "validate_reviewer_guide",
			"description": "Deterministically validates a drafted PR Reviewer Guide Markdown string to ensure it contains a parseable Mermaid diagram with balanced syntax, completed pseudocode (no TODO placeholders), and a Control Impact Table covering every triggered Obligation and Control.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"markdown": map[string]any{
						"type":        "string",
						"description": "Full Markdown content of the PR Reviewer Guide (e.g. .grc/pr-guide.md or PR description body).",
					},
					"file_paths": map[string]any{
						"type":        "array",
						"items":       map[string]any{"type": "string"},
						"description": "Optional list of repository-relative file paths. Omit to compute from the live Git diff.",
					},
					"base": map[string]any{
						"type":        "string",
						"description": "Optional Git base ref.",
					},
				},
				"required": []string{"markdown"},
			},
		},
		{
			"name":        "check_drift",
			"description": "Evaluates live dependency/SBOM manifests, governance policy & SHA-256 test-lock integrity, and agent rejection telemetry against .grc/ baselines and returns current killswitch status without mutating repository state.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"sbom_file": map[string]any{
						"type":        "string",
						"description": "Optional path to a CycloneDX or SPDX JSON SBOM file to compare against baseline.",
					},
					"iac_drift_file": map[string]any{
						"type":        "string",
						"description": "Optional path to a Terraform plan JSON or cloud drift report file.",
					},
				},
			},
		},
	}
}
