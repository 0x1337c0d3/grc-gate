package core

import (
	"fmt"
	"strings"
	"unicode"
)

const DefaultPRGuideRelPath = ".grc/pr-guide.md"

var supportedMermaidHeaders = []string{
	"flowchart",
	"graph",
	"sequenceDiagram",
	"stateDiagram-v2",
	"stateDiagram",
	"classDiagram",
	"erDiagram",
}

var mermaidEdgeTokens = []string{
	"-->", "-.->", "==>", "---", "->>", "-->>", "->", "..>", "<|--", "*--", "o--", "||--", "}o--", "}|--",
}

type IntentViolationKind string

const (
	IntentMissingGuide              IntentViolationKind = "missing_guide"
	IntentMissingMermaidBlock       IntentViolationKind = "missing_mermaid_block"
	IntentInvalidMermaidSyntax      IntentViolationKind = "invalid_mermaid_syntax"
	IntentMissingPseudocodeBlock    IntentViolationKind = "missing_pseudocode_block"
	IntentUnfilledPlaceholder       IntentViolationKind = "unfilled_placeholder"
	IntentMissingControlImpactTable IntentViolationKind = "missing_control_impact_table"
	IntentMissingTriggeredIDInTable IntentViolationKind = "missing_triggered_id_in_table"
)

type IntentViolation struct {
	Kind    IntentViolationKind `json:"kind"`
	Message string              `json:"message"`
}

type IntentValidationReport struct {
	SourceLabel           string            `json:"source_label"`
	Passed                bool              `json:"passed"`
	MermaidBlocksFound    int               `json:"mermaid_blocks_found"`
	PseudocodeFound       bool              `json:"pseudocode_found"`
	VerifiedObligationIDs []string          `json:"verified_obligation_ids"`
	VerifiedControlIDs    []string          `json:"verified_control_ids"`
	Violations            []IntentViolation `json:"violations"`
}

func GenerateReviewerGuideTemplate(g *Graph, plan *ChangePlan) string {
	var b strings.Builder
	b.WriteString("# PR Reviewer Guide\n\n")
	fmt.Fprintf(&b, "- **Product Vision:** %s\n", g.Vision.ProductIntent)
	fmt.Fprintf(&b, "- **Effective Risk Tier:** `%s` (`%s`)\n", strings.ToUpper(string(plan.RiskTier)), plan.Routing)
	fmt.Fprintf(&b, "- **Changed Files:** %d\n\n", len(plan.ChangedFiles))

	b.WriteString("## 1. Architectural Intent (Mermaid)\n\n")
	b.WriteString("```mermaid\nflowchart LR\n")
	if len(plan.TriggeredComponents) == 0 {
		b.WriteString("    Change[\"Proposed Change\"] --> Verify[\"Deterministic GRC Gate\"]\n")
	} else {
		for idx, comp := range plan.TriggeredComponents {
			label := fmt.Sprintf("%s:%s", comp.ApplicationID, comp.ComponentID)
			ctls := "No mapped controls"
			if len(comp.Controls) > 0 {
				ctls = strings.Join(comp.Controls, ", ")
			}
			fmt.Fprintf(&b, "    C%d[\"Component: %s\"] --> G%d[\"Controls: %s\"]\n", idx, label, idx, ctls)
		}
	}
	b.WriteString("```\n\n")

	b.WriteString("## 2. Logic Summary (Pseudocode)\n\n")
	b.WriteString("```pseudocode\n")
	b.WriteString("// Replace TODO below with concise pseudocode describing control/data flow:\n")
	b.WriteString("TODO: summarize key inputs, trust boundaries, invariants checked, and outputs\n")
	b.WriteString("```\n\n")

	b.WriteString("## 3. Control Impact Table\n\n")
	b.WriteString("| Tier | ID | Authority / Framework | Title / Summary | Risk |\n")
	b.WriteString("| :--- | :--- | :--- | :--- | :--- |\n")

	if len(plan.TriggeredObligations) == 0 && len(plan.TriggeredControls) == 0 {
		b.WriteString("| None | N/A | Unmapped / Baseline | No mapped obligations or controls triggered | low |\n")
	} else {
		for _, obl := range plan.TriggeredObligations {
			fmt.Fprintf(&b, "| Obligation | `%s` | %s | %s | `%s` |\n",
				obl.ID,
				escapeTableCell(obl.Authority),
				escapeTableCell(obl.Summary),
				obl.RiskTier,
			)
		}
		for _, ctl := range plan.TriggeredControls {
			fmt.Fprintf(&b, "| Control | `%s` | %s | %s | `%s` |\n",
				ctl.ID,
				escapeTableCell(ctl.Framework),
				escapeTableCell(ctl.Title),
				ctl.DefaultRiskTier,
			)
		}
	}

	return b.String()
}

func ValidateReviewerGuide(sourceLabel, markdown string, plan *ChangePlan) *IntentValidationReport {
	violations := []IntentViolation{}
	blocks := extractFencedBlocks(markdown)

	var mermaidBlocks []fencedBlock
	for _, b := range blocks {
		if strings.EqualFold(b.lang, "mermaid") {
			mermaidBlocks = append(mermaidBlocks, b)
		}
	}

	if len(mermaidBlocks) == 0 {
		violations = append(violations, IntentViolation{
			Kind:    IntentMissingMermaidBlock,
			Message: "PR Reviewer Guide must contain at least one ```mermaid fenced diagram block",
		})
	} else {
		for idx, mb := range mermaidBlocks {
			if err := validateMermaidDiagram(mb.content); err != nil {
				violations = append(violations, IntentViolation{
					Kind:    IntentInvalidMermaidSyntax,
					Message: fmt.Sprintf("Mermaid block #%d is invalid: %v", idx+1, err),
				})
			}
		}
	}

	pseudocodeFound := false
	pseudoContent, hasPseudo := findPseudocodeBlock(markdown, blocks)
	if !hasPseudo {
		violations = append(violations, IntentViolation{
			Kind:    IntentMissingPseudocodeBlock,
			Message: "PR Reviewer Guide must include a ```pseudocode fenced block (or a code block under a 'Pseudocode' heading)",
		})
	} else {
		var meaningful []string
		for _, line := range strings.Split(pseudoContent, "\n") {
			t := strings.TrimSpace(line)
			if t != "" && !strings.HasPrefix(t, "//") && !strings.HasPrefix(t, "#") {
				meaningful = append(meaningful, t)
			}
		}
		if len(meaningful) == 0 {
			violations = append(violations, IntentViolation{
				Kind:    IntentMissingPseudocodeBlock,
				Message: "pseudocode block is empty (contains no non-comment statements)",
			})
		} else {
			hasPlaceholder := false
			for _, l := range meaningful {
				if strings.Contains(l, "TODO:") || strings.Contains(l, "FIXME:") {
					hasPlaceholder = true
					break
				}
			}
			if hasPlaceholder {
				violations = append(violations, IntentViolation{
					Kind:    IntentUnfilledPlaceholder,
					Message: "pseudocode block still contains unfilled 'TODO:'/'FIXME:' placeholder text",
				})
			} else {
				pseudocodeFound = true
			}
		}
	}

	var tableLines []string
	hasSeparator := false
	for _, line := range strings.Split(markdown, "\n") {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "|") && strings.HasSuffix(t, "|") {
			tableLines = append(tableLines, t)
			if strings.Contains(t, "---") || strings.Contains(t, ":--") {
				hasSeparator = true
			}
		}
	}

	verifiedObls := []string{}
	verifiedCtls := []string{}
	if len(tableLines) < 2 || !hasSeparator {
		violations = append(violations, IntentViolation{
			Kind:    IntentMissingControlImpactTable,
			Message: "PR Reviewer Guide must contain a Markdown Control Impact Table (`| ... |`)",
		})
	} else {
		joined := strings.Join(tableLines, "\n")
		for _, obl := range plan.TriggeredObligations {
			if strings.Contains(joined, obl.ID) {
				verifiedObls = append(verifiedObls, obl.ID)
			} else {
				violations = append(violations, IntentViolation{
					Kind:    IntentMissingTriggeredIDInTable,
					Message: fmt.Sprintf("Control Impact Table is missing triggered obligation '%s' (%s)", obl.ID, obl.Authority),
				})
			}
		}
		for _, ctl := range plan.TriggeredControls {
			if strings.Contains(joined, ctl.ID) {
				verifiedCtls = append(verifiedCtls, ctl.ID)
			} else {
				violations = append(violations, IntentViolation{
					Kind:    IntentMissingTriggeredIDInTable,
					Message: fmt.Sprintf("Control Impact Table is missing triggered control '%s' (%s)", ctl.ID, ctl.Title),
				})
			}
		}
	}

	return &IntentValidationReport{
		SourceLabel:           sourceLabel,
		Passed:                len(violations) == 0,
		MermaidBlocksFound:    len(mermaidBlocks),
		PseudocodeFound:       pseudocodeFound,
		VerifiedObligationIDs: verifiedObls,
		VerifiedControlIDs:    verifiedCtls,
		Violations:            violations,
	}
}

type fencedBlock struct {
	lang      string
	content   string
	startLine int
}

func extractFencedBlocks(markdown string) []fencedBlock {
	var blocks []fencedBlock
	var activeFence string
	var activeLang string
	var startLine int
	var buf []string

	for idx, line := range strings.Split(markdown, "\n") {
		trimmed := strings.TrimLeftFunc(line, unicode.IsSpace)
		if activeFence != "" {
			if strings.HasPrefix(trimmed, activeFence) && strings.TrimSpace(trimmed[len(activeFence):]) == "" {
				blocks = append(blocks, fencedBlock{
					lang:      activeLang,
					content:   strings.Join(buf, "\n"),
					startLine: startLine,
				})
				activeFence = ""
				buf = nil
			} else {
				buf = append(buf, line)
			}
		} else if strings.HasPrefix(trimmed, "```") {
			ticks := 0
			for ticks < len(trimmed) && trimmed[ticks] == '`' {
				ticks++
			}
			activeFence = trimmed[:ticks]
			fields := strings.Fields(trimmed[ticks:])
			activeLang = ""
			if len(fields) > 0 {
				activeLang = fields[0]
			}
			startLine = idx + 1
			buf = nil
		}
	}
	return blocks
}

func findPseudocodeBlock(markdown string, blocks []fencedBlock) (string, bool) {
	for _, b := range blocks {
		if strings.EqualFold(b.lang, "pseudocode") || strings.EqualFold(b.lang, "pseudo") {
			return b.content, true
		}
	}

	headingLine := 0
	for idx, line := range strings.Split(markdown, "\n") {
		lower := strings.ToLower(strings.TrimSpace(line))
		if strings.HasPrefix(lower, "#") && (strings.Contains(lower, "pseudocode") || strings.Contains(lower, "logic summary")) {
			headingLine = idx + 1
			break
		}
	}
	if headingLine > 0 {
		for _, b := range blocks {
			if b.startLine > headingLine && !strings.EqualFold(b.lang, "mermaid") {
				return b.content, true
			}
		}
	}
	return "", false
}

type lineEntry struct {
	lineNo int
	text   string
}

type bracketOpen struct {
	ch     rune
	lineNo int
}

func validateMermaidDiagram(src string) error {
	inFrontmatter := false
	firstStmt := ""
	var lines []lineEntry

	for idx, rawLine := range strings.Split(src, "\n") {
		t := strings.TrimSpace(rawLine)
		if idx == 0 && t == "---" {
			inFrontmatter = true
			continue
		}
		if inFrontmatter {
			if t == "---" {
				inFrontmatter = false
			}
			continue
		}
		if t == "" || strings.HasPrefix(t, "%%") {
			continue
		}
		if firstStmt == "" {
			firstStmt = t
		}
		lines = append(lines, lineEntry{lineNo: idx + 1, text: t})
	}

	if firstStmt == "" {
		return fmt.Errorf("diagram is empty")
	}

	headerOK := false
	for _, kw := range supportedMermaidHeaders {
		if firstStmt == kw || (strings.HasPrefix(firstStmt, kw) && unicode.IsSpace(rune(firstStmt[len(kw)]))) {
			headerOK = true
			break
		}
	}
	if !headerOK {
		return fmt.Errorf("unsupported or missing diagram declaration '%s' (expected one of: %s)", firstStmt, strings.Join(supportedMermaidHeaders, ", "))
	}

	if len(lines) < 2 {
		return fmt.Errorf("diagram contains a header but no nodes or transitions")
	}

	var stack []bracketOpen
	hasEdge := false

	for _, item := range lines[1:] {
		for _, tok := range mermaidEdgeTokens {
			if strings.Contains(item.text, tok) {
				hasEdge = true
				break
			}
		}

		inQuotes := false
		prevBackslash := false
		for _, ch := range item.text {
			if ch == '"' && !prevBackslash {
				inQuotes = !inQuotes
			}
			prevBackslash = ch == '\\' && !prevBackslash

			if !inQuotes {
				switch ch {
				case '[', '(', '{':
					stack = append(stack, bracketOpen{ch: ch, lineNo: item.lineNo})
				case ']':
					if len(stack) == 0 || stack[len(stack)-1].ch != '[' {
						return fmt.Errorf("unmatched ']' on line %d", item.lineNo)
					}
					stack = stack[:len(stack)-1]
				case ')':
					if len(stack) == 0 || stack[len(stack)-1].ch != '(' {
						return fmt.Errorf("unmatched ')' on line %d", item.lineNo)
					}
					stack = stack[:len(stack)-1]
				case '}':
					if len(stack) == 0 || stack[len(stack)-1].ch != '{' {
						return fmt.Errorf("unmatched '}' on line %d", item.lineNo)
					}
					stack = stack[:len(stack)-1]
				}
			}
		}
		if inQuotes {
			return fmt.Errorf("unclosed double quote '\"' on line %d", item.lineNo)
		}
	}

	if len(stack) > 0 {
		last := stack[len(stack)-1]
		return fmt.Errorf("unclosed '%c' opened on line %d in Mermaid diagram", last.ch, last.lineNo)
	}
	if !hasEdge {
		return fmt.Errorf("Mermaid diagram must depict at least one data/control-flow edge (e.g., `-->` or `->>`)")
	}
	return nil
}

func escapeTableCell(s string) string {
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "\n", " ")
	return s
}
