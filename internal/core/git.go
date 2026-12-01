package core

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strings"
)

type DiffScope struct {
	Staged bool
	Base   string
}

func NormalizeRelPath(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.ReplaceAll(s, "\\", "/")
	for strings.HasPrefix(s, "./") {
		s = strings.TrimPrefix(s, "./")
	}
	return s
}

func ResolveBaseRef(repoRoot string, explicitBase string) string {
	if explicitBase != "" {
		if GitRefExists(repoRoot, explicitBase) {
			return explicitBase
		}
		originRef := "origin/" + explicitBase
		if GitRefExists(repoRoot, originRef) {
			return originRef
		}
	}

	if ghBase := strings.TrimSpace(os.Getenv("GITHUB_BASE_REF")); ghBase != "" {
		originRef := "origin/" + ghBase
		if GitRefExists(repoRoot, originRef) {
			return originRef
		}
		if GitRefExists(repoRoot, ghBase) {
			return ghBase
		}
	}

	for _, candidate := range []string{"origin/main", "main", "HEAD"} {
		if GitRefExists(repoRoot, candidate) {
			return candidate
		}
	}
	return ""
}

func GitRefExists(repoRoot, gitRef string) bool {
	if gitRef == "" {
		return false
	}
	cmd := exec.Command("git", "-C", repoRoot, "rev-parse", "--verify", "--quiet", gitRef+"^{commit}")
	return cmd.Run() == nil
}

func CollectChangedFiles(repoRoot string, scope DiffScope) ([]string, error) {
	set := make(map[string]struct{})

	if scope.Staged {
		out, err := runGit(repoRoot, "diff", "--cached", "--name-only")
		if err != nil {
			return nil, err
		}
		addLines(set, out)
	} else {
		if resolved := ResolveBaseRef(repoRoot, scope.Base); resolved != "" {
			out, err := runGit(repoRoot, "diff", "--name-only", resolved)
			if err != nil {
				return nil, err
			}
			addLines(set, out)
		} else if out, err := runGit(repoRoot, "diff", "--cached", "--name-only"); err == nil {
			addLines(set, out)
		}

		untracked, err := runGit(repoRoot, "ls-files", "--others", "--exclude-standard")
		if err != nil {
			return nil, err
		}
		addLines(set, untracked)
	}

	paths := make([]string, 0, len(set))
	for p := range set {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	return paths, nil
}

func ReadFileAtRef(repoRoot, gitRef, relPath string) ([]byte, bool, error) {
	if !GitRefExists(repoRoot, gitRef) {
		return nil, false, nil
	}
	spec := fmt.Sprintf("%s:%s", gitRef, NormalizeRelPath(relPath))
	cmd := exec.Command("git", "-C", repoRoot, "show", spec)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, false, nil
	}
	return stdout.Bytes(), true, nil
}

func addLines(set map[string]struct{}, text string) {
	for _, line := range strings.Split(text, "\n") {
		norm := NormalizeRelPath(line)
		if norm != "" {
			set[norm] = struct{}{}
		}
	}
}

func runGit(repoRoot string, args ...string) (string, error) {
	fullArgs := append([]string{"-C", repoRoot}, args...)
	cmd := exec.Command("git", fullArgs...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("git %s failed: %s", strings.Join(args, " "), strings.TrimSpace(stderr.String()))
	}
	return stdout.String(), nil
}
