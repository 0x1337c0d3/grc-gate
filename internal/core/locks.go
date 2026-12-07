package core

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const TestLocksRelPath = ".grc/test-locks.json"

type LockViolationKind string

const (
	ViolationMissingLockfile             LockViolationKind = "missing_lockfile"
	ViolationMissingLockEntry            LockViolationKind = "missing_lock_entry"
	ViolationMissingTestFile             LockViolationKind = "missing_test_file"
	ViolationHashMismatchWithLockfile    LockViolationKind = "hash_mismatch_with_lockfile"
	ViolationTamperedTestAgainstBase     LockViolationKind = "tampered_test_against_base"
	ViolationDeletedTestAgainstBase      LockViolationKind = "deleted_test_against_base"
	ViolationTamperedLockfileAgainstBase LockViolationKind = "tampered_lockfile_against_base"
)

type LockViolation struct {
	Path     string            `json:"path"`
	Kind     LockViolationKind `json:"kind"`
	Controls []string          `json:"controls"`
	Message  string            `json:"message"`
}

type TestLockVerificationReport struct {
	VerifiedCount  int             `json:"verified_count"`
	Passed         bool            `json:"passed"`
	OverrideUsed   bool            `json:"override_used"`
	OverrideReason string          `json:"override_reason,omitempty"`
	Violations     []LockViolation `json:"violations"`
}

func SHA256Bytes(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func SHA256File(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return SHA256Bytes(data), nil
}

func CollectDeclaredImmutableTests(g *Graph) map[string][]string {
	m := make(map[string]map[string]struct{})
	for _, app := range g.Applications {
		for _, comp := range app.Components {
			for _, t := range comp.Enforcement.ImmutableTests {
				norm := NormalizeRelPath(t)
				if m[norm] == nil {
					m[norm] = make(map[string]struct{})
				}
				for _, cid := range comp.Controls {
					m[norm][cid] = struct{}{}
				}
			}
		}
	}
	out := make(map[string][]string, len(m))
	for path, set := range m {
		out[path] = sortedKeys(set)
	}
	return out
}

func ComputeTestLocks(repoRoot string, g *Graph) (*TestLocksFile, error) {
	declared := CollectDeclaredImmutableTests(g)
	paths := make([]string, 0, len(declared))
	for p := range declared {
		paths = append(paths, p)
	}
	sort.Strings(paths)

	locks := make(map[string]TestLockEntry, len(paths))
	for _, relPath := range paths {
		controls := declared[relPath]
		fullPath := filepath.Join(repoRoot, relPath)
		info, err := os.Stat(fullPath)
		if err != nil || info.IsDir() {
			return nil, fmt.Errorf("immutable test '%s' declared for controls [%s] does not exist on disk", relPath, strings.Join(controls, ", "))
		}
		sum, err := SHA256File(fullPath)
		if err != nil {
			return nil, err
		}
		locks[relPath] = TestLockEntry{
			SHA256:   sum,
			Controls: controls,
		}
	}

	return &TestLocksFile{
		Version:   1,
		Algorithm: "sha256",
		Locks:     locks,
	}, nil
}

func WriteTestLocks(repoRoot string, lf *TestLocksFile) error {
	lockPath := filepath.Join(repoRoot, TestLocksRelPath)
	data, err := json.MarshalIndent(lf, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return os.WriteFile(lockPath, data, 0o644)
}

func ReadTestLocks(repoRoot string) (*TestLocksFile, bool, error) {
	lockPath := filepath.Join(repoRoot, TestLocksRelPath)
	data, err := os.ReadFile(lockPath)
	if os.IsNotExist(err) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	var lf TestLocksFile
	if err := json.Unmarshal(data, &lf); err != nil {
		return nil, false, fmt.Errorf("invalid %s: %w", TestLocksRelPath, err)
	}
	if lf.Locks == nil {
		lf.Locks = make(map[string]TestLockEntry)
	}
	return &lf, true, nil
}

func VerifyTestLocks(repoRoot string, g *Graph, baseRef string, overrideReason string) (*TestLockVerificationReport, error) {
	declared := CollectDeclaredImmutableTests(g)

	var baseLF *TestLocksFile
	if baseRef != "" {
		if baseBytes, ok, err := ReadFileAtRef(repoRoot, baseRef, TestLocksRelPath); err != nil {
			return nil, err
		} else if ok {
			var parsed TestLocksFile
			if err := json.Unmarshal(baseBytes, &parsed); err != nil {
				return nil, fmt.Errorf("invalid %s at %s: %w", TestLocksRelPath, baseRef, err)
			}
			if parsed.Locks == nil {
				parsed.Locks = make(map[string]TestLockEntry)
			}
			baseLF = &parsed
		}
	}

	if len(declared) == 0 && (baseLF == nil || len(baseLF.Locks) == 0) {
		return &TestLockVerificationReport{
			VerifiedCount: 0,
			Passed:        true,
			Violations:    []LockViolation{},
		}, nil
	}

	var violations []LockViolation
	diskLF, exists, err := ReadTestLocks(repoRoot)
	if err != nil {
		return nil, err
	}
	if !exists {
		allCtls := make(map[string]struct{})
		for _, ctls := range declared {
			for _, c := range ctls {
				allCtls[c] = struct{}{}
			}
		}
		if baseLF != nil {
			for _, entry := range baseLF.Locks {
				for _, c := range entry.Controls {
					allCtls[c] = struct{}{}
				}
			}
		}
		violations = append(violations, LockViolation{
			Path:     TestLocksRelPath,
			Kind:     ViolationMissingLockfile,
			Controls: sortedKeys(allCtls),
			Message:  fmt.Sprintf("%s is missing; run `grc-gate lock` to initialize SHA-256 locks", TestLocksRelPath),
		})
		return finishLockReport(0, violations, overrideReason), nil
	}

	// Cross-check lockfile against base branch if available
	if baseLF != nil {
		basePaths := make([]string, 0, len(baseLF.Locks))
		for p := range baseLF.Locks {
			basePaths = append(basePaths, p)
		}
		sort.Strings(basePaths)
		for _, lockedPath := range basePaths {
			baseEntry := baseLF.Locks[lockedPath]
			currEntry, present := diskLF.Locks[lockedPath]
			if !present {
				violations = append(violations, LockViolation{
					Path:     lockedPath,
					Kind:     ViolationTamperedLockfileAgainstBase,
					Controls: baseEntry.Controls,
					Message:  fmt.Sprintf("locked test '%s' was removed from %s relative to base branch", lockedPath, TestLocksRelPath),
				})
			} else if currEntry.SHA256 != baseEntry.SHA256 {
				violations = append(violations, LockViolation{
					Path:     lockedPath,
					Kind:     ViolationTamperedLockfileAgainstBase,
					Controls: baseEntry.Controls,
					Message:  fmt.Sprintf("SHA-256 digest for '%s' in %s changed from %s to %s relative to base branch", lockedPath, TestLocksRelPath, shortHash(baseEntry.SHA256), shortHash(currEntry.SHA256)),
				})
			}
		}
	}

	// Verify the union of currently declared immutable tests and base-locked tests
	// so removing a test from applications/*.yaml cannot silently bypass lock checks.
	allPathsSet := make(map[string][]string, len(declared))
	for p, ctls := range declared {
		allPathsSet[p] = ctls
	}
	if baseLF != nil {
		for p, entry := range baseLF.Locks {
			norm := NormalizeRelPath(p)
			if _, ok := allPathsSet[norm]; !ok {
				allPathsSet[norm] = entry.Controls
			}
		}
	}

	paths := make([]string, 0, len(allPathsSet))
	for p := range allPathsSet {
		paths = append(paths, p)
	}
	sort.Strings(paths)

	verifiedCount := 0
	for _, relPath := range paths {
		controls := allPathsSet[relPath]
		fullPath := filepath.Join(repoRoot, relPath)

		var baseBytes []byte
		var hasBase bool
		if baseRef != "" {
			var berr error
			baseBytes, hasBase, berr = ReadFileAtRef(repoRoot, baseRef, relPath)
			if berr != nil {
				return nil, berr
			}
		}

		info, statErr := os.Stat(fullPath)
		if statErr != nil || info.IsDir() {
			kind := ViolationMissingTestFile
			if hasBase {
				kind = ViolationDeletedTestAgainstBase
			}
			violations = append(violations, LockViolation{
				Path:     relPath,
				Kind:     kind,
				Controls: controls,
				Message:  fmt.Sprintf("immutable test file '%s' is missing on disk", relPath),
			})
			continue
		}

		currentSHA, err := SHA256File(fullPath)
		if err != nil {
			return nil, err
		}

		entry, ok := diskLF.Locks[relPath]
		if !ok {
			violations = append(violations, LockViolation{
				Path:     relPath,
				Kind:     ViolationMissingLockEntry,
				Controls: controls,
				Message:  fmt.Sprintf("immutable test '%s' is not recorded in %s; run `grc-gate lock`", relPath, TestLocksRelPath),
			})
			continue
		}
		if entry.SHA256 != currentSHA {
			violations = append(violations, LockViolation{
				Path:     relPath,
				Kind:     ViolationHashMismatchWithLockfile,
				Controls: controls,
				Message:  fmt.Sprintf("immutable test '%s' failed SHA-256 verification (expected %s, got %s)", relPath, shortHash(entry.SHA256), shortHash(currentSHA)),
			})
			continue
		}

		if hasBase {
			baseSHA := SHA256Bytes(baseBytes)
			if baseSHA != currentSHA {
				violations = append(violations, LockViolation{
					Path:     relPath,
					Kind:     ViolationTamperedTestAgainstBase,
					Controls: controls,
					Message:  fmt.Sprintf("immutable test '%s' differs from base branch (expected %s, got %s)", relPath, shortHash(baseSHA), shortHash(currentSHA)),
				})
				continue
			}
		}

		verifiedCount++
	}

	return finishLockReport(verifiedCount, violations, overrideReason), nil
}

func finishLockReport(verifiedCount int, violations []LockViolation, overrideReason string) *TestLockVerificationReport {
	if len(violations) == 0 {
		return &TestLockVerificationReport{
			VerifiedCount: verifiedCount,
			Passed:        true,
			Violations:    []LockViolation{},
		}
	}

	canOverride := true
	for _, v := range violations {
		if v.Kind != ViolationTamperedLockfileAgainstBase &&
			v.Kind != ViolationTamperedTestAgainstBase &&
			v.Kind != ViolationDeletedTestAgainstBase {
			canOverride = false
			break
		}
	}

	if overrideReason != "" && canOverride {
		return &TestLockVerificationReport{
			VerifiedCount:  verifiedCount,
			Passed:         true,
			OverrideUsed:   true,
			OverrideReason: overrideReason,
			Violations:     violations,
		}
	}

	return &TestLockVerificationReport{
		VerifiedCount:  verifiedCount,
		Passed:         false,
		OverrideUsed:   false,
		OverrideReason: overrideReason,
		Violations:     violations,
	}
}

func shortHash(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return h
}
