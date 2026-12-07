package core

import "fmt"

type RiskTier string

const (
	RiskLow  RiskTier = "low"
	RiskHigh RiskTier = "high"
)

func (r RiskTier) Max(other RiskTier) RiskTier {
	if r == RiskHigh || other == RiskHigh {
		return RiskHigh
	}
	return RiskLow
}

func (r RiskTier) Normalize() RiskTier {
	if r == RiskHigh {
		return RiskHigh
	}
	return RiskLow
}

func ParseRiskTier(raw RiskTier, allowEmpty bool) (RiskTier, error) {
	if raw == "" {
		if allowEmpty {
			return "", nil
		}
		return "", fmt.Errorf("risk tier cannot be empty (expected 'low' or 'high')")
	}
	switch raw {
	case RiskLow, RiskHigh:
		return raw, nil
	default:
		return "", fmt.Errorf("invalid risk tier %q (expected 'low' or 'high')", raw)
	}
}

func ParseKillswitchState(raw KillswitchState) (KillswitchState, error) {
	if raw == "" {
		return KillswitchActive, nil
	}
	switch raw {
	case KillswitchActive, KillswitchTripped:
		return raw, nil
	default:
		return "", fmt.Errorf("invalid killswitch state %q (expected 'active' or 'tripped')", raw)
	}
}

type RoutingDecision string

const (
	RoutingAgentMerge RoutingDecision = "agent_merge"
	RoutingHumanGate  RoutingDecision = "human_gate"
)

func RoutingFromRisk(tier RiskTier) RoutingDecision {
	if tier == RiskHigh {
		return RoutingHumanGate
	}
	return RoutingAgentMerge
}

type KillswitchState string

const (
	KillswitchActive  KillswitchState = "active"
	KillswitchTripped KillswitchState = "tripped"
)

type KillswitchConfig struct {
	MaxConsecutiveAgentRejections int             `yaml:"max_consecutive_agent_rejections" json:"max_consecutive_agent_rejections"`
	HaltAutoMergeOnDrift          bool            `yaml:"halt_auto_merge_on_drift" json:"halt_auto_merge_on_drift"`
	State                         KillswitchState `yaml:"state" json:"state"`
}

type VisionConfig struct {
	Version         int              `yaml:"version" json:"version"`
	ProductIntent   string           `yaml:"product_intent" json:"product_intent"`
	DefaultRiskTier RiskTier         `yaml:"default_risk_tier" json:"default_risk_tier"`
	Invariants      []string         `yaml:"invariants" json:"invariants"`
	Killswitch      KillswitchConfig `yaml:"killswitch" json:"killswitch"`
}

func DefaultVisionConfig() VisionConfig {
	return VisionConfig{
		Version:         1,
		DefaultRiskTier: RiskLow,
		Invariants:      []string{},
		Killswitch: KillswitchConfig{
			MaxConsecutiveAgentRejections: 3,
			HaltAutoMergeOnDrift:          true,
			State:                         KillswitchActive,
		},
	}
}

type Obligation struct {
	ID        string   `yaml:"id" json:"id"`
	Authority string   `yaml:"authority" json:"authority"`
	Summary   string   `yaml:"summary" json:"summary"`
	RiskTier  RiskTier `yaml:"risk_tier" json:"risk_tier"`
	Controls  []string `yaml:"controls" json:"controls"`
}

type ObligationsFile struct {
	Version     int          `yaml:"version" json:"version"`
	Obligations []Obligation `yaml:"obligations" json:"obligations"`
}

type Control struct {
	ID              string   `yaml:"id" json:"id"`
	Title           string   `yaml:"title" json:"title"`
	Objective       string   `yaml:"objective" json:"objective"`
	DefaultRiskTier RiskTier `yaml:"default_risk_tier" json:"default_risk_tier"`
	ReviewPass      string   `yaml:"review_pass,omitempty" json:"review_pass,omitempty"`
}

type ControlsFile struct {
	Version   int       `yaml:"version" json:"version"`
	Framework string    `yaml:"framework" json:"framework"`
	Controls  []Control `yaml:"controls" json:"controls"`
}

type ComponentEnforcement struct {
	RiskOverride   RiskTier `yaml:"risk_override,omitempty" json:"risk_override,omitempty"`
	ImmutableTests []string `yaml:"immutable_tests,omitempty" json:"immutable_tests"`
	Scanners       []string `yaml:"scanners,omitempty" json:"scanners"`
}

type ApplicationComponent struct {
	ID          string               `yaml:"id" json:"id"`
	Description string               `yaml:"description" json:"description"`
	Paths       []string             `yaml:"paths" json:"paths"`
	Controls    []string             `yaml:"controls" json:"controls"`
	Enforcement ComponentEnforcement `yaml:"enforcement,omitempty" json:"enforcement"`
}

type ApplicationSpec struct {
	ID         string                 `yaml:"id" json:"id"`
	Name       string                 `yaml:"name" json:"name"`
	Components []ApplicationComponent `yaml:"components" json:"components"`
}

type ApplicationFile struct {
	Version     int             `yaml:"version" json:"version"`
	Application ApplicationSpec `yaml:"application" json:"application"`
}

type TestLockEntry struct {
	SHA256   string   `json:"sha256"`
	Controls []string `json:"controls"`
}

type TestLocksFile struct {
	Version   int                      `json:"version"`
	Algorithm string                   `json:"algorithm"`
	Locks     map[string]TestLockEntry `json:"locks"`
}
