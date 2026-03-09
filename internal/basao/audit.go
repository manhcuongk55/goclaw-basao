package basao

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
)

// AuditDecision represents the outcome of an ethical audit.
type AuditDecision string

const (
	AuditPass    AuditDecision = "PASS"
	AuditRewrite AuditDecision = "REWRITE"
	AuditReject  AuditDecision = "REJECT"
)

// AuditResult contains the audit outcome with reasoning.
type AuditResult struct {
	Decision AuditDecision `json:"decision"`
	Reason   string        `json:"reason"`
	Rule     string        `json:"rule"` // which rule triggered
}

// AuditRule defines a single audit check.
type AuditRule struct {
	Name    string
	Check   func(ctx context.Context, env *IntentEnvelope) *AuditResult
}

// PrajnaAuditor implements ethical and compliance auditing for Basao envelopes,
// inspired by budAI's Prajna OS principles: Truth, Compassion, Emptiness, Non-Harm.
type PrajnaAuditor struct {
	rules []AuditRule
}

// NewPrajnaAuditor creates an auditor with default compliance rules.
func NewPrajnaAuditor() *PrajnaAuditor {
	a := &PrajnaAuditor{}
	a.registerDefaultRules()
	return a
}

// AddRule adds a custom audit rule.
func (a *PrajnaAuditor) AddRule(rule AuditRule) {
	a.rules = append(a.rules, rule)
}

// Audit runs all registered rules against an envelope.
// Returns the first non-PASS result, or PASS if all rules pass.
func (a *PrajnaAuditor) Audit(ctx context.Context, env *IntentEnvelope) *AuditResult {
	for _, rule := range a.rules {
		result := rule.Check(ctx, env)
		if result != nil && result.Decision != AuditPass {
			slog.Warn("basao.audit: rule triggered",
				"rule", rule.Name,
				"decision", result.Decision,
				"reason", result.Reason,
				"envelope_id", env.EnvelopeID,
				"source", env.SourceService,
				"domain", env.Intent.Domain,
			)
			return result
		}
	}
	return &AuditResult{Decision: AuditPass, Reason: "all checks passed"}
}

// registerDefaultRules sets up the built-in Prajna audit rules.
func (a *PrajnaAuditor) registerDefaultRules() {
	// Rule 1: Financial sanity check — reject unreasonably large transfers.
	a.rules = append(a.rules, AuditRule{
		Name: "finance.sanity_check",
		Check: func(ctx context.Context, env *IntentEnvelope) *AuditResult {
			if !strings.HasPrefix(env.Intent.Domain, "finance.") {
				return nil
			}
			var payload map[string]json.RawMessage
			if err := json.Unmarshal(env.Intent.Payload, &payload); err != nil {
				return nil
			}
			if amountRaw, ok := payload["amount"]; ok {
				var amount float64
				if err := json.Unmarshal(amountRaw, &amount); err == nil {
					// Reject transfers > 10 billion VND as a safety check.
					if amount > 10_000_000_000 {
						return &AuditResult{
							Decision: AuditReject,
							Reason:   fmt.Sprintf("financial amount %.0f exceeds safety threshold (10B VND)", amount),
							Rule:     "finance.sanity_check",
						}
					}
				}
			}
			return nil
		},
	})

	// Rule 2: Self-transfer detection — flag envelope from and to the same service.
	a.rules = append(a.rules, AuditRule{
		Name: "identity.self_transfer",
		Check: func(ctx context.Context, env *IntentEnvelope) *AuditResult {
			if env.SourceService == env.TargetService {
				return &AuditResult{
					Decision: AuditRewrite,
					Reason:   "source and target service are the same — possible misconfiguration",
					Rule:     "identity.self_transfer",
				}
			}
			return nil
		},
	})

	// Rule 3: Empty payload detection.
	a.rules = append(a.rules, AuditRule{
		Name: "integrity.empty_payload",
		Check: func(ctx context.Context, env *IntentEnvelope) *AuditResult {
			if len(env.Intent.Payload) == 0 || string(env.Intent.Payload) == "null" || string(env.Intent.Payload) == "{}" {
				return &AuditResult{
					Decision: AuditReject,
					Reason:   "intent envelope has empty payload",
					Rule:     "integrity.empty_payload",
				}
			}
			return nil
		},
	})

	// Rule 4: Unsigned envelope warning.
	a.rules = append(a.rules, AuditRule{
		Name: "security.unsigned_envelope",
		Check: func(ctx context.Context, env *IntentEnvelope) *AuditResult {
			if env.Signature.Value == "" {
				return &AuditResult{
					Decision: AuditRewrite,
					Reason:   "envelope is unsigned — consider requiring signatures for production",
					Rule:     "security.unsigned_envelope",
				}
			}
			return nil
		},
	})
}
