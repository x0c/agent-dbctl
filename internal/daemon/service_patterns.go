package daemon

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/x0c/agent-dbctl/internal/classify"
	"github.com/x0c/agent-dbctl/internal/driver"
	"github.com/x0c/agent-dbctl/internal/policy"
	"github.com/x0c/agent-dbctl/internal/rbac"
	"github.com/x0c/agent-dbctl/internal/types"
)

// TestRiskPattern evaluates a query offline against active target/engine policy and optional draft pattern rule.
func (s *Service) TestRiskPattern(ctx context.Context, req types.PatternTestRequest) (types.PatternTestResult, error) {
	if strings.TrimSpace(req.Query) == "" {
		return types.PatternTestResult{}, fmt.Errorf("query is required")
	}
	if req.DraftRule != nil {
		draft := *req.DraftRule
		if draft.ScopeType == "" {
			draft.ScopeType = "global"
			draft.ScopeID = "global"
		}
		if err := policy.ValidateRiskPatternRule(draft); err != nil {
			return types.PatternTestResult{}, fmt.Errorf("invalid draft_rule: %w", err)
		}
	}

	var tgt types.Target
	var eff types.EffectivePolicy
	engine := strings.TrimSpace(req.Engine)
	classifyEngine := engine
	if strings.TrimSpace(req.TargetID) != "" {
		detail, err := s.ResolveTarget(ctx, req.TargetID, "")
		if err != nil {
			return types.PatternTestResult{}, err
		}
		if s.IsServerMode() {
			if authErr := rbac.Authorize(rbac.PrincipalFromContext(ctx), rbac.ActionCatalogRead, scopeForTarget(detail)); authErr != nil {
				return types.PatternTestResult{}, authErr
			}
		}
		tgt = detail.Target
		eff = detail.EffectivePolicy
		if detail.Instance != nil {
			engine = detail.Instance.Engine
			classifyEngine = effectiveClassifyEngine(engine, detail.Instance.Capabilities)
		}
	} else {
		if s.IsServerMode() {
			if authErr := rbac.Authorize(rbac.PrincipalFromContext(ctx), rbac.ActionCatalogRead, rbac.ResourceScope{}); authErr != nil {
				return types.PatternTestResult{}, authErr
			}
		}
		if engine == "" {
			engine = "postgres"
		}
		classifyEngine = engine
		tier := req.SafetyTier
		if tier == "" {
			tier = types.SafetyTierGuarded
		}
		globalCfg, err := s.store.GetGlobalSecurityConfig(ctx)
		if err != nil {
			globalCfg = types.GlobalSecurityConfig{
				ExecTimeoutSec:           15,
				ApprovalTimeoutSec:       600,
				MaxRows:                  200,
				MaxBytes:                 262144,
				ExplainMaxRows:           100000,
				DefaultApprovalProvider:  "local-web",
				RequireReasonForApproval: true,
			}
		}
		env := &types.Environment{Code: string(tier), SafetyTier: tier}
		tgt = types.Target{Ref: "sandbox/test", EnvironmentCode: env.Code, Status: types.TargetActive}
		eff = policy.ResolveEffectivePolicy(globalCfg, env, nil, tgt, nil)
		allRules, err := s.store.ListRiskPatternRules(ctx)
		if err == nil {
			eff.PatternRules = policy.ResolveEffectivePatternRules(env, nil, tgt, engine, classify.EngineFamily(engine), allRules)
		}
	}

	var cls types.Classification
	if drv, ok := s.drivers.Get(engine); ok {
		var err error
		cls, err = driver.ClassifyWithEngine(ctx, drv, classifyEngine, req.Query)
		if err != nil {
			cls = classify.Classify(classifyEngine, req.Query)
		}
	} else {
		cls = classify.Classify(classifyEngine, req.Query)
	}

	var draftMatched *types.MatchedRule
	if req.DraftRule != nil {
		draft := *req.DraftRule
		if draft.ID == "" {
			draft.ID = "pat_draft"
		}
		draft.Enabled = true
		dm, _ := policy.MatchPatternRules([]types.RiskPatternRule{draft}, cls, req.SimulatedPreflight, req.Query)
		if len(dm) > 0 {
			dmCopy := dm[0]
			draftMatched = &dmCopy
		}
		eff.PatternRules = append([]types.RiskPatternRule{draft}, eff.PatternRules...)
	}

	eval := policy.EvaluateQuery(tgt, eff, cls, req.SimulatedPreflight, req.Query)
	_, qctx := policy.MatchPatternRules(nil, cls, req.SimulatedPreflight, req.Query)
	return types.PatternTestResult{
		Classification:  cls,
		Evaluation:      eval,
		MatchedRules:    eval.MatchedRules,
		DraftMatched:    draftMatched,
		NormalizedQuery: qctx.NormalizedNoLit,
		Extracted: types.PatternTestExtracted{
			Functions:      qctx.Functions,
			Tables:         qctx.Tables,
			Pragmas:        qctx.Pragmas,
			MongoOperators: qctx.MongoOperators,
		},
	}, nil
}

// WriteJSON helper ensures compact consistent serialization.
func WriteJSON(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}

func (s *Service) effectiveActor(ctx context.Context, reqActor string) string {
	p := rbac.PrincipalFromContext(ctx)
	if s.IsServerMode() {
		return p.Subject
	}
	if strings.TrimSpace(reqActor) != "" {
		return strings.TrimSpace(reqActor)
	}
	if p.Kind != types.PrincipalLocalOwner && p.Subject != "" {
		return p.Subject
	}
	return "agent-cli"
}

func scopeForTarget(d types.TargetDetail) rbac.ResourceScope {
	sysSlug := ""
	if d.OwnerSystem != nil {
		sysSlug = d.OwnerSystem.Slug
	}
	return rbac.ResourceScope{
		SystemID:        d.Target.OwnerSystemID,
		SystemSlug:      sysSlug,
		LinkedSystemIDs: d.Target.LinkedSystemIDs,
		EnvironmentCode: d.Target.EnvironmentCode,
	}
}

func minPositive(req, ceiling int) int {
	if req <= 0 || req > ceiling {
		return ceiling
	}
	return req
}

func minPositiveInt64(req, ceiling int64) int64 {
	if req <= 0 || req > ceiling {
		return ceiling
	}
	return req
}
