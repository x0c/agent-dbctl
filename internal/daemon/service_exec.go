package daemon

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/x0c/agent-dbctl/internal/audit"
	"github.com/x0c/agent-dbctl/internal/classify"
	"github.com/x0c/agent-dbctl/internal/driver"
	"github.com/x0c/agent-dbctl/internal/policy"
	"github.com/x0c/agent-dbctl/internal/rbac"
	"github.com/x0c/agent-dbctl/internal/types"
)

// Execute runs the full dry-run / preflight / policy / approval / driver execution pipeline.
func (s *Service) Execute(ctx context.Context, req types.ExecRequest) (types.ExecResponse, error) {
	p := rbac.PrincipalFromContext(ctx)
	detail, err := s.ResolveTarget(ctx, req.TargetRefOrAlias, req.WorkspaceCWD, req.WorkspaceGitRemotes...)
	if err != nil {
		return types.ExecResponse{}, err
	}
	scope := scopeForTarget(detail)
	if s.IsServerMode() {
		if authErr := rbac.Authorize(p, rbac.ActionDBExecute, scope); authErr != nil {
			return types.ExecResponse{}, &TargetLookupError{
				Code:    types.ErrCodeForbidden,
				Message: authErr.Error(),
			}
		}
	}
	if detail.Instance == nil {
		return types.ExecResponse{}, fmt.Errorf("target %q has no bound instance", detail.Target.Ref)
	}
	engine := detail.Instance.Engine
	classifyEngine := effectiveClassifyEngine(engine, detail.Instance.Capabilities)
	drv, ok := s.drivers.Get(engine)
	if !ok {
		return types.ExecResponse{}, fmt.Errorf("driver %q not registered", engine)
	}

	cls, err := driver.ClassifyWithEngine(ctx, drv, classifyEngine, req.Query)
	if err != nil {
		cls = classify.Classify(classifyEngine, req.Query)
	}
	eff := detail.EffectivePolicy
	if s.IsServerMode() && rbac.ShouldForceReadOnly(p, scope) {
		eff.RequireApprovalOnWrite = true
		eff.RequireApprovalOnDDL = true
		eff.RequireApprovalOnAdmin = true
		eff.RequireApprovalOnUnknown = true
	}

	// 1. Offline Dry-Run: strictly zero DB dial, zero approval, zero business mutation.
	if req.DryRun {
		eval := policy.EvaluateQuery(detail.Target, eff, cls, nil, req.Query)
		return buildExecResponseSkeleton(detail, cls, nil, eval, types.OpPending), nil
	}

	// 2. Remote Read-Only Preflight (non-mutating EXPLAIN, zero approval popup).
	var pf *types.PreflightReport
	var preflightConn driver.Conn
	var preflightOpenErr error
	closePreflightConn := func() {
		if preflightConn != nil {
			_ = preflightConn.Close()
			preflightConn = nil
		}
	}
	defer closePreflightConn()

	canPreflightWrite := !cls.IsReadOnly && cls.RiskLevel == types.RiskWrite && driver.CanPreflightSQL(cls) &&
		(!eff.ProdReadOnlyFreeze || eff.SafetyTier != types.SafetyTierStrict)
	needAutoPreflight := (cls.IsReadOnly && ((eff.SafetyTier != types.SafetyTierYOLO && (cls.RiskLevel == types.RiskSafeRead || policy.IsScanOnlyHighCostRead(cls))) || policy.HasPreflightPatternRule(eff.PatternRules))) ||
		(canPreflightWrite && eff.SafetyTier != types.SafetyTierYOLO && eff.RequireApprovalOnWrite)
	if req.Preflight || needAutoPreflight {
		pfCtx, cancel := context.WithTimeout(ctx, time.Duration(minPositive(req.TimeoutSec, eff.ExecTimeoutSec))*time.Second)
		pfCredMode := types.AccessReadOnly
		pfPreferReplica := true
		pfBypassPool := false
		// Non-mutating EXPLAIN on DML (INSERT/UPDATE/DELETE/MERGE) still checks table write privileges
		// on PostgreSQL/MySQL/Oracle. Authenticate with RWCredential on primary while enforcing an
		// engine-level read-only session (default_transaction_read_only=on / READ ONLY) and bypassing the pool.
		if !cls.IsReadOnly && detail.RWCredential != nil && !(s.IsServerMode() && rbac.ShouldForceReadOnly(p, scope)) {
			pfCredMode = types.AccessReadWrite
			pfPreferReplica = false
			pfBypassPool = true
		}
		conn, openErr := s.openDriverConnOpts(pfCtx, detail, pfCredMode, true, pfPreferReplica, pfBypassPool)
		if openErr == nil {
			pf, _ = driver.ExecuteWithCancelGuard(pfCtx, conn, func(cctx context.Context) (*types.PreflightReport, error) {
				return conn.Preflight(cctx, req.Query, driver.PreflightOpts{})
			})
			if req.Preflight || !cls.IsReadOnly {
				_ = conn.Close()
			} else {
				preflightConn = conn
			}
		} else if req.Preflight {
			s.metrics.RecordPreflight(detail.Target.Ref, detail.Target.EnvironmentCode, engine, "error")
			s.logWarn("preflight connection failed", "target", detail.Target.Ref, "env", detail.Target.EnvironmentCode, "engine", engine, "error", openErr.Error())
			cancel()
			return types.ExecResponse{}, openErr
		} else if cls.IsReadOnly {
			preflightOpenErr = openErr
		}
		outcome, errDetail := classifyPreflightOutcome(pf, openErr)
		s.metrics.RecordPreflight(detail.Target.Ref, detail.Target.EnvironmentCode, engine, outcome)
		if outcome == "error" {
			s.logWarn("preflight explain failed", "target", detail.Target.Ref, "env", detail.Target.EnvironmentCode, "engine", engine, "risk", string(cls.RiskLevel), "detail", errDetail)
		}
		cancel()
	}

	eval := policy.EvaluateQuery(detail.Target, eff, cls, pf, req.Query)
	if s.IsServerMode() && rbac.ShouldForceReadOnly(p, scope) && !cls.IsReadOnly {
		eval.Decision = types.DecisionDeny
		eval.DenyCode = types.ErrCodeForbidden
		eval.DenyMessage = "Current token/role is restricted to read-only operations."
		eval.CredentialMode = types.AccessReadOnly
	}
	if req.Preflight {
		return buildExecResponseSkeleton(detail, cls, pf, eval, types.OpPending), nil
	}
	if eval.Decision != types.DecisionAllow {
		closePreflightConn()
	}

	globalCfg, cfgErr := s.store.GetGlobalSecurityConfig(ctx)
	requireReason := true
	if cfgErr == nil {
		requireReason = globalCfg.RequireReasonForApproval
	}
	if ((eval.Decision == types.DecisionRequireApproval && requireReason) || eval.RequireReason) && strings.TrimSpace(req.Reason) == "" {
		resp := buildExecResponseSkeleton(detail, cls, pf, eval, types.OpDenied)
		resp.ErrorCode = types.ErrCodeReasonRequired
		if eval.RequireReason && eval.Decision == types.DecisionAllow {
			resp.ErrorMessage = "A business reason (--reason) is required for scan-read queries on this target (scan_read_mode=reason_only)."
		} else {
			resp.ErrorMessage = "A business reason (--reason) is required when requesting human approval."
		}
		return resp, nil
	}
	redacted := req.Query
	if globalCfg.RedactAuditLiterals {
		redacted = audit.RedactQuery(req.Query)
	}
	actor := s.effectiveActor(ctx, req.Actor)
	ownerUID := p.ID
	if p.OwnerUserID != "" {
		ownerUID = p.OwnerUserID
	}

	sysID, sysSlug := detail.Target.OwnerSystemID, ""
	if detail.OwnerSystem != nil {
		sysSlug = detail.OwnerSystem.Slug
	}

	op := types.Operation{
		TargetID:          detail.Target.ID,
		TargetRef:         detail.Target.Ref,
		SystemID:          sysID,
		SystemSlug:        sysSlug,
		EnvironmentCode:   detail.Target.EnvironmentCode,
		Engine:            engine,
		Actor:             actor,
		PrincipalID:       p.ID,
		PrincipalKind:     p.Kind,
		OwnerUserID:       ownerUID,
		OwnerNodeID:       s.nodeID,
		LeaseExpiresAtUTC: time.Now().UTC().Add(45 * time.Second).Format(time.RFC3339Nano),
		Reason:            req.Reason,
		WorkspaceCWD:      req.WorkspaceCWD,
		QueryText:         req.Query,
		QueryRedacted:     redacted,
		RiskLevel:         cls.RiskLevel,
		Decision:          eval.Decision,
		TriggerReasons:    eval.TriggerReasons,
		MatchedRules:      eval.MatchedRules,
		Classification:    cls,
		Preflight:         pf,
		Status:            types.OpPending,
		CredentialMode:    eval.CredentialMode,
	}
	op, err = s.store.CreateOperation(ctx, op)
	if err != nil {
		return types.ExecResponse{}, err
	}

	// Hard deny branch.
	if eval.Decision == types.DecisionDeny {
		op.Status = types.OpDenied
		op.ErrorCode = eval.DenyCode
		op.ErrorMessage = eval.DenyMessage
		op.CompletedAtUTC = time.Now().UTC().Format(time.RFC3339Nano)
		op, _ = s.store.UpdateOperation(ctx, actor, "operation.denied", op)
		s.metrics.RecordOperation(op.TargetRef, op.EnvironmentCode, op.Engine, op.RiskLevel, op.Status, op.ErrorCode)
		s.broadcast(Event{Type: "operation_updated", Data: op})
		resp := s.responseFromOperation(op, eval)
		return resp, nil
	}

	// Approval branch.
	if eval.Decision == types.DecisionRequireApproval {
		waitCh := s.registerOpWaiter(op.ID)
		providerName := eval.EffectivePolicy.ApprovalProvider
		if providerName == "" {
			providerName = eff.ApprovalProvider
		}
		app, appURL, subErr := s.approvals.Submit(ctx, providerName, op, detail, eff.ApprovalTimeoutSec)
		if subErr != nil {
			s.clearOpWaiter(op.ID)
			op.Status = types.OpFailed
			op.ErrorCode = types.ErrCodeInternalError
			op.ErrorMessage = "failed to submit approval: " + subErr.Error()
			op.CompletedAtUTC = time.Now().UTC().Format(time.RFC3339Nano)
			op, _ = s.store.UpdateOperation(ctx, actor, "operation.failed", op)
			s.metrics.RecordOperation(op.TargetRef, op.EnvironmentCode, op.Engine, op.RiskLevel, op.Status, op.ErrorCode)
			s.logError("approval submission failed", "operation_id", op.ID, "target", op.TargetRef, "env", op.EnvironmentCode, "provider", providerName, "error", subErr.Error())
			return s.responseFromOperation(op, eval), nil
		}
		s.metrics.RecordApproval(op.TargetRef, op.EnvironmentCode, "created")
		s.logInfo("approval requested", "approval_id", app.ID, "operation_id", op.ID, "target", op.TargetRef, "env", op.EnvironmentCode, "risk", string(op.RiskLevel), "expires_at", app.ExpiresAtUTC)
		op.Status = types.OpWaitingApproval
		op.ApprovalID = app.ID
		op, _ = s.store.UpdateOperation(ctx, actor, "operation.waiting_approval", op)
		s.broadcast(Event{Type: "operation_updated", Data: op})

		// Spawn waiter to react when approval expires/resolves asynchronously.
		if !s.goBackground(func(context.Context) {
			s.driveApprovalLifecycle(op, detail, eval, app.ID, req.MaxRows, req.MaxBytes, req.TimeoutSec)
		}) {
			_, _ = s.approvals.Cancel(ctx, app.ID, "system")
			s.clearOpWaiter(op.ID)
			op.Status = types.OpCancelled
			op.ErrorCode = types.ErrCodeDaemonUnavailable
			op.ErrorMessage = "daemon is shutting down"
			op.CompletedAtUTC = time.Now().UTC().Format(time.RFC3339Nano)
			op, _ = s.store.UpdateOperation(ctx, actor, "operation.cancelled", op)
			return s.responseFromOperation(op, eval), nil
		}

		if !req.Wait {
			resp := s.responseFromOperation(op, eval)
			resp.ApprovalURL = appURL
			resp.ApprovalExpires = app.ExpiresAtUTC
			resp.ErrorCode = types.ErrCodeWaitingApproval
			resp.ErrorMessage = fmt.Sprintf("Execution requires human approval (%s).", strings.Join(eval.TriggerReasons, ", "))
			if len(eval.MatchedRules) > 0 {
				top := eval.MatchedRules[0]
				if top.ConfirmTitle != "" {
					resp.ErrorMessage = fmt.Sprintf("High-risk pattern matched [%s]: %s", top.ConfirmTitle, top.ConfirmMessage)
				}
			}
			return resp, nil
		}

		// Block synchronously until approval resolves + query finishes (or caller ctx cancels).
		select {
		case resp := <-waitCh:
			resp.ApprovalURL = appURL
			resp.ApprovalExpires = app.ExpiresAtUTC
			return resp, nil
		case <-ctx.Done():
			return types.ExecResponse{}, ctx.Err()
		}
	}

	// Direct allow (dev YOLO or prod safe read).
	reusedConn := preflightConn
	preflightConn = nil
	resp := s.runExecutionWithConn(ctx, op, detail, eval, req.MaxRows, req.MaxBytes, req.TimeoutSec, reusedConn, preflightOpenErr)
	return resp, nil
}

func (s *Service) driveApprovalLifecycle(op types.Operation, detail types.TargetDetail, eval types.PolicyEvaluation, approvalID string, reqMaxRows int, reqMaxBytes int64, reqTimeout int) {
	app, err := s.approvals.Wait(s.rootCtx, approvalID)
	if err != nil {
		// Daemon shutting down.
		s.notifyOpWaiter(op.ID, s.responseFromOperation(op, eval))
		return
	}
	switch app.Status {
	case types.ApprovalApproved:
		s.metrics.RecordApproval(op.TargetRef, op.EnvironmentCode, "approved")
		s.logInfo("approval approved", "approval_id", approvalID, "operation_id", op.ID, "target", op.TargetRef, "reviewer", app.Reviewer)
		if s.IsServerMode() {
			claimed, claimErr := s.store.TryClaimWaitingOperation(s.rootCtx, op.ID, s.nodeID, 45*time.Second)
			if claimErr != nil || !claimed {
				return
			}
		}
		resp := s.runExecution(s.rootCtx, op, detail, eval, reqMaxRows, reqMaxBytes, reqTimeout)
		resp.Reviewer = app.Reviewer
		resp.ReviewerNote = app.ReviewerNote
		s.notifyOpWaiter(op.ID, resp)
	case types.ApprovalRejected:
		s.metrics.RecordApproval(op.TargetRef, op.EnvironmentCode, "rejected")
		op.Status = types.OpRejected
		op.ErrorCode = types.ErrCodeApprovalRejected
		op.ErrorMessage = "Execution was rejected by human reviewer."
		op.Retryable = false
		op.CompletedAtUTC = time.Now().UTC().Format(time.RFC3339Nano)
		op, _ = s.store.UpdateOperation(s.rootCtx, app.Reviewer, "operation.rejected", op)
		s.metrics.RecordOperation(op.TargetRef, op.EnvironmentCode, op.Engine, op.RiskLevel, op.Status, op.ErrorCode)
		s.logInfo("approval rejected", "approval_id", approvalID, "operation_id", op.ID, "target", op.TargetRef, "reviewer", app.Reviewer)
		s.broadcast(Event{Type: "operation_updated", Data: op})
		resp := s.responseFromOperation(op, eval)
		resp.Reviewer = app.Reviewer
		resp.ReviewerNote = app.ReviewerNote
		s.notifyOpWaiter(op.ID, resp)
	case types.ApprovalExpired:
		s.metrics.RecordApproval(op.TargetRef, op.EnvironmentCode, "expired")
		op.Status = types.OpExpired
		op.ErrorCode = types.ErrCodeApprovalTimeout
		op.ErrorMessage = "Approval timed out before a human responded."
		op.Retryable = true
		op.CompletedAtUTC = time.Now().UTC().Format(time.RFC3339Nano)
		op, _ = s.store.UpdateOperation(s.rootCtx, "system", "operation.expired", op)
		s.metrics.RecordOperation(op.TargetRef, op.EnvironmentCode, op.Engine, op.RiskLevel, op.Status, op.ErrorCode)
		s.logWarn("approval expired", "approval_id", approvalID, "operation_id", op.ID, "target", op.TargetRef, "env", op.EnvironmentCode)
		s.broadcast(Event{Type: "operation_updated", Data: op})
		s.notifyOpWaiter(op.ID, s.responseFromOperation(op, eval))
	case types.ApprovalCancelled:
		s.metrics.RecordApproval(op.TargetRef, op.EnvironmentCode, "cancelled")
		op.Status = types.OpCancelled
		op.ErrorCode = types.ErrCodePolicyDenied
		op.ErrorMessage = "Operation was cancelled."
		op.CompletedAtUTC = time.Now().UTC().Format(time.RFC3339Nano)
		op, _ = s.store.UpdateOperation(s.rootCtx, app.Reviewer, "operation.cancelled", op)
		s.metrics.RecordOperation(op.TargetRef, op.EnvironmentCode, op.Engine, op.RiskLevel, op.Status, op.ErrorCode)
		s.broadcast(Event{Type: "operation_updated", Data: op})
		s.notifyOpWaiter(op.ID, s.responseFromOperation(op, eval))
	}
}

func (s *Service) runExecution(parentCtx context.Context, op types.Operation, detail types.TargetDetail, eval types.PolicyEvaluation, reqMaxRows int, reqMaxBytes int64, reqTimeout int) types.ExecResponse {
	return s.runExecutionWithConn(parentCtx, op, detail, eval, reqMaxRows, reqMaxBytes, reqTimeout, nil, nil)
}

func (s *Service) runExecutionWithConn(parentCtx context.Context, op types.Operation, detail types.TargetDetail, eval types.PolicyEvaluation, reqMaxRows int, reqMaxBytes int64, reqTimeout int, conn driver.Conn, preErr error) types.ExecResponse {
	eff := eval.EffectivePolicy
	timeoutSec := minPositive(reqTimeout, eff.ExecTimeoutSec)
	maxRows := minPositive(reqMaxRows, eff.MaxRows)
	maxBytes := minPositiveInt64(reqMaxBytes, eff.MaxBytes)

	op.Status = types.OpRunning
	op.OwnerNodeID = s.nodeID
	op.LeaseExpiresAtUTC = time.Now().UTC().Add(45 * time.Second).Format(time.RFC3339Nano)
	op, _ = s.store.UpdateOperation(parentCtx, op.Actor, "operation.running", op)
	s.broadcast(Event{Type: "operation_updated", Data: op})

	execCtx, cancel := context.WithTimeout(parentCtx, time.Duration(timeoutSec)*time.Second)
	s.setOpCancel(op.ID, cancel)
	stopLease := make(chan struct{})
	if s.IsServerMode() {
		s.goBackground(func(context.Context) {
			ticker := time.NewTicker(10 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-stopLease:
					return
				case <-execCtx.Done():
					return
				case <-ticker.C:
					if cancelReq, _ := s.store.RenewOperationLease(execCtx, op.ID, s.nodeID, 45*time.Second); cancelReq {
						cancel()
						return
					}
				}
			}
		})
	}
	defer func() {
		close(stopLease)
		cancel()
		s.clearOpCancel(op.ID)
	}()

	err := preErr
	if conn == nil && err == nil {
		conn, err = s.openDriverConn(execCtx, detail, eval.CredentialMode, eval.PreferReplica)
	}
	if err != nil {
		op.Status = types.OpFailed
		op.ErrorCode = types.ErrCodeDriverError
		op.ErrorMessage = err.Error()
		op.Retryable = op.Classification.IsReadOnly
		op.CompletedAtUTC = time.Now().UTC().Format(time.RFC3339Nano)
		op, _ = s.store.UpdateOperation(context.Background(), op.Actor, "operation.failed", op)
		s.metrics.RecordOperation(op.TargetRef, op.EnvironmentCode, op.Engine, op.RiskLevel, op.Status, op.ErrorCode)
		s.logWarn("operation connection failed", "operation_id", op.ID, "target", op.TargetRef, "env", op.EnvironmentCode, "engine", op.Engine, "error", err.Error())
		s.broadcast(Event{Type: "operation_updated", Data: op})
		return s.responseFromOperation(op, eval)
	}
	defer func() { _ = conn.Close() }()

	res, err := driver.ExecuteWithCancelGuard(execCtx, conn, func(cctx context.Context) (*types.ExecResult, error) {
		return conn.Execute(cctx, op.QueryText, driver.ExecOpts{
			MaxRows:  maxRows,
			MaxBytes: maxBytes,
		})
	})

	op.CompletedAtUTC = time.Now().UTC().Format(time.RFC3339Nano)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(execCtx.Err(), context.DeadlineExceeded) {
			op.Status = types.OpTimedOut
			op.ErrorCode = types.ErrCodeQueryTimeout
			op.ErrorMessage = fmt.Sprintf("Query exceeded %ds execution timeout.", timeoutSec)
			// Critical safety rule: never auto-replay uncertain writes after timeout.
			op.Retryable = op.Classification.IsReadOnly
		} else if errors.Is(execCtx.Err(), context.Canceled) {
			op.Status = types.OpCancelled
			op.ErrorCode = types.ErrCodeDriverError
			op.ErrorMessage = "Operation cancelled."
			op.Retryable = false
		} else {
			op.Status = types.OpFailed
			op.ErrorCode = types.ErrCodeDriverError
			op.ErrorMessage = err.Error()
			op.Retryable = false
		}
		op, _ = s.store.UpdateOperation(context.Background(), op.Actor, "operation."+string(op.Status), op)
		s.metrics.RecordOperation(op.TargetRef, op.EnvironmentCode, op.Engine, op.RiskLevel, op.Status, op.ErrorCode)
		s.logWarn("operation execution failed", "operation_id", op.ID, "target", op.TargetRef, "env", op.EnvironmentCode, "engine", op.Engine, "status", string(op.Status), "error_code", op.ErrorCode, "error", op.ErrorMessage)
		s.broadcast(Event{Type: "operation_updated", Data: op})
		return s.responseFromOperation(op, eval)
	}

	op.Status = types.OpSucceeded
	op.FetchedRows = res.FetchedRows
	op.ReturnedRows = res.ReturnedRows
	op.AffectedRows = res.AffectedRows
	op.Truncated = res.Truncated
	op.CutoffReason = res.CutoffReason
	op.LatencyMs = res.LatencyMs
	op.OwnerNodeID = ""
	op.LeaseExpiresAtUTC = ""
	op, _ = s.store.UpdateOperation(context.Background(), op.Actor, "operation.succeeded", op)
	s.metrics.RecordOperation(op.TargetRef, op.EnvironmentCode, op.Engine, op.RiskLevel, op.Status, "")
	_ = s.slots.PutResult(context.Background(), op.ID, res)
	s.broadcast(Event{Type: "operation_updated", Data: op})

	resp := s.responseFromOperation(op, eval)
	resp.Result = res
	return resp
}

// ResolveApproval approves or rejects a pending approval ticket from the Web UI.
func (s *Service) ResolveApproval(ctx context.Context, approvalID string, approve bool, reviewer, note, token string, trustedUISession bool) (types.ApprovalRequest, error) {
	p := rbac.PrincipalFromContext(ctx)
	reviewerUserID := ""
	if s.IsServerMode() {
		appCur, _, err := s.store.GetApproval(ctx, approvalID)
		if err != nil {
			return types.ApprovalRequest{}, err
		}
		sysID := ""
		if sys, sErr := s.store.ResolveSystem(ctx, appCur.SystemSlug); sErr == nil {
			sysID = sys.ID
		}
		forbidSelf := true
		if cfg, gErr := s.store.GetGlobalSecurityConfig(ctx); gErr == nil {
			forbidSelf = cfg.ForbidSelfApproval
		}
		if s.serverCfg != nil && s.serverCfg.Auth.ForbidSelfApproval != nil {
			forbidSelf = forbidSelf && *s.serverCfg.Auth.ForbidSelfApproval
		}
		opOwnerUserID := ""
		if forbidSelf && appCur.OperationID != "" {
			if op, opErr := s.store.GetOperation(ctx, appCur.OperationID); opErr == nil {
				opOwnerUserID = op.OwnerUserID
			}
		}
		if authErr := rbac.AuthorizeApprovalDecision(p, appCur, sysID, opOwnerUserID, forbidSelf); authErr != nil {
			return types.ApprovalRequest{}, authErr
		}
		reviewer = p.Subject
		reviewerUserID = p.ID
	}
	app, err := s.approvals.ResolveWithUser(ctx, approvalID, approve, reviewer, reviewerUserID, note, token, trustedUISession)
	if err != nil {
		return app, err
	}
	s.broadcast(Event{Type: "approval_resolved", Data: app})
	return app, nil
}

// GetOperationStatus retrieves operation state plus cached ResultRelay entry if available.
func (s *Service) GetOperationStatus(ctx context.Context, opID string) (types.ExecResponse, error) {
	op, err := s.store.GetOperation(ctx, opID)
	if err != nil {
		return types.ExecResponse{}, err
	}
	if s.IsServerMode() {
		p := rbac.PrincipalFromContext(ctx)
		if !rbac.CanViewOperation(p, op) {
			return types.ExecResponse{}, &TargetLookupError{
				Code:    types.ErrCodeForbidden,
				Message: "forbidden: operation is outside your authorized scope",
			}
		}
	}
	eval := types.PolicyEvaluation{
		Decision:       op.Decision,
		TriggerReasons: op.TriggerReasons,
		MatchedRules:   op.MatchedRules,
		CredentialMode: op.CredentialMode,
	}
	resp := s.responseFromOperation(op, eval)
	if res, ok, rErr := s.slots.GetResult(ctx, op.ID); rErr == nil && ok {
		resp.Result = res
	}
	if op.ApprovalID != "" {
		if app, _, err := s.store.GetApproval(ctx, op.ApprovalID); err == nil {
			resp.ApprovalExpires = app.ExpiresAtUTC
			resp.Reviewer = app.Reviewer
			resp.ReviewerNote = app.ReviewerNote
			resp.ApprovalURL = app.ExternalTicketURL
		}
	}
	return resp, nil
}

// CancelOperation cancels a waiting approval or an actively running execution (locally or across nodes).
func (s *Service) CancelOperation(ctx context.Context, opID, actor string) (types.ExecResponse, error) {
	op, err := s.store.GetOperation(ctx, opID)
	if err != nil {
		return types.ExecResponse{}, err
	}
	if s.IsServerMode() {
		p := rbac.PrincipalFromContext(ctx)
		if authErr := rbac.Authorize(p, rbac.ActionOperationCancel, rbac.ResourceScope{
			SystemID:        op.SystemID,
			SystemSlug:      op.SystemSlug,
			EnvironmentCode: op.EnvironmentCode,
			OwnerUserID:     op.OwnerUserID,
		}); authErr != nil {
			return types.ExecResponse{}, &TargetLookupError{
				Code:    types.ErrCodeForbidden,
				Message: authErr.Error(),
			}
		}
		actor = p.Subject
	}
	if op.ApprovalID != "" && op.Status == types.OpWaitingApproval {
		_, _ = s.approvals.Cancel(ctx, op.ApprovalID, actor)
		deadline := time.Now().Add(500 * time.Millisecond)
		for time.Now().Before(deadline) {
			cur, getErr := s.store.GetOperation(ctx, opID)
			if getErr == nil && cur.Status != types.OpWaitingApproval {
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
	}
	if s.IsServerMode() && op.Status == types.OpRunning {
		_ = s.store.RequestOperationCancel(ctx, opID)
		if s.bus != nil {
			_ = s.bus.Publish(ctx, Event{Type: "operation_cancel", Data: map[string]string{"operation_id": opID}})
		}
	}
	s.opMu.Lock()
	cancelFn := s.opActive[opID]
	s.opMu.Unlock()
	if cancelFn != nil {
		cancelFn()
	}
	return s.GetOperationStatus(ctx, opID)
}

func (s *Service) registerOpWaiter(opID string) chan types.ExecResponse {
	ch := make(chan types.ExecResponse, 1)
	s.opMu.Lock()
	s.opWaiters[opID] = ch
	s.opMu.Unlock()
	return ch
}

func (s *Service) notifyOpWaiter(opID string, resp types.ExecResponse) {
	s.opMu.Lock()
	ch, ok := s.opWaiters[opID]
	if ok {
		delete(s.opWaiters, opID)
	}
	s.opMu.Unlock()
	if ok {
		select {
		case ch <- resp:
		default:
		}
		close(ch)
	}
}

func (s *Service) clearOpWaiter(opID string) {
	s.opMu.Lock()
	if ch, ok := s.opWaiters[opID]; ok {
		delete(s.opWaiters, opID)
		close(ch)
	}
	s.opMu.Unlock()
}

func (s *Service) setOpCancel(opID string, fn context.CancelFunc) {
	s.opMu.Lock()
	s.opActive[opID] = fn
	s.opMu.Unlock()
}

func (s *Service) clearOpCancel(opID string) {
	s.opMu.Lock()
	delete(s.opActive, opID)
	s.opMu.Unlock()
}

func (s *Service) responseFromOperation(op types.Operation, eval types.PolicyEvaluation) types.ExecResponse {
	return types.ExecResponse{
		OperationID:     op.ID,
		Status:          op.Status,
		TargetRef:       op.TargetRef,
		SystemSlug:      op.SystemSlug,
		EnvironmentCode: op.EnvironmentCode,
		Engine:          op.Engine,
		CredentialMode:  op.CredentialMode,
		Classification:  op.Classification,
		Preflight:       op.Preflight,
		Evaluation:      eval,
		ApprovalID:      op.ApprovalID,
		ErrorCode:       op.ErrorCode,
		ErrorMessage:    op.ErrorMessage,
		Retryable:       op.Retryable,
		CreatedAtUTC:    op.CreatedAtUTC,
		CompletedAtUTC:  op.CompletedAtUTC,
	}
}

func buildExecResponseSkeleton(detail types.TargetDetail, cls types.Classification, pf *types.PreflightReport, eval types.PolicyEvaluation, status types.OperationStatus) types.ExecResponse {
	sysSlug := ""
	if detail.OwnerSystem != nil {
		sysSlug = detail.OwnerSystem.Slug
	}
	eng := ""
	if detail.Instance != nil {
		eng = detail.Instance.Engine
	}
	return types.ExecResponse{
		Status:          status,
		TargetRef:       detail.Target.Ref,
		SystemSlug:      sysSlug,
		EnvironmentCode: detail.Target.EnvironmentCode,
		Engine:          eng,
		CredentialMode:  eval.CredentialMode,
		Classification:  cls,
		Preflight:       pf,
		Evaluation:      eval,
		ErrorCode:       eval.DenyCode,
		ErrorMessage:    eval.DenyMessage,
	}
}

func effectiveClassifyEngine(engine string, caps *types.ServerCapabilities) string {
	if caps != nil {
		switch dialect := strings.ToLower(strings.TrimSpace(caps.Dialect)); dialect {
		case "doris", "selectdb", "starrocks":
			return dialect
		}
	}
	return engine
}
