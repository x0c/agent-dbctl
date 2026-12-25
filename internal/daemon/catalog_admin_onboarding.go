package daemon

import (
	"context"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"

	"github.com/x0c/agent-dbctl/internal/classify"
	"github.com/x0c/agent-dbctl/internal/config"
	"github.com/x0c/agent-dbctl/internal/rbac"
	"github.com/x0c/agent-dbctl/internal/types"
)

// AdminAddDatabase performs declarative one-shot onboarding (System + Credential + Instance + Target).
func (s *Service) AdminAddDatabase(ctx context.Context, actor string, req DBAddRequest) (DBAddResponse, error) {
	actor = s.effectiveActor(ctx, actor)
	var warnings []string

	switch req.ScanReadMode {
	case "", types.ScanReadAllow, types.ScanReadReasonOnly, types.ScanReadRequireApproval:
	default:
		return DBAddResponse{}, fmt.Errorf("invalid scan_read_mode %q (expected allow, reason_only, or require_approval)", req.ScanReadMode)
	}
	switch req.SafetyTier {
	case "", types.SafetyTierYOLO, types.SafetyTierGuarded, types.SafetyTierStrict:
	default:
		return DBAddResponse{}, fmt.Errorf("invalid safety_tier %q (expected yolo, guarded, or strict)", req.SafetyTier)
	}
	switch req.AccessLevel {
	case "", types.AccessReadOnly, types.AccessReadWrite:
	default:
		return DBAddResponse{}, fmt.Errorf("invalid access_level %q (expected read_only or read_write)", req.AccessLevel)
	}

	var parsed ParsedDSN
	if strings.TrimSpace(req.DSN) != "" {
		var err error
		parsed, err = ParseDSN(req.DSN, req.Engine)
		if err != nil {
			return DBAddResponse{}, err
		}
		if req.InlinePasswordWarning && parsed.HasPassword {
			warnings = append(warnings, "Inline DSN password detected; prefer leaving password blank with --open-secret or using --dsn-env / --secret-env / --secret-stdin.")
		}
	}

	engine := firstNonEmpty(strings.TrimSpace(req.Engine), parsed.Engine)
	if engine == "" {
		return DBAddResponse{}, fmt.Errorf("engine is required (pass --engine or --dsn)")
	}
	if _, ok := s.drivers.Get(engine); !ok {
		return DBAddResponse{}, fmt.Errorf("unsupported engine %q (run `driver list` to inspect registered engines)", engine)
	}
	canonEngine := classify.CanonicalEngine(engine)
	if s.IsServerMode() && canonEngine == "sqlite" && !s.ServerConfig().AllowSQLiteTargets {
		return DBAddResponse{}, fmt.Errorf("forbidden: sqlite targets are disabled in server mode")
	}

	host := firstNonEmpty(strings.TrimSpace(req.Host), parsed.Host)
	dbName := firstNonEmpty(strings.TrimSpace(req.Database), parsed.DatabaseName)
	if canonEngine == "sqlite" {
		if host == "" && dbName != "" {
			host = dbName
		}
		if dbName == "" && host != "" {
			dbName = host
		}
		if host == "" {
			return DBAddResponse{}, fmt.Errorf("sqlite target requires --host <path>, --database <path>, or --dsn")
		}
	} else if host == "" {
		return DBAddResponse{}, fmt.Errorf("host is required for engine %q (pass --host or --dsn)", engine)
	}

	port := req.Port
	if port <= 0 {
		port = parsed.Port
	}
	if port <= 0 && canonEngine != "sqlite" {
		port = DefaultPortForEngine(engine)
	}

	tlsMode := firstNonEmpty(strings.TrimSpace(req.TLSMode), parsed.TLSMode)
	params := map[string]string{}
	for k, v := range parsed.Params {
		params[k] = v
	}
	for k, v := range req.Params {
		params[k] = v
	}

	// 1. System resolution / auto-creation.
	sysGitRemotes := config.NormalizeGitRemotes(req.GitRemotes)
	if len(sysGitRemotes) == 0 && !req.NoWorkspace && len(req.WorkspaceGitRemotes) > 0 {
		sysGitRemotes = config.NormalizeGitRemotes(req.WorkspaceGitRemotes)
	}

	sysSlug := strings.TrimSpace(req.System)
	if sysSlug == "" && !req.NoWorkspace {
		wsCWD := req.WorkspaceCWD
		if s.IsServerMode() {
			wsCWD = ""
		}
		if matched := s.resolveSystemByWorkspace(ctx, wsCWD, sysGitRemotes); matched != nil {
			sysSlug = matched.Slug
		}
	}
	if sysSlug == "" && !req.NoWorkspace {
		if len(sysGitRemotes) > 0 {
			if repoSlug := sanitizeSlug(config.RepoNameFromGitRemote(sysGitRemotes[0])); repoSlug != "" {
				sysSlug = repoSlug
			}
		}
		if !s.IsServerMode() && sysSlug == "" && strings.TrimSpace(req.WorkspaceCWD) != "" {
			base := sanitizeSlug(filepath.Base(filepath.Clean(req.WorkspaceCWD)))
			if base != "" && base != "." {
				sysSlug = base
			}
		}
	}
	if sysSlug == "" {
		sysSlug = "default"
	}

	var sysWS []string
	if !s.IsServerMode() {
		for _, ws := range req.WorkspacePaths {
			if trimmed := strings.TrimSpace(ws); trimmed != "" {
				sysWS = append(sysWS, trimmed)
			}
		}
		if len(sysWS) == 0 && !req.NoWorkspace && strings.TrimSpace(req.WorkspaceCWD) != "" {
			sysWS = []string{req.WorkspaceCWD}
		}
	}

	var sysObj types.System
	sysAction := "created"
	if existingSys, err := s.store.ResolveSystem(ctx, sysSlug); err == nil {
		sysObj = existingSys
		if s.IsServerMode() {
			if err := rbac.Authorize(rbac.PrincipalFromContext(ctx), rbac.ActionTargetWrite, rbac.ResourceScope{
				SystemID:   existingSys.ID,
				SystemSlug: existingSys.Slug,
			}); err != nil {
				return DBAddResponse{}, err
			}
		}
		mergedWS := mergeUniqueStrings(existingSys.WorkspacePaths, sysWS)
		existingRemotes := config.NormalizeGitRemotes(existingSys.GitRemotes)
		mergedRemotes := config.NormalizeGitRemotes(append(append([]string(nil), existingRemotes...), sysGitRemotes...))
		nameChanged := req.SystemName != "" && req.SystemName != existingSys.Name
		if nameChanged {
			sysObj.Name = req.SystemName
		}
		wsChanged := len(mergedWS) != len(existingSys.WorkspacePaths)
		if wsChanged {
			sysObj.WorkspacePaths = mergedWS
		}
		gitChanged := !reflect.DeepEqual(mergedRemotes, existingRemotes)
		if gitChanged {
			sysObj.GitRemotes = mergedRemotes
		}
		if nameChanged || wsChanged || gitChanged {
			sysAction = "updated"
			if s.IsServerMode() {
				if err := rbac.Authorize(rbac.PrincipalFromContext(ctx), rbac.ActionSystemWrite, rbac.ResourceScope{
					SystemID:   existingSys.ID,
					SystemSlug: existingSys.Slug,
				}); err != nil {
					return DBAddResponse{}, err
				}
			}
		} else {
			sysAction = "unchanged"
		}
	} else {
		if s.IsServerMode() {
			if err := rbac.Authorize(rbac.PrincipalFromContext(ctx), rbac.ActionSystemWrite, rbac.ResourceScope{}); err != nil {
				return DBAddResponse{}, err
			}
		}
		sysName := firstNonEmpty(strings.TrimSpace(req.SystemName), titleSlug(sysSlug))
		sysObj = types.System{
			Slug:           sysSlug,
			Name:           sysName,
			WorkspacePaths: sysWS,
			GitRemotes:     sysGitRemotes,
			Tags:           []string{},
		}
	}

	// 2. Environment verification (or inline creation when --safety-tier is provided).
	envCode := firstNonEmpty(strings.TrimSpace(req.Env), "dev")
	var envObj types.Environment
	envAction := "unchanged"
	if curEnv, err := s.store.ResolveEnvironment(ctx, envCode); err == nil {
		envObj = curEnv
		if req.SafetyTier != "" && envObj.SafetyTier != req.SafetyTier {
			return DBAddResponse{}, fmt.Errorf("environment %q already exists with safety_tier %q (requested %q); run `agent-dbctl env set %s --safety-tier %s --json` to change it", envObj.Code, envObj.SafetyTier, req.SafetyTier, envObj.Code, req.SafetyTier)
		}
	} else if req.SafetyTier != "" {
		envRes, err := s.AdminUpsertEnvironment(ctx, actor, types.Environment{
			Code:       envCode,
			SafetyTier: req.SafetyTier,
		}, req.DryRun)
		if err != nil {
			return DBAddResponse{}, err
		}
		envObj = envRes.Item
		envAction = envRes.Action
	} else {
		envs, _ := s.store.ListEnvironments(ctx)
		var codes []string
		for _, e := range envs {
			codes = append(codes, e.Code)
		}
		return DBAddResponse{}, &TargetLookupError{
			Code:         types.ErrCodeNotFound,
			Message:      fmt.Sprintf("environment %q not found (available environments: %s)", envCode, strings.Join(codes, ", ")),
			SimilarNames: codes,
			Hint:         fmt.Sprintf("Create %q first with `env set`, or create it inline by passing `--safety-tier <yolo|guarded|strict>` to `db add`.", envCode),
			NextCommands: []string{
				fmt.Sprintf("agent-dbctl env set --code %s --safety-tier guarded --json", envCode),
				fmt.Sprintf("agent-dbctl db add --env %s --safety-tier guarded --json", envCode),
				"agent-dbctl env list --json",
			},
		}
	}

	// 3. NetworkProfile resolution (optional).
	netID := ""
	if strings.TrimSpace(req.Network) != "" {
		np, err := s.store.ResolveNetworkProfile(ctx, req.Network)
		if err != nil {
			nets, _ := s.store.ListNetworkProfiles(ctx)
			names := make([]string, 0, len(nets))
			for _, n := range nets {
				names = append(names, n.Name)
			}
			return DBAddResponse{}, &TargetLookupError{
				Code:         types.ErrCodeNotFound,
				Message:      fmt.Sprintf("network profile %q not found", req.Network),
				SimilarNames: names,
				Hint:         "Inspect configured network profiles with `network list` or omit --network for direct connections.",
				NextCommands: []string{"agent-dbctl network list --json"},
			}
		}
		netID = np.ID
	}

	// 4. Target ref derivation.
	dbSlug := deriveDBLabel(canonEngine, host, dbName)
	ref := strings.TrimSpace(req.Ref)
	if ref == "" {
		ref = fmt.Sprintf("%s/%s/%s", sysObj.Slug, envObj.Code, dbSlug)
	}

	// 5. Credential resolution or implicit CredentialProfile creation/reuse.
	roCredID := ""
	rwCredID := ""
	if strings.TrimSpace(req.ROCred) != "" {
		cp, err := s.store.ResolveCredentialProfile(ctx, req.ROCred)
		if err != nil {
			creds, _ := s.store.ListCredentialProfiles(ctx)
			names := make([]string, 0, len(creds))
			for _, c := range creds {
				names = append(names, c.Name)
			}
			return DBAddResponse{}, &TargetLookupError{
				Code:         types.ErrCodeNotFound,
				Message:      fmt.Sprintf("read-only credential %q not found", req.ROCred),
				SimilarNames: names,
				Hint:         "Inspect available credentials with `cred list` or let `db add` create an implicit profile via --user / --access-level.",
				NextCommands: []string{"agent-dbctl cred list --json"},
			}
		}
		roCredID = cp.ID
	}
	if strings.TrimSpace(req.RWCred) != "" {
		cp, err := s.store.ResolveCredentialProfile(ctx, req.RWCred)
		if err != nil {
			creds, _ := s.store.ListCredentialProfiles(ctx)
			names := make([]string, 0, len(creds))
			for _, c := range creds {
				names = append(names, c.Name)
			}
			return DBAddResponse{}, &TargetLookupError{
				Code:         types.ErrCodeNotFound,
				Message:      fmt.Sprintf("read-write credential %q not found", req.RWCred),
				SimilarNames: names,
				Hint:         "Inspect available credentials with `cred list` or let `db add` create an implicit profile via --user / --access-level read_write.",
				NextCommands: []string{"agent-dbctl cred list --json"},
			}
		}
		rwCredID = cp.ID
	}

	user := firstNonEmpty(strings.TrimSpace(req.User), parsed.Username)
	secretVal := req.SecretValue
	secretProvided := req.SecretProvided
	if !secretProvided && parsed.HasPassword && parsed.Password != "" {
		secretVal = parsed.Password
		secretProvided = true
	}

	var managedCredReq *CredentialUpsertRequest
	needImplicitCred := roCredID == "" && rwCredID == "" && (user != "" ||
		strings.TrimSpace(req.CredName) != "" ||
		secretProvided ||
		strings.TrimSpace(req.EnvVarName) != "" ||
		strings.TrimSpace(req.ExecCommand) != "" ||
		req.CredKind != "" ||
		canonEngine != "sqlite")
	if needImplicitCred {
		credKind := req.CredKind
		if credKind == "" {
			credKind = types.CredKeychain
		}
		accLevel := req.AccessLevel
		if accLevel == "" {
			if envObj.SafetyTier == types.SafetyTierYOLO {
				accLevel = types.AccessReadWrite
			} else {
				accLevel = types.AccessReadOnly
			}
		}
		credName := strings.TrimSpace(req.CredName)
		if credName == "" {
			credName = sanitizeSlug(ref) + "-" + string(accLevel)
		}
		managedCredReq = &CredentialUpsertRequest{
			CredentialProfile: types.CredentialProfile{
				Name:        credName,
				Kind:        credKind,
				AccessLevel: accLevel,
				Username:    user,
				EnvVarName:  strings.TrimSpace(req.EnvVarName),
				ExecCommand: strings.TrimSpace(req.ExecCommand),
				ScopeType: func() string {
					if s.IsServerMode() && sysObj.ID != "" {
						return "system"
					}
					return "global"
				}(),
				ScopeID: func() string {
					if s.IsServerMode() && sysObj.ID != "" {
						return sysObj.ID
					}
					return "global"
				}(),
			},
			SecretValue:    secretVal,
			SecretProvided: secretProvided,
			DryRun:         req.DryRun,
		}
	}

	// 6. Instance resolution / matching.
	instName := strings.TrimSpace(req.Instance)
	var existingInst *types.Instance
	if instName != "" {
		if cur, err := s.store.ResolveInstance(ctx, instName); err == nil {
			existingInst = &cur
		}
	} else {
		allInsts, _ := s.store.ListInstances(ctx)
		for _, cand := range allInsts {
			if strings.EqualFold(cand.Engine, engine) &&
				cand.Host == host &&
				cand.Port == port &&
				cand.NetworkProfileID == netID {
				candCopy := cand
				existingInst = &candCopy
				instName = cand.Name
				break
			}
		}
		if instName == "" {
			if canonEngine == "sqlite" {
				instName = "sqlite-" + sanitizeSlug(filepath.Base(host))
			} else {
				instName = fmt.Sprintf("%s-%s-%d", sanitizeSlug(engine), sanitizeSlug(host), port)
			}
		}
	}

	role := req.Role
	if role == "" {
		if existingInst != nil {
			role = existingInst.Role
		} else {
			role = types.RoleStandalone
		}
	}
	instInput := types.Instance{
		Name:             instName,
		Engine:           engine,
		Host:             host,
		Port:             port,
		Role:             role,
		NetworkProfileID: netID,
		TLSMode:          tlsMode,
		Params:           params,
	}
	if existingInst != nil {
		instInput.ID = existingInst.ID
		instInput.ScopeType = existingInst.ScopeType
		instInput.ScopeID = existingInst.ScopeID
		if len(instInput.Params) == 0 && len(existingInst.Params) > 0 {
			instInput.Params = existingInst.Params
		}
		if instInput.TLSMode == "" {
			instInput.TLSMode = existingInst.TLSMode
		}
	} else if s.IsServerMode() && sysObj.ID != "" && !rbac.IsPlatformAdmin(rbac.PrincipalFromContext(ctx)) {
		instInput.ScopeType = "system"
		instInput.ScopeID = sysObj.ID
	}
	if s.IsServerMode() {
		if err := s.authorizeScopedWrite(ctx, rbac.ActionInstanceWrite, instInput.ScopeType, instInput.ScopeID); err != nil {
			return DBAddResponse{}, err
		}
		if managedCredReq != nil {
			if err := s.validateServerCred(ctx, managedCredReq.CredentialProfile); err != nil {
				return DBAddResponse{}, err
			}
		}
	}

	// Plan or apply step by step.
	actions := map[string]string{
		"system":     sysAction,
		"credential": "unchanged",
		"instance":   "unchanged",
		"target":     "unchanged",
	}
	if req.SafetyTier != "" || envAction != "unchanged" {
		actions["environment"] = envAction
	}

	var missingSecrets []types.MissingSecretInfo
	if req.DryRun {
		if managedCredReq != nil {
			cRes, err := s.AdminUpsertCredentialProfile(ctx, actor, *managedCredReq)
			if err != nil {
				return DBAddResponse{}, err
			}
			actions["credential"] = cRes.Action
			missingSecrets = append(missingSecrets, cRes.MissingSecrets...)
			if managedCredReq.AccessLevel == types.AccessReadWrite {
				rwCredID = cRes.Item.ID
			} else {
				roCredID = cRes.Item.ID
			}
		} else {
			missingSecrets = append(missingSecrets, s.BuildMissingSecrets(ctx, []string{roCredID, rwCredID})...)
		}

		instAction := "created"
		if existingInst != nil {
			if instsEqual(*existingInst, instInput) {
				instAction = "unchanged"
			} else {
				instAction = "updated"
			}
		}
		actions["instance"] = instAction

		tgtInput := buildDBAddTargetInput(ref, req, sysObj.ID, envObj.Code, instInput.ID, dbName, roCredID, rwCredID)
		tgtAction := "created"
		if existingTgt, err := s.store.ResolveTargetRecord(ctx, ref); err == nil {
			tgtInput.ID = existingTgt.ID
			if existingTgt.Alias != "" && req.Alias == "" {
				tgtInput.Alias = existingTgt.Alias
			}
			if existingTgt.Description != "" && req.Description == "" {
				tgtInput.Description = existingTgt.Description
			}
			if existingTgt.ROCredentialID != "" && tgtInput.ROCredentialID == "" {
				tgtInput.ROCredentialID = existingTgt.ROCredentialID
			}
			if existingTgt.RWCredentialID != "" && tgtInput.RWCredentialID == "" {
				tgtInput.RWCredentialID = existingTgt.RWCredentialID
			}
			if existingTgt.OwnerSystemID == sysObj.ID &&
				existingTgt.EnvironmentCode == envObj.Code &&
				(existingInst != nil && existingTgt.InstanceID == existingInst.ID) &&
				existingTgt.DatabaseName == tgtInput.DatabaseName &&
				existingTgt.Alias == tgtInput.Alias &&
				existingTgt.Description == tgtInput.Description &&
				existingTgt.ROCredentialID == tgtInput.ROCredentialID &&
				existingTgt.RWCredentialID == tgtInput.RWCredentialID &&
				existingTgt.Status == tgtInput.Status {
				tgtAction = "unchanged"
			} else {
				tgtAction = "updated"
			}
		}
		actions["target"] = tgtAction

		if req.ScanReadMode != "" {
			polRes, err := s.AdminSetTargetScanReadMode(ctx, actor, tgtInput.ID, req.ScanReadMode, true)
			if err != nil {
				return DBAddResponse{}, err
			}
			actions["policy"] = polRes.Action
		}

		summary := s.dryRunTargetSummary(ctx, sysObj, envObj, tgtInput, engine, roCredID, rwCredID, req.ScanReadMode)
		overall := "planned"
		if envAction == "unchanged" && actions["system"] == "unchanged" && actions["credential"] == "unchanged" && actions["instance"] == "unchanged" && actions["target"] == "unchanged" && (actions["policy"] == "" || actions["policy"] == "unchanged") {
			overall = "unchanged"
		}
		return DBAddResponse{
			DryRun:         true,
			Status:         overall,
			AccessLevel:    summarizeTargetAccessLevel(tgtInput.ROCredentialID, tgtInput.RWCredentialID, summary.Writable),
			Target:         summary,
			Actions:        actions,
			MissingSecrets: missingSecrets,
			Warnings:       warnings,
		}, nil
	}

	// Real execution (non-dry-run): persist system, credential, instance, target.
	sysRes, err := s.AdminUpsertSystem(ctx, actor, sysObj, false)
	if err != nil {
		return DBAddResponse{}, err
	}
	sysObj = sysRes.Item
	actions["system"] = sysRes.Action

	if managedCredReq != nil {
		if s.IsServerMode() && sysObj.ID != "" {
			managedCredReq.ScopeType = "system"
			managedCredReq.ScopeID = sysObj.ID
		}
		cRes, err := s.AdminUpsertCredentialProfile(ctx, actor, *managedCredReq)
		if err != nil {
			return DBAddResponse{}, err
		}
		actions["credential"] = cRes.Action
		missingSecrets = append(missingSecrets, cRes.MissingSecrets...)
		if cRes.Item.AccessLevel == types.AccessReadWrite {
			rwCredID = cRes.Item.ID
		} else {
			roCredID = cRes.Item.ID
		}
	} else {
		missingSecrets = append(missingSecrets, s.BuildMissingSecrets(ctx, []string{roCredID, rwCredID})...)
	}

	if existingInst == nil && s.IsServerMode() && sysObj.ID != "" && !rbac.IsPlatformAdmin(rbac.PrincipalFromContext(ctx)) {
		instInput.ScopeType = "system"
		instInput.ScopeID = sysObj.ID
	}
	instRes, err := s.AdminUpsertInstance(ctx, actor, instInput, false)
	if err != nil {
		return DBAddResponse{}, err
	}
	instObj := instRes.Item
	actions["instance"] = instRes.Action

	tgtInput := buildDBAddTargetInput(ref, req, sysObj.ID, envObj.Code, instObj.ID, dbName, roCredID, rwCredID)
	if existingTgt, err := s.store.ResolveTargetRecord(ctx, ref); err == nil {
		tgtInput.ID = existingTgt.ID
		if req.Alias == "" {
			tgtInput.Alias = existingTgt.Alias
		}
		if req.Description == "" {
			tgtInput.Description = existingTgt.Description
		}
		if tgtInput.ROCredentialID == "" {
			tgtInput.ROCredentialID = existingTgt.ROCredentialID
		}
		if tgtInput.RWCredentialID == "" {
			tgtInput.RWCredentialID = existingTgt.RWCredentialID
		}
		tgtInput.PolicyOverrideID = existingTgt.PolicyOverrideID
		if len(req.LinkedSystemIDs) == 0 {
			tgtInput.LinkedSystemIDs = existingTgt.LinkedSystemIDs
		}
	}

	tgtRes, err := s.AdminUpsertTarget(ctx, actor, tgtInput, false)
	if err != nil {
		return DBAddResponse{}, err
	}
	actions["target"] = tgtRes.Action

	if req.ScanReadMode != "" {
		polRes, err := s.AdminSetTargetScanReadMode(ctx, actor, tgtRes.Item.ID, req.ScanReadMode, false)
		if err != nil {
			return DBAddResponse{}, err
		}
		actions["policy"] = polRes.Action
	}

	detail, err := s.ResolveTarget(ctx, tgtRes.Item.Ref, req.WorkspaceCWD, req.WorkspaceGitRemotes...)
	if err != nil {
		return DBAddResponse{}, err
	}

	overall := tgtRes.Action
	if overall == "unchanged" && (envAction != "unchanged" || actions["system"] != "unchanged" || actions["credential"] != "unchanged" || actions["instance"] != "unchanged" || (actions["policy"] != "" && actions["policy"] != "unchanged")) {
		overall = "updated"
	}

	summary := SummarizeTarget(detail)
	resp := DBAddResponse{
		DryRun:         false,
		Status:         overall,
		AccessLevel:    summarizeTargetAccessLevel(detail.Target.ROCredentialID, detail.Target.RWCredentialID, summary.Writable),
		Target:         summary,
		Actions:        actions,
		MissingSecrets: missingSecrets,
		Warnings:       warnings,
	}

	if len(missingSecrets) > 0 {
		resp.NextCommands = append(resp.NextCommands, fmt.Sprintf("agent-dbctl ui open --credential %s", missingSecrets[0].ID))
		if req.Test {
			resp.Warnings = append(resp.Warnings, fmt.Sprintf("Live connectivity test skipped because credential %q has no secret stored yet; open setup_url to enter it and run `db test`.", missingSecrets[0].Name))
		}
	} else if req.Test {
		ping := s.PingTarget(ctx, detail)
		resp.Ping = &ping
		if !ping.Reachable {
			resp.Warnings = append(resp.Warnings, fmt.Sprintf("Target saved, but connectivity probe failed: %s", ping.Error))
			resp.NextCommands = append(resp.NextCommands,
				fmt.Sprintf("agent-dbctl db show %s --json", resp.Target.Ref),
				fmt.Sprintf("agent-dbctl db test %s --json", resp.Target.Ref),
			)
		}
	}

	return resp, nil
}

// AdminUpdateDatabase cohesively updates an existing database Target alongside its System, Instance, and Credentials.
// When the target's current Instance or Credential is shared with sibling targets, connection/credential edits fork
// into a dedicated asset rather than mutating sibling databases unexpectedly.
func (s *Service) AdminUpdateDatabase(ctx context.Context, actor, targetID string, req DBUpdateRequest) (DBAddResponse, error) {
	actor = s.effectiveActor(ctx, actor)
	existingTgt, err := s.store.ResolveTargetRecord(ctx, targetID)
	if err != nil {
		return DBAddResponse{}, err
	}
	if s.IsServerMode() {
		if err := rbac.Authorize(rbac.PrincipalFromContext(ctx), rbac.ActionTargetWrite, rbac.ResourceScope{
			SystemID:        existingTgt.OwnerSystemID,
			LinkedSystemIDs: existingTgt.LinkedSystemIDs,
			EnvironmentCode: existingTgt.EnvironmentCode,
		}); err != nil {
			return DBAddResponse{}, err
		}
	}

	var existingInst *types.Instance
	if existingTgt.InstanceID != "" {
		if inst, gErr := s.store.GetInstance(ctx, existingTgt.InstanceID); gErr == nil {
			existingInst = &inst
		}
	}

	actions := map[string]string{
		"system":     "unchanged",
		"credential": "unchanged",
		"instance":   "unchanged",
		"target":     "unchanged",
	}

	// 1. System resolution / optional inline creation.
	sysID := existingTgt.OwnerSystemID
	sysSlug := ""
	if strings.TrimSpace(req.System) != "" {
		if sysObj, sErr := s.store.ResolveSystem(ctx, strings.TrimSpace(req.System)); sErr == nil {
			sysID = sysObj.ID
			sysSlug = sysObj.Slug
		} else {
			slug := sanitizeSlug(req.System)
			if slug == "" {
				return DBAddResponse{}, fmt.Errorf("invalid system slug %q", req.System)
			}
			sysName := firstNonEmpty(strings.TrimSpace(req.SystemName), titleSlug(slug))
			sysRes, cErr := s.AdminUpsertSystem(ctx, actor, types.System{
				Slug: slug,
				Name: sysName,
				Tags: []string{},
			}, false)
			if cErr != nil {
				return DBAddResponse{}, cErr
			}
			sysID = sysRes.Item.ID
			sysSlug = sysRes.Item.Slug
			actions["system"] = sysRes.Action
		}
	} else if sysID != "" {
		if sysObj, sErr := s.store.ResolveSystem(ctx, sysID); sErr == nil {
			sysSlug = sysObj.Slug
		}
	}

	// 2. Environment resolution.
	envCode := firstNonEmpty(strings.TrimSpace(req.Env), existingTgt.EnvironmentCode)
	envObj, err := s.store.ResolveEnvironment(ctx, envCode)
	if err != nil {
		return DBAddResponse{}, err
	}

	// 3. NetworkProfile resolution.
	netID := ""
	if strings.TrimSpace(req.Network) != "" {
		np, nErr := s.store.ResolveNetworkProfile(ctx, strings.TrimSpace(req.Network))
		if nErr != nil {
			return DBAddResponse{}, nErr
		}
		netID = np.ID
	} else if !req.ConnectionEdited && existingInst != nil {
		netID = existingInst.NetworkProfileID
	}

	// 4. Instance resolution / safe exclusive update vs shared fork.
	allTargets, _ := s.store.ListTargets(ctx)
	allInstances, _ := s.store.ListInstances(ctx)
	allNets, _ := s.store.ListNetworkProfiles(ctx)

	instObj := types.Instance{}
	if existingInst != nil {
		instObj = *existingInst
	}
	if strings.TrimSpace(req.InstanceID) != "" && req.InstanceID != existingTgt.InstanceID && !req.ConnectionEdited {
		picked, pErr := s.store.ResolveInstance(ctx, strings.TrimSpace(req.InstanceID))
		if pErr != nil {
			return DBAddResponse{}, pErr
		}
		instObj = picked
	} else if req.ConnectionEdited || existingInst == nil {
		engine := firstNonEmpty(strings.TrimSpace(req.Engine), instObj.Engine)
		if engine == "" {
			return DBAddResponse{}, fmt.Errorf("engine is required")
		}
		if _, ok := s.drivers.Get(engine); !ok {
			return DBAddResponse{}, fmt.Errorf("unsupported engine %q (run `driver list` to inspect registered engines)", engine)
		}
		canonEngine := classify.CanonicalEngine(engine)
		if s.IsServerMode() && canonEngine == "sqlite" && !s.ServerConfig().AllowSQLiteTargets {
			return DBAddResponse{}, fmt.Errorf("forbidden: sqlite targets are disabled in server mode")
		}
		host := strings.TrimSpace(req.Host)
		if canonEngine == "sqlite" && host == "" {
			host = strings.TrimSpace(req.Database)
		}
		if host == "" {
			return DBAddResponse{}, fmt.Errorf("host is required for engine %q", engine)
		}
		port := req.Port
		if canonEngine == "sqlite" {
			port = 0
		} else if port <= 0 {
			port = DefaultPortForEngine(engine)
		}
		tlsMode := strings.TrimSpace(req.TLSMode)
		if canonEngine == "sqlite" {
			tlsMode = ""
		}

		connChanged := existingInst == nil ||
			!strings.EqualFold(existingInst.Engine, engine) ||
			existingInst.Host != host ||
			existingInst.Port != port ||
			existingInst.NetworkProfileID != netID ||
			existingInst.TLSMode != tlsMode

		if connChanged {
			instUsers := 0
			if existingInst != nil {
				for _, t := range allTargets {
					if t.InstanceID == existingInst.ID {
						instUsers++
					}
				}
				for _, other := range allInstances {
					if other.PrimaryInstanceID == existingInst.ID {
						instUsers++
					}
				}
			}

			if existingInst != nil && instUsers <= 1 {
				updated := *existingInst
				updated.Engine = engine
				updated.Host = host
				updated.Port = port
				updated.NetworkProfileID = netID
				updated.TLSMode = tlsMode
				instRes, iErr := s.AdminUpsertInstance(ctx, actor, updated, false)
				if iErr != nil {
					return DBAddResponse{}, iErr
				}
				instObj = instRes.Item
				actions["instance"] = instRes.Action
			} else {
				var matched *types.Instance
				for _, cand := range allInstances {
					if strings.EqualFold(cand.Engine, engine) &&
						cand.Host == host &&
						cand.Port == port &&
						cand.NetworkProfileID == netID &&
						cand.TLSMode == tlsMode {
						cCopy := cand
						matched = &cCopy
						break
					}
				}
				if matched != nil {
					instObj = *matched
				} else {
					baseName := fmt.Sprintf("%s-%s-%d", sanitizeSlug(engine), sanitizeSlug(host), port)
					if canonEngine == "sqlite" {
						baseName = "sqlite-" + sanitizeSlug(filepath.Base(host))
					}
					instName := uniqueInstanceName(baseName, allInstances)
					newInst := types.Instance{
						Name:             instName,
						Engine:           engine,
						Host:             host,
						Port:             port,
						Role:             types.RoleStandalone,
						NetworkProfileID: netID,
						TLSMode:          tlsMode,
					}
					if s.IsServerMode() && sysID != "" && !rbac.IsPlatformAdmin(rbac.PrincipalFromContext(ctx)) {
						newInst.ScopeType = "system"
						newInst.ScopeID = sysID
					}
					instRes, iErr := s.AdminUpsertInstance(ctx, actor, newInst, false)
					if iErr != nil {
						return DBAddResponse{}, iErr
					}
					instObj = instRes.Item
					actions["instance"] = instRes.Action
				}
			}
		}
	}

	canonEngine := classify.CanonicalEngine(instObj.Engine)
	dbName := strings.TrimSpace(req.Database)
	if canonEngine == "sqlite" {
		if dbName == "" {
			dbName = instObj.Host
		} else if req.ConnectionEdited {
			dbName = instObj.Host
		}
	}

	ref := strings.TrimSpace(req.Ref)
	if ref == "" {
		if sysSlug == "" {
			sysSlug = "default"
		}
		ref = fmt.Sprintf("%s/%s/%s", sysSlug, envObj.Code, deriveDBLabel(canonEngine, instObj.Host, dbName))
	}

	// 5. Credential handling (explicit RO/RW binding OR inline edit with shared-credential protection).
	roCredID := existingTgt.ROCredentialID
	rwCredID := existingTgt.RWCredentialID
	var missingSecrets []types.MissingSecretInfo

	if req.CredentialMode == "existing" {
		roCredID = ""
		rwCredID = ""
		if strings.TrimSpace(req.ROCred) != "" {
			cp, cErr := s.store.ResolveCredentialProfile(ctx, strings.TrimSpace(req.ROCred))
			if cErr != nil {
				return DBAddResponse{}, cErr
			}
			roCredID = cp.ID
		}
		if strings.TrimSpace(req.RWCred) != "" {
			cp, cErr := s.store.ResolveCredentialProfile(ctx, strings.TrimSpace(req.RWCred))
			if cErr != nil {
				return DBAddResponse{}, cErr
			}
			rwCredID = cp.ID
		}
		missingSecrets = append(missingSecrets, s.BuildMissingSecrets(ctx, []string{roCredID, rwCredID})...)
	} else if canonEngine == "sqlite" {
		roCredID = ""
		rwCredID = ""
	} else {
		// Inline credential editing on single-credential or new-credential targets.
		var primaryCred *types.CredentialProfile
		primarySlot := ""
		if existingTgt.RWCredentialID != "" && existingTgt.ROCredentialID == "" {
			if cp, cErr := s.store.ResolveCredentialProfile(ctx, existingTgt.RWCredentialID); cErr == nil {
				primaryCred = &cp
				primarySlot = "rw"
			}
		} else if existingTgt.ROCredentialID != "" && existingTgt.RWCredentialID == "" {
			if cp, cErr := s.store.ResolveCredentialProfile(ctx, existingTgt.ROCredentialID); cErr == nil {
				primaryCred = &cp
				primarySlot = "ro"
			}
		} else if existingTgt.ROCredentialID != "" && existingTgt.ROCredentialID == existingTgt.RWCredentialID {
			if cp, cErr := s.store.ResolveCredentialProfile(ctx, existingTgt.ROCredentialID); cErr == nil {
				primaryCred = &cp
				primarySlot = "both"
			}
		}

		desiredUser := strings.TrimSpace(req.User)
		desiredAccess := req.AccessLevel
		if desiredAccess == "" {
			if primaryCred != nil {
				desiredAccess = primaryCred.AccessLevel
			} else if envObj.SafetyTier == types.SafetyTierYOLO {
				desiredAccess = types.AccessReadWrite
			} else {
				desiredAccess = types.AccessReadOnly
			}
		}
		secretUpdate := req.SecretProvided && req.SecretValue != ""

		if primaryCred != nil {
			changed := desiredUser != primaryCred.Username ||
				desiredAccess != primaryCred.AccessLevel ||
				secretUpdate
			if changed {
				credUsers := countCredentialReferences(primaryCred.ID, allTargets, allNets)
				if credUsers <= 1 {
					updatedCred := *primaryCred
					updatedCred.Username = desiredUser
					updatedCred.AccessLevel = desiredAccess
					cRes, cErr := s.AdminUpsertCredentialProfile(ctx, actor, CredentialUpsertRequest{
						CredentialProfile: updatedCred,
						SecretValue:       req.SecretValue,
						SecretProvided:    secretUpdate,
					})
					if cErr != nil {
						return DBAddResponse{}, cErr
					}
					actions["credential"] = cRes.Action
					missingSecrets = append(missingSecrets, cRes.MissingSecrets...)
					if desiredAccess == types.AccessReadWrite {
						rwCredID = cRes.Item.ID
						if primarySlot == "ro" || primarySlot == "both" {
							roCredID = ""
						}
					} else {
						roCredID = cRes.Item.ID
						if primarySlot == "rw" || primarySlot == "both" {
							rwCredID = ""
						}
					}
				} else {
					allCreds, _ := s.store.ListCredentialProfiles(ctx)
					newCredName := uniqueCredentialName(sanitizeSlug(ref)+"-"+string(desiredAccess), allCreds)
					newCred := types.CredentialProfile{
						Name:        newCredName,
						Kind:        types.CredKeychain,
						AccessLevel: desiredAccess,
						Username:    desiredUser,
						ScopeType: func() string {
							if s.IsServerMode() && sysID != "" {
								return "system"
							}
							return "global"
						}(),
						ScopeID: func() string {
							if s.IsServerMode() && sysID != "" {
								return sysID
							}
							return "global"
						}(),
					}
					cRes, cErr := s.AdminUpsertCredentialProfile(ctx, actor, CredentialUpsertRequest{
						CredentialProfile: newCred,
						SecretValue:       req.SecretValue,
						SecretProvided:    secretUpdate,
					})
					if cErr != nil {
						return DBAddResponse{}, cErr
					}
					actions["credential"] = cRes.Action
					missingSecrets = append(missingSecrets, cRes.MissingSecrets...)
					if desiredAccess == types.AccessReadWrite {
						rwCredID = cRes.Item.ID
						roCredID = ""
					} else {
						roCredID = cRes.Item.ID
						rwCredID = ""
					}
				}
			} else {
				missingSecrets = append(missingSecrets, s.BuildMissingSecrets(ctx, []string{roCredID, rwCredID})...)
			}
		} else if existingTgt.ROCredentialID == "" && existingTgt.RWCredentialID == "" && (desiredUser != "" || secretUpdate) {
			allCreds, _ := s.store.ListCredentialProfiles(ctx)
			newCredName := uniqueCredentialName(sanitizeSlug(ref)+"-"+string(desiredAccess), allCreds)
			newCred := types.CredentialProfile{
				Name:        newCredName,
				Kind:        types.CredKeychain,
				AccessLevel: desiredAccess,
				Username:    desiredUser,
				ScopeType: func() string {
					if s.IsServerMode() && sysID != "" {
						return "system"
					}
					return "global"
				}(),
				ScopeID: func() string {
					if s.IsServerMode() && sysID != "" {
						return sysID
					}
					return "global"
				}(),
			}
			cRes, cErr := s.AdminUpsertCredentialProfile(ctx, actor, CredentialUpsertRequest{
				CredentialProfile: newCred,
				SecretValue:       req.SecretValue,
				SecretProvided:    secretUpdate,
			})
			if cErr != nil {
				return DBAddResponse{}, cErr
			}
			actions["credential"] = cRes.Action
			missingSecrets = append(missingSecrets, cRes.MissingSecrets...)
			if desiredAccess == types.AccessReadWrite {
				rwCredID = cRes.Item.ID
			} else {
				roCredID = cRes.Item.ID
			}
		} else {
			missingSecrets = append(missingSecrets, s.BuildMissingSecrets(ctx, []string{roCredID, rwCredID})...)
		}
	}

	// 6. Persist updated Target preserving ID and policy override.
	linkedIDs := existingTgt.LinkedSystemIDs
	if req.LinkedSystemIDs != nil {
		linkedIDs = make([]string, 0, len(req.LinkedSystemIDs))
		for _, lid := range req.LinkedSystemIDs {
			trimmed := strings.TrimSpace(lid)
			if trimmed != "" && trimmed != sysID {
				linkedIDs = append(linkedIDs, trimmed)
			}
		}
	}
	status := req.Status
	if status == "" {
		status = existingTgt.Status
	}

	tgtInput := types.Target{
		ID:               existingTgt.ID,
		Ref:              ref,
		Alias:            strings.TrimSpace(req.Alias),
		OwnerSystemID:    sysID,
		LinkedSystemIDs:  linkedIDs,
		EnvironmentCode:  envObj.Code,
		InstanceID:       instObj.ID,
		DatabaseName:     dbName,
		ROCredentialID:   roCredID,
		RWCredentialID:   rwCredID,
		PolicyOverrideID: existingTgt.PolicyOverrideID,
		Status:           status,
		Description:      strings.TrimSpace(req.Description),
	}

	tgtRes, err := s.AdminUpsertTarget(ctx, actor, tgtInput, false)
	if err != nil {
		return DBAddResponse{}, err
	}
	actions["target"] = tgtRes.Action

	detail, err := s.ResolveTarget(ctx, tgtRes.Item.Ref, "")
	if err != nil {
		return DBAddResponse{}, err
	}
	overall := tgtRes.Action
	if overall == "unchanged" && (actions["system"] != "unchanged" || actions["credential"] != "unchanged" || actions["instance"] != "unchanged") {
		overall = "updated"
	}

	summary := SummarizeTarget(detail)
	resp := DBAddResponse{
		DryRun:         false,
		Status:         overall,
		AccessLevel:    summarizeTargetAccessLevel(detail.Target.ROCredentialID, detail.Target.RWCredentialID, summary.Writable),
		Target:         summary,
		Actions:        actions,
		MissingSecrets: missingSecrets,
	}

	if req.Test {
		if len(missingSecrets) > 0 {
			resp.Warnings = append(resp.Warnings, fmt.Sprintf("Live connectivity test skipped because credential %q has no secret stored yet.", missingSecrets[0].Name))
		} else {
			ping := s.PingTarget(ctx, detail)
			resp.Ping = &ping
			if !ping.Reachable {
				resp.Warnings = append(resp.Warnings, fmt.Sprintf("Target saved, but connectivity probe failed: %s", ping.Error))
			}
		}
	}
	return resp, nil
}

func countCredentialReferences(credID string, targets []types.Target, nets []types.NetworkProfile) int {
	count := 0
	for _, t := range targets {
		if t.ROCredentialID == credID || t.RWCredentialID == credID {
			count++
		}
	}
	for _, n := range nets {
		if n.BastionCredentialID == credID {
			count++
		}
	}
	return count
}

func uniqueInstanceName(base string, existing []types.Instance) string {
	used := make(map[string]bool, len(existing))
	for _, item := range existing {
		used[strings.ToLower(item.Name)] = true
	}
	if !used[strings.ToLower(base)] {
		return base
	}
	for i := 2; ; i++ {
		cand := fmt.Sprintf("%s-%d", base, i)
		if !used[strings.ToLower(cand)] {
			return cand
		}
	}
}

func uniqueCredentialName(base string, existing []types.CredentialProfile) string {
	used := make(map[string]bool, len(existing))
	for _, item := range existing {
		used[strings.ToLower(item.Name)] = true
	}
	if !used[strings.ToLower(base)] {
		return base
	}
	for i := 2; ; i++ {
		cand := fmt.Sprintf("%s-%d", base, i)
		if !used[strings.ToLower(cand)] {
			return cand
		}
	}
}

// AdminApplyTopology previews (--dry-run) or atomically imports a TopologyBundle and flags missing Keychain secrets.
func (s *Service) AdminApplyTopology(ctx context.Context, actor string, bundle types.TopologyBundle, dryRun bool) (types.TopologyImportResult, error) {
	actor = s.effectiveActor(ctx, actor)
	if s.IsServerMode() {
		p := rbac.PrincipalFromContext(ctx)
		if err := rbac.Authorize(p, rbac.ActionTopologyWrite, rbac.ResourceScope{}); err != nil {
			return types.TopologyImportResult{}, err
		}
		if bundle.GlobalSecurity != nil {
			if err := rbac.Authorize(p, rbac.ActionGlobalSecurityWrite, rbac.ResourceScope{}); err != nil {
				return types.TopologyImportResult{}, err
			}
		}
		if len(bundle.Environments) > 0 {
			if err := rbac.Authorize(p, rbac.ActionEnvWrite, rbac.ResourceScope{}); err != nil {
				return types.TopologyImportResult{}, err
			}
		}
		for _, np := range bundle.NetworkProfiles {
			if err := validateProxyURL(np.ProxyURL, true); err != nil {
				return types.TopologyImportResult{}, err
			}
		}
		for _, cp := range bundle.CredentialProfiles {
			if err := s.validateServerCred(ctx, cp); err != nil {
				return types.TopologyImportResult{}, err
			}
		}
		for _, inst := range bundle.Instances {
			if classify.CanonicalEngine(inst.Engine) == "sqlite" && !s.ServerConfig().AllowSQLiteTargets {
				return types.TopologyImportResult{}, fmt.Errorf("forbidden: sqlite targets are disabled in server mode")
			}
		}
	}
	if dryRun {
		res, err := s.store.PlanTopologyImport(ctx, bundle)
		if err != nil {
			return res, err
		}
		res.MissingSecrets = s.missingSecretsForTopologyPlan(ctx, bundle)
		return res, nil
	}
	res, err := s.store.ImportTopologyWithResult(ctx, actor, bundle)
	if err != nil {
		return res, err
	}
	var credIDs []string
	for _, cp := range bundle.CredentialProfiles {
		if resolved, rErr := s.store.ResolveCredentialProfile(ctx, firstNonEmpty(cp.ID, cp.Name)); rErr == nil {
			credIDs = append(credIDs, resolved.ID)
		}
	}
	if len(credIDs) > 0 {
		res.MissingSecrets = s.BuildMissingSecrets(ctx, credIDs)
	}
	if res.Status == "applied" {
		s.InvalidateCatalogPools("topology", "")
	}
	return res, nil
}

func (s *Service) missingSecretsForTopologyPlan(ctx context.Context, b types.TopologyBundle) []types.MissingSecretInfo {
	var out []types.MissingSecretInfo
	for _, cp := range b.CredentialProfiles {
		kind := cp.Kind
		if kind == "" {
			kind = types.CredKeychain
		}
		if kind != types.CredKeychain {
			continue
		}
		acc := cp.AccessLevel
		if acc == "" {
			acc = types.AccessReadOnly
		}
		if existing, err := s.store.ResolveCredentialProfile(ctx, firstNonEmpty(cp.ID, cp.Name)); err == nil {
			if s.hasCredentialSecret(ctx, existing) {
				continue
			}
			out = append(out, types.MissingSecretInfo{
				ID:          existing.ID,
				Name:        existing.Name,
				Username:    firstNonEmpty(cp.Username, existing.Username),
				AccessLevel: acc,
				SetupURL:    s.CredentialSetupURL(existing.ID),
			})
			continue
		}
		out = append(out, types.MissingSecretInfo{
			ID:          cp.ID,
			Name:        cp.Name,
			Username:    cp.Username,
			AccessLevel: acc,
		})
	}
	return out
}
