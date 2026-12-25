package daemon

import (
	"context"
	"fmt"
	"net/url"
	"strings"

	"github.com/x0c/agent-dbctl/internal/rbac"
	"github.com/x0c/agent-dbctl/internal/secrets"
	"github.com/x0c/agent-dbctl/internal/types"
)

// AdminMutationResult wraps an idempotent catalog or policy mutation outcome.
type AdminMutationResult[T any] struct {
	DryRun         bool                      `json:"dry_run"`
	Status         string                    `json:"status"` // planned | created | updated | unchanged
	Action         string                    `json:"action,omitempty"`
	Item           T                         `json:"item"`
	MissingSecrets []types.MissingSecretInfo `json:"missing_secrets,omitempty"`
	Warnings       []string                  `json:"warnings,omitempty"`
}

// CredentialUpsertRequest carries metadata and optional write-only secret instructions.
type CredentialUpsertRequest struct {
	types.CredentialProfile
	SecretValue    string `json:"secret_value,omitempty"`
	SecretProvided bool   `json:"secret_provided,omitempty"`
	ClearSecret    bool   `json:"clear_secret,omitempty"`
	DryRun         bool   `json:"dry_run,omitempty"`
}

// DBAddRequest configures one-shot database onboarding via DSN and/or explicit fields.
type DBAddRequest struct {
	DSN                   string               `json:"dsn,omitempty"`
	InlinePasswordWarning bool                 `json:"inline_password_warning,omitempty"`
	Engine                string               `json:"engine,omitempty"`
	Host                  string               `json:"host,omitempty"`
	Port                  int                  `json:"port,omitempty"`
	Database              string               `json:"database,omitempty"`
	TLSMode               string               `json:"tls_mode,omitempty"`
	Params                map[string]string    `json:"params,omitempty"`
	Ref                   string               `json:"ref,omitempty"`
	Alias                 string               `json:"alias,omitempty"`
	System                string               `json:"system,omitempty"`
	SystemName            string               `json:"system_name,omitempty"`
	LinkedSystemIDs       []string             `json:"linked_system_ids,omitempty"`
	WorkspaceCWD          string               `json:"workspace_cwd,omitempty"`
	WorkspacePaths        []string             `json:"workspace_paths,omitempty"`
	WorkspaceGitRemotes   []string             `json:"workspace_git_remotes,omitempty"`
	GitRemotes            []string             `json:"git_remotes,omitempty"`
	NoWorkspace           bool                 `json:"no_workspace,omitempty"`
	Env                   string               `json:"env,omitempty"`
	SafetyTier            types.SafetyTier     `json:"safety_tier,omitempty"`
	Instance              string               `json:"instance,omitempty"`
	Role                  types.InstanceRole   `json:"role,omitempty"`
	Network               string               `json:"network,omitempty"`
	User                  string               `json:"user,omitempty"`
	CredName              string               `json:"cred_name,omitempty"`
	CredKind              types.CredentialKind `json:"cred_kind,omitempty"`
	AccessLevel           types.AccessLevel    `json:"access_level,omitempty"`
	ROCred                string               `json:"ro_cred,omitempty"`
	RWCred                string               `json:"rw_cred,omitempty"`
	EnvVarName            string               `json:"env_var_name,omitempty"`
	ExecCommand           string               `json:"exec_command,omitempty"`
	SecretValue           string               `json:"secret_value,omitempty"`
	SecretProvided        bool                 `json:"secret_provided,omitempty"`
	Status                types.TargetStatus   `json:"status,omitempty"`
	ScanReadMode          types.ScanReadMode   `json:"scan_read_mode,omitempty"`
	Description           string               `json:"description,omitempty"`
	DryRun                bool                 `json:"dry_run,omitempty"`
	Test                  bool                 `json:"test,omitempty"`
}

// DBUpdateRequest updates an existing database target and its linked connection/credential fields cohesively.
type DBUpdateRequest struct {
	Ref              string               `json:"ref,omitempty"`
	Alias            string               `json:"alias"`
	Description      string               `json:"description"`
	Status           types.TargetStatus   `json:"status,omitempty"`
	System           string               `json:"system,omitempty"`
	SystemName       string               `json:"system_name,omitempty"`
	LinkedSystemIDs  []string             `json:"linked_system_ids"`
	Env              string               `json:"env,omitempty"`
	Database         string               `json:"database"`
	InstanceID       string               `json:"instance_id,omitempty"`
	Engine           string               `json:"engine,omitempty"`
	Host             string               `json:"host,omitempty"`
	Port             int                  `json:"port,omitempty"`
	Network          string               `json:"network"`
	TLSMode          string               `json:"tls_mode,omitempty"`
	ConnectionEdited bool                 `json:"connection_edited,omitempty"`
	CredentialMode   string               `json:"credential_mode,omitempty"` // "inline" | "existing"
	User             string               `json:"user,omitempty"`
	AccessLevel      types.AccessLevel    `json:"access_level,omitempty"`
	SecretValue      string               `json:"secret_value,omitempty"`
	SecretProvided   bool                 `json:"secret_provided,omitempty"`
	ROCred           string               `json:"ro_cred"`
	RWCred           string               `json:"rw_cred"`
	Test             bool                 `json:"test,omitempty"`
}

// DBAddResponse summarizes the created/updated/reused catalog entities for `db add`.
type DBAddResponse struct {
	DryRun         bool                      `json:"dry_run"`
	Status         string                    `json:"status"` // planned | created | updated | unchanged
	AccessLevel    string                    `json:"access_level,omitempty"`
	Target         types.TargetSummary       `json:"target"`
	Actions        map[string]string         `json:"actions"`
	MissingSecrets []types.MissingSecretInfo `json:"missing_secrets,omitempty"`
	Ping           *types.PingResult         `json:"ping,omitempty"`
	Warnings       []string                  `json:"warnings,omitempty"`
	NextCommands   []string                  `json:"next_commands,omitempty"`
}

// OrphanResource identifies an unreferenced instance, credential, or custom environment left after deletion.
type OrphanResource struct {
	Kind    string `json:"kind"`
	ID      string `json:"id"`
	Name    string `json:"name"`
	Command string `json:"command"`
}

// TargetDeleteResult summarizes a deleted target and any newly orphaned catalog assets.
type TargetDeleteResult struct {
	Deleted      bool             `json:"deleted"`
	Target       string           `json:"target"`
	Orphans      []OrphanResource `json:"orphans,omitempty"`
	Hint         string           `json:"hint,omitempty"`
	NextCommands []string         `json:"next_commands,omitempty"`
}

// BuildMissingSecrets lists keychain credentials from the provided IDs (or all credentials if empty) missing a secret.
func (s *Service) BuildMissingSecrets(ctx context.Context, filterIDs []string) []types.MissingSecretInfo {
	creds, err := s.store.ListCredentialProfiles(ctx)
	if err != nil {
		return nil
	}
	var allowed map[string]bool
	if len(filterIDs) > 0 {
		allowed = make(map[string]bool, len(filterIDs))
		for _, id := range filterIDs {
			if id != "" {
				allowed[id] = true
			}
		}
	}
	var out []types.MissingSecretInfo
	for _, cp := range creds {
		if allowed != nil && !allowed[cp.ID] {
			continue
		}
		if cp.Kind != types.CredKeychain {
			continue
		}
		if s.hasCredentialSecret(ctx, cp) {
			continue
		}
		out = append(out, types.MissingSecretInfo{
			ID:          cp.ID,
			Name:        cp.Name,
			Username:    cp.Username,
			AccessLevel: cp.AccessLevel,
			SetupURL:    s.CredentialSetupURL(cp.ID),
		})
	}
	return out
}

func (s *Service) scopeForScopedResource(ctx context.Context, scopeType, scopeID string) rbac.ResourceScope {
	switch strings.ToLower(strings.TrimSpace(scopeType)) {
	case "system":
		if scopeID == "" {
			return rbac.ResourceScope{}
		}
		if sys, err := s.store.ResolveSystem(ctx, scopeID); err == nil {
			return rbac.ResourceScope{SystemID: sys.ID, SystemSlug: sys.Slug}
		}
		return rbac.ResourceScope{SystemID: scopeID, SystemSlug: scopeID}
	case "env":
		return rbac.ResourceScope{EnvironmentCode: scopeID}
	case "target":
		if tgt, err := s.store.ResolveTargetRecord(ctx, scopeID); err == nil {
			return rbac.ResourceScope{
				SystemID:        tgt.OwnerSystemID,
				LinkedSystemIDs: tgt.LinkedSystemIDs,
				EnvironmentCode: tgt.EnvironmentCode,
			}
		}
		return rbac.ResourceScope{}
	default:
		return rbac.ResourceScope{}
	}
}

func (s *Service) authorizeScopedWrite(ctx context.Context, action rbac.Action, scopeType, scopeID string) error {
	if !s.IsServerMode() {
		return nil
	}
	return rbac.Authorize(rbac.PrincipalFromContext(ctx), action, s.scopeForScopedResource(ctx, scopeType, scopeID))
}

func validateProxyURL(raw string, serverMode bool) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return fmt.Errorf("invalid proxy_url %q: %w", raw, err)
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https", "socks5", "socks5h":
	default:
		return fmt.Errorf("invalid proxy_url scheme %q (expected http, https, socks5, or socks5h)", u.Scheme)
	}
	if serverMode && u.User != nil {
		return fmt.Errorf("forbidden: inline credentials in proxy_url are disallowed in server mode; bind a credential profile instead")
	}
	return nil
}

func (s *Service) validateServerCred(ctx context.Context, cp types.CredentialProfile) error {
	if !s.IsServerMode() {
		return nil
	}
	if err := s.authorizeScopedWrite(ctx, rbac.ActionCredentialWrite, cp.ScopeType, cp.ScopeID); err != nil {
		return err
	}
	switch cp.Kind {
	case types.CredEnvRef:
		if err := rbac.Authorize(rbac.PrincipalFromContext(ctx), rbac.ActionCredentialExecWrite, rbac.ResourceScope{}); err != nil {
			return err
		}
		if err := secrets.ValidateServerEnvVar(cp.EnvVarName, s.secretPolicy); err != nil {
			return err
		}
	case types.CredExecProvider:
		if err := rbac.Authorize(rbac.PrincipalFromContext(ctx), rbac.ActionCredentialExecWrite, rbac.ResourceScope{}); err != nil {
			return err
		}
		if err := secrets.ValidateServerExecCommand(cp.ExecCommand, s.secretPolicy); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) validateServerTargetBindings(ctx context.Context, tgt types.Target) error {
	if !s.IsServerMode() {
		return nil
	}
	p := rbac.PrincipalFromContext(ctx)
	if rbac.IsPlatformAdmin(p) {
		return nil
	}
	if tgt.InstanceID != "" {
		inst, err := s.store.GetInstance(ctx, tgt.InstanceID)
		if err == nil && inst.ScopeType == "system" && inst.ScopeID != tgt.OwnerSystemID {
			return fmt.Errorf("forbidden: cannot bind instance %q belonging to another system", inst.Name)
		}
	}
	for _, credID := range []string{tgt.ROCredentialID, tgt.RWCredentialID} {
		if credID == "" {
			continue
		}
		cp, err := s.store.ResolveCredentialProfile(ctx, credID)
		if err == nil && cp.ScopeType == "system" && cp.ScopeID != tgt.OwnerSystemID {
			return fmt.Errorf("forbidden: cannot bind credential %q belonging to another system", cp.Name)
		}
	}
	if tgt.EnvironmentCode != "" && (tgt.ROCredentialID != "" || tgt.RWCredentialID != "") {
		if env, err := s.store.ResolveEnvironment(ctx, tgt.EnvironmentCode); err == nil && env.SafetyTier == types.SafetyTierYOLO {
			allTargets, _ := s.store.ListTargets(ctx)
			allEnvs, _ := s.store.ListEnvironments(ctx)
			envTiers := make(map[string]types.SafetyTier, len(allEnvs))
			for _, e := range allEnvs {
				envTiers[e.Code] = e.SafetyTier
			}
			for _, other := range allTargets {
				if other.ID == tgt.ID || envTiers[other.EnvironmentCode] != types.SafetyTierStrict {
					continue
				}
				if (tgt.ROCredentialID != "" && (other.ROCredentialID == tgt.ROCredentialID || other.RWCredentialID == tgt.ROCredentialID)) ||
					(tgt.RWCredentialID != "" && (other.ROCredentialID == tgt.RWCredentialID || other.RWCredentialID == tgt.RWCredentialID)) {
					return fmt.Errorf("forbidden: credential is bound to a strict target %q and cannot be reused on a yolo target without platform_admin", other.Ref)
				}
			}
		}
	}
	return nil
}
