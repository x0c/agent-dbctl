package approval

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/x0c/agent-dbctl/internal/audit"
	"github.com/x0c/agent-dbctl/internal/types"
)

const (
	defaultNtfyTimeout = 5 * time.Second
	maxNtfyTimeout     = 30 * time.Second
	maxNtfySQLRunes    = 240
)

// Notifier fans out out-of-band approval notifications without blocking or replacing the primary ApprovalProvider.
type Notifier interface {
	Name() string
	NotifyRequested(ctx context.Context, req SubmissionRequest, reviewURL string) error
	NotifyResolved(ctx context.Context, app types.ApprovalRequest) error
}

// NtfyConfig configures an ntfy-compatible JSON notification endpoint.
type NtfyConfig struct {
	EndpointURL string
	BearerToken string
	Timeout     time.Duration
}

// NtfyNotifier posts redacted, token-free approval notifications in ntfy-compatible JSON format.
type NtfyNotifier struct {
	endpointURL string
	bearerToken string
	client      *http.Client
}

// ValidateNtfyURL requires HTTPS for remote endpoints and allows HTTP strictly for loopback hosts.
func ValidateNtfyURL(raw string) (string, error) {
	return ValidateWebhookURL(raw)
}

// NewNtfyNotifier validates config and constructs an NtfyNotifier.
func NewNtfyNotifier(cfg NtfyConfig) (*NtfyNotifier, error) {
	validURL, err := ValidateNtfyURL(cfg.EndpointURL)
	if err != nil {
		return nil, fmt.Errorf("invalid ntfy URL: %w", err)
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultNtfyTimeout
	}
	if timeout > maxNtfyTimeout {
		timeout = maxNtfyTimeout
	}
	return &NtfyNotifier{
		endpointURL: validURL,
		bearerToken: strings.TrimSpace(cfg.BearerToken),
		client: &http.Client{
			Timeout: timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

func (n *NtfyNotifier) Name() string {
	return "ntfy"
}

func (n *NtfyNotifier) NotifyRequested(ctx context.Context, req SubmissionRequest, reviewURL string) error {
	env := strings.TrimSpace(req.Operation.EnvironmentCode)
	risk := strings.TrimSpace(string(req.Operation.RiskLevel))
	target := strings.TrimSpace(req.Operation.TargetRef)

	title := fmt.Sprintf("[agent-dbctl] Approval required: %s", target)
	if env != "" {
		title = fmt.Sprintf("%s (%s)", title, env)
	}
	if len(req.Operation.MatchedRules) > 0 && strings.TrimSpace(req.Operation.MatchedRules[0].ConfirmTitle) != "" {
		title = fmt.Sprintf("%s · %s", title, strings.TrimSpace(req.Operation.MatchedRules[0].ConfirmTitle))
	}

	lines := make([]string, 0, 4)
	if reason := strings.TrimSpace(req.Operation.Reason); reason != "" {
		lines = append(lines, "Reason: "+reason)
	}
	if actor := strings.TrimSpace(req.Operation.Actor); actor != "" {
		lines = append(lines, "Actor: "+actor)
	}
	if risk != "" || len(req.Operation.TriggerReasons) > 0 {
		riskLine := "Risk: " + risk
		if len(req.Operation.TriggerReasons) > 0 {
			riskLine += " (" + strings.Join(req.Operation.TriggerReasons, ", ") + ")"
		}
		lines = append(lines, riskLine)
	}
	redacted := req.Operation.QueryRedacted
	if redacted == "" {
		redacted = audit.RedactQuery(req.Operation.QueryText)
	}
	singleLine := strings.Join(strings.Fields(redacted), " ")
	if singleLine != "" {
		lines = append(lines, "Query: "+truncateRunes(singleLine, maxNtfySQLRunes))
	}

	priority := 4
	if strings.EqualFold(env, "prod") || strings.EqualFold(env, "strict") ||
		strings.EqualFold(risk, "high") || strings.EqualFold(risk, "critical") {
		priority = 5
	}

	tags := make([]string, 0, 3)
	tags = append(tags, "agent-dbctl")
	if env != "" {
		tags = append(tags, env)
	}
	if risk != "" {
		tags = append(tags, risk)
	}

	payload := map[string]any{
		"title":    title,
		"message":  strings.Join(lines, "\n"),
		"priority": priority,
		"tags":     tags,
	}
	if cleanURL := SanitizeTicketURL(reviewURL); cleanURL != "" {
		payload["click"] = cleanURL
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	reqCtx := ctx
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		reqCtx, cancel = context.WithTimeout(ctx, n.client.Timeout)
		defer cancel()
	}
	httpReq, err := http.NewRequestWithContext(reqCtx, http.MethodPost, n.endpointURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if n.bearerToken != "" {
		httpReq.Header.Set("Authorization", "Bearer "+n.bearerToken)
	}
	resp, err := n.client.Do(httpReq)
	if err != nil {
		return fmt.Errorf("ntfy notification failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("ntfy returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return nil
}

func (n *NtfyNotifier) NotifyResolved(_ context.Context, _ types.ApprovalRequest) error {
	return nil
}

func truncateRunes(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	if max <= 1 {
		return string(r[:max])
	}
	return string(r[:max-1]) + "…"
}
