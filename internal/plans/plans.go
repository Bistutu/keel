package plans

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Bistutu/keel/internal/catalog"
	"github.com/Bistutu/keel/internal/diff"
	"github.com/Bistutu/keel/internal/model"
	"github.com/Bistutu/keel/internal/store"
)

const (
	defaultPlanTTLSeconds = 24 * 60 * 60
	minPlanTTLSeconds     = 60
	maxPlanTTLSeconds     = 7 * 24 * 60 * 60
	maxBatchSteps         = 10
	absentSentinel        = "ABSENT"
	minDeadmanFloor       = 15 * time.Second
)

var (
	ErrPlanNotPending               = errors.New("plan is not pending")
	ErrPlanExpired                  = errors.New("plan has expired")
	ErrPlanInvalid                  = errors.New("cannot approve a plan that failed dry-run validation")
	ErrPlanConflict                 = errors.New("plan precondition conflict: target changed since proposal")
	ErrHighRiskConfirmationRequired = errors.New("high-risk plan requires confirm_high_risk=true")
)

// Narrow manager interfaces keep internal/plans decoupled from concrete Wave 2B
// refactors in proxy, runtime, and firewall while staying type-safe.
type SiteManager interface {
	PreviewSite(s model.Site, action string) (model.PreviewResult, error)
	SaveSite(s model.Site, author, source string) (model.Site, model.Revision, model.PreviewResult, error)
	DeleteSite(name, author, source string) (model.Revision, error)
}

type RuntimeManager interface {
	PreviewStack(s model.Stack, action string) (model.PreviewResult, error)
	SaveStack(s model.Stack, author, source string) (model.Stack, model.Revision, error)
	DeleteStack(name, author, source string) (model.Revision, error)
	PreviewService(s model.ServiceSpec, action string) (model.PreviewResult, error)
	SaveService(s model.ServiceSpec, author, source string) (model.ServiceSpec, model.Revision, error)
	DeleteService(name, author, source string) (model.Revision, error)
}

type FirewallManager interface {
	GetState() (model.FirewallState, error)
	Preview(next model.FirewallState) (model.PreviewResult, error)
}

// Optional capability interfaces resolved via type assertion.
type firewallApplierInt interface {
	Apply(next model.FirewallState, expectedRevision int, author, source string, deadmanDuration time.Duration) (model.FirewallState, model.Revision, model.DeadmanStatus, error)
}
type firewallApplierIntWithPrev interface {
	Apply(next model.FirewallState, expectedRevision int, author, source string, deadmanDuration time.Duration) (model.FirewallState, model.Revision, model.Revision, model.DeadmanStatus, error)
}
type firewallApplierInt64 interface {
	Apply(next model.FirewallState, expectedRevision int64, author, source string, deadmanDuration time.Duration) (model.FirewallState, model.Revision, model.DeadmanStatus, error)
}
type configReconciler interface {
	ReconcileRenderedConfig(author, source string) error
}
type siteGetter interface {
	GetSite(name string) (model.Site, error)
}
type stackGetter interface {
	GetStack(name string) (model.Stack, error)
}
type serviceGetter interface {
	GetService(name string) (model.ServiceSpec, error)
}

type StepRequest struct {
	ResourceType    string          `json:"resource_type"` // site|stack|service|firewall|catalog|rollback|file|adopt_drift
	ResourceName    string          `json:"resource_name"`
	Action          string          `json:"action,omitempty"` // create|update|delete|rollback|adopt
	Payload         json.RawMessage `json:"payload,omitempty"`
	TargetPath      string          `json:"target_path,omitempty"`
	ProposedContent string          `json:"proposed_content,omitempty"`
}

type CreateRequest struct {
	Title           string          `json:"title"`
	Rationale       string          `json:"rationale,omitempty"`
	Source          string          `json:"source,omitempty"` // "manual" | "mcp" | "api"
	Author          string          `json:"author,omitempty"`
	ResourceType    string          `json:"resource_type,omitempty"`
	ResourceName    string          `json:"resource_name,omitempty"`
	Action          string          `json:"action,omitempty"`
	Payload         json.RawMessage `json:"payload,omitempty"`
	TargetPath      string          `json:"target_path,omitempty"`
	ProposedContent string          `json:"proposed_content,omitempty"`
	Steps           []StepRequest   `json:"steps,omitempty"`
	TTLSeconds      int             `json:"ttl_seconds,omitempty"`
}

type ApproveOptions struct {
	ConfirmHighRisk bool
}

// PlanSummary is a compact, low-token projection for MCP/UI list endpoints.
type PlanSummary struct {
	ID           string     `json:"id"`
	Title        string     `json:"title"`
	Source       string     `json:"source"`
	Author       string     `json:"author"`
	ResourceType string     `json:"resource_type"`
	ResourceName string     `json:"resource_name"`
	Action       string     `json:"action"`
	Risk         string     `json:"risk"`
	RiskReasons  []string   `json:"risk_reasons,omitempty"`
	Status       string     `json:"status"`
	StepCount    int        `json:"step_count"`
	ValidationOK bool       `json:"validation_ok"`
	DiffAdded    int        `json:"diff_added"`
	DiffRemoved  int        `json:"diff_removed"`
	ExpiresAt    *time.Time `json:"expires_at,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
	DecidedAt    *time.Time `json:"decided_at,omitempty"`
	DecidedBy    string     `json:"decided_by,omitempty"`
}

type rollbackEntry struct {
	StepIndex     int    `json:"step_index"`
	Path          string `json:"path"`
	Target        string `json:"target"`
	ResourceType  string `json:"resource_type,omitempty"`
	ResourceName  string `json:"resource_name,omitempty"`
	ExistedBefore bool   `json:"existed_before"`
	BeforeContent string `json:"before_content,omitempty"`
	BeforeSHA256  string `json:"before_sha256,omitempty"`
	BeforeRevID   string `json:"before_rev_id,omitempty"`
	AppliedRevID  string `json:"applied_rev_id,omitempty"`
}

type preparedStep struct {
	step       model.PlanStep
	preview    model.PreviewResult
	risk       string
	reasons    []string
	envVault   map[string]string
	fwRevision int
}

type Manager struct {
	mu         sync.Mutex
	store      *store.Store
	proxy      SiteManager
	runtime    RuntimeManager
	firewall   FirewallManager
	alertRules AlertRuleApplier
	schedules  ScheduleApplier
	hosts      HostsApplier

	cacheLoaded  bool
	cacheDirMod  time.Time
	cachedPlans  []model.Plan
	summaries    []PlanSummary
	pendingCount int
}

func New(st *store.Store, p SiteManager, rt RuntimeManager, fw FirewallManager) *Manager {
	return &Manager{store: st, proxy: p, runtime: rt, firewall: fw}
}

func (m *Manager) Create(req CreateRequest) (model.Plan, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if req.Source == "" {
		req.Source = "api"
	}
	if req.Author == "" {
		req.Author = "unknown"
	}

	stepReqs := req.Steps
	isBatch := len(stepReqs) > 0
	if !isBatch {
		stepReqs = []StepRequest{{
			ResourceType:    req.ResourceType,
			ResourceName:    req.ResourceName,
			Action:          defaultStr(req.Action, "update"),
			Payload:         req.Payload,
			TargetPath:      req.TargetPath,
			ProposedContent: req.ProposedContent,
		}}
	}
	if len(stepReqs) > maxBatchSteps {
		return model.Plan{}, fmt.Errorf("batch plan supports at most %d steps (got %d)", maxBatchSteps, len(stepReqs))
	}

	// Prevent duplicate conflicting targets inside one batch.
	seenTargets := make(map[string]int, len(stepReqs))
	prepared := make([]preparedStep, 0, len(stepReqs))
	for i, sr := range stepReqs {
		ps, err := m.prepareStepLocked(sr)
		if err != nil {
			return model.Plan{}, fmt.Errorf("step %d: %w", i, err)
		}
		targetKey := ps.step.ResourceType + ":" + ps.step.ResourceName
		if ps.step.TargetPath != "" {
			targetKey = ps.step.TargetPath
		}
		if prevIdx, dup := seenTargets[targetKey]; dup {
			return model.Plan{}, fmt.Errorf("batch contains conflicting steps (%d and %d) targeting %s", prevIdx, i, targetKey)
		}
		seenTargets[targetKey] = i
		prepared = append(prepared, ps)
	}

	now := time.Now().UTC()
	ttlSec := req.TTLSeconds
	if ttlSec <= 0 {
		ttlSec = defaultPlanTTLSeconds
	} else if ttlSec < minPlanTTLSeconds {
		ttlSec = minPlanTTLSeconds
	} else if ttlSec > maxPlanTTLSeconds {
		ttlSec = maxPlanTTLSeconds
	}
	exp := now.Add(time.Duration(ttlSec) * time.Second)

	planID := store.NewID("plan")
	plan := model.Plan{
		ID:        planID,
		Rationale: strings.TrimSpace(req.Rationale),
		Source:    req.Source,
		Author:    req.Author,
		Status:    "pending",
		Risk:      "low",
		ExpiresAt: &exp,
		CreatedAt: now,
	}

	var combinedDiff strings.Builder
	var equiv []string
	var valMsgs []string
	var riskReasons []string
	validAll := true
	steps := make([]model.PlanStep, 0, len(prepared))

	for i, ps := range prepared {
		if len(ps.envVault) > 0 {
			rawEnv, _ := json.Marshal(ps.envVault)
			if err := m.store.SetSecret(planEnvSecretKey(planID, i), string(rawEnv)); err != nil {
				m.cleanupPlanSecretsLocked(planID, i)
				return model.Plan{}, fmt.Errorf("vault stack env secrets: %w", err)
			}
		}
		steps = append(steps, ps.step)
		if !ps.preview.Valid {
			validAll = false
		}
		valMsgs = appendUnique(valMsgs, ps.preview.Messages...)
		equiv = appendUnique(equiv, ps.preview.EquivalentCommands...)
		plan.Risk = maxRisk(plan.Risk, ps.risk)
		riskReasons = appendUnique(riskReasons, ps.reasons...)
		if ps.step.Diff != "" {
			if combinedDiff.Len() > 0 {
				combinedDiff.WriteString("\n")
			}
			combinedDiff.WriteString(ps.step.Diff)
		}
		if ps.fwRevision > 0 {
			plan.ExpectedRevision = ps.fwRevision
		}
	}

	if isBatch && len(steps) >= 4 {
		plan.Risk = maxRisk(plan.Risk, "high")
		riskReasons = appendUnique(riskReasons, fmt.Sprintf("large multi-step batch (%d steps)", len(steps)))
	}

	if isBatch {
		plan.ResourceType = "batch"
		plan.ResourceName = fmt.Sprintf("%d-steps", len(steps))
		plan.Action = "update"
		plan.Steps = steps
		plan.TargetPath = steps[0].TargetPath
		plan.ExpectedBeforeSHA256 = steps[0].ExpectedBeforeSHA
	} else {
		first := steps[0]
		plan.ResourceType = first.ResourceType
		plan.ResourceName = first.ResourceName
		plan.Action = first.Action
		plan.TargetPath = first.TargetPath
		plan.ProposedContent = first.ProposedContent
		plan.Payload = first.Payload
		plan.ExpectedBeforeSHA256 = first.ExpectedBeforeSHA
		plan.Steps = steps
	}

	if strings.TrimSpace(req.Title) == "" {
		if isBatch {
			plan.Title = fmt.Sprintf("batch change (%d steps)", len(steps))
		} else {
			plan.Title = fmt.Sprintf("%s %s %s", plan.Action, plan.ResourceType, plan.ResourceName)
		}
	} else {
		plan.Title = strings.TrimSpace(req.Title)
	}
	plan.Diff = combinedDiff.String()
	plan.EquivalentCommands = equiv
	plan.ValidationOK = validAll
	plan.ValidationMessages = valMsgs
	plan.RiskReasons = riskReasons

	if err := m.saveLocked(plan); err != nil {
		m.cleanupPlanSecretsLocked(planID, len(prepared))
		return model.Plan{}, err
	}
	m.invalidateCacheLocked()

	_ = m.store.AppendAudit(model.AuditEvent{
		Actor:   plan.Author,
		Source:  plan.Source,
		Action:  "plan.create",
		Target:  plan.ResourceType + ":" + plan.ResourceName,
		Status:  "ok",
		Summary: fmt.Sprintf("created pending plan %s (%s, risk=%s, steps=%d)", plan.ID, plan.Title, plan.Risk, len(steps)),
		Metadata: map[string]string{
			"plan_id": plan.ID,
			"risk":    plan.Risk,
			"steps":   fmt.Sprintf("%d", len(steps)),
		},
	})
	return plan, nil
}

func (m *Manager) prepareStepLocked(sr StepRequest) (preparedStep, error) {
	action := strings.TrimSpace(sr.Action)
	if action == "" {
		action = "update"
	}
	name := strings.TrimSpace(sr.ResourceName)
	step := model.PlanStep{
		ResourceType: strings.TrimSpace(sr.ResourceType),
		ResourceName: name,
		Action:       action,
		Payload:      sr.Payload,
	}

	switch step.ResourceType {
	case "site":
		var s model.Site
		if len(sr.Payload) > 0 {
			if err := decodeStrictJSON(sr.Payload, &s); err != nil {
				return preparedStep{}, fmt.Errorf("invalid site payload: %w", err)
			}
		}
		if s.Name == "" {
			s.Name = name
		}
		step.ResourceName = s.Name
		if err := model.ValidateName(s.Name); err != nil {
			return preparedStep{}, err
		}
		prev, err := m.proxy.PreviewSite(s, action)
		if err != nil {
			return preparedStep{}, err
		}
		if action == "delete" {
			if g, ok := m.proxy.(siteGetter); ok {
				if _, gErr := g.GetSite(s.Name); errors.Is(gErr, store.ErrNotFound) {
					prev.Valid = false
					prev.Messages = appendUnique(prev.Messages, fmt.Sprintf("site %q does not exist", s.Name))
				}
			}
		}
		risk, reasons := assessSiteRisk(s, action, prev.Risk)
		step.TargetPath = prev.TargetPath
		step.ProposedContent = prev.After
		step.Diff = prev.Diff
		step.ExpectedBeforeSHA = m.fileHashOrAbsent(prev.TargetPath)
		return preparedStep{step: step, preview: prev, risk: risk, reasons: reasons}, nil

	case "stack":
		var s model.Stack
		if len(sr.Payload) > 0 {
			if err := decodeStrictJSON(sr.Payload, &s); err != nil {
				return preparedStep{}, fmt.Errorf("invalid stack payload: %w", err)
			}
		}
		if s.Name == "" {
			s.Name = name
		}
		step.ResourceName = s.Name
		if err := model.ValidateName(s.Name); err != nil {
			return preparedStep{}, err
		}
		prev, err := m.runtime.PreviewStack(s, action)
		if err != nil {
			return preparedStep{}, err
		}
		if action == "delete" {
			if g, ok := m.runtime.(stackGetter); ok {
				if _, gErr := g.GetStack(s.Name); errors.Is(gErr, store.ErrNotFound) {
					prev.Valid = false
					prev.Messages = appendUnique(prev.Messages, fmt.Sprintf("stack %q does not exist", s.Name))
				}
			}
		}
		var envVault map[string]string
		if len(s.Env) > 0 {
			envVault = make(map[string]string, len(s.Env))
			for k, v := range s.Env {
				envVault[k] = v
			}
		}
		sanitized, _ := sanitizeStackForStorage(s)
		step.Payload = marshalCompactJSON(sanitized)
		step.TargetPath = prev.TargetPath
		step.ProposedContent = redactDiffEnvLines(prev.After)
		step.Diff = redactDiffEnvLines(prev.Diff)
		step.ExpectedBeforeSHA = m.fileHashOrAbsent(prev.TargetPath)
		risk, reasons := assessStackRisk(s, action, prev.Risk)
		return preparedStep{step: step, preview: prev, risk: risk, reasons: reasons, envVault: envVault}, nil

	case "catalog":
		var req struct {
			TemplateID string            `json:"template_id"`
			Values     map[string]string `json:"values"`
		}
		if err := decodeStrictJSON(sr.Payload, &req); err != nil {
			return preparedStep{}, fmt.Errorf("invalid catalog payload: %w", err)
		}
		if req.TemplateID == "" {
			req.TemplateID = name
		}
		rendered, err := catalog.Render(req.TemplateID, req.Values)
		if err != nil {
			return preparedStep{}, fmt.Errorf("catalog render failed: %w", err)
		}
		stackName := name
		if stackName == "" {
			stackName = req.Values["app_name"]
		}
		if stackName == "" {
			stackName = req.TemplateID
		}
		if err := model.ValidateName(stackName); err != nil {
			return preparedStep{}, err
		}
		st := model.Stack{
			Name:        stackName,
			ComposeYAML: rendered.ComposeYAML,
			Env:         rendered.Env,
			Description: "Installed from catalog template " + req.TemplateID,
			Enabled:     true,
			AutoRestart: true,
		}
		prev, err := m.runtime.PreviewStack(st, "create")
		if err != nil {
			return preparedStep{}, err
		}
		prev.Messages = appendUnique(prev.Messages, rendered.Warnings...)
		var envVault map[string]string
		if len(st.Env) > 0 {
			envVault = make(map[string]string, len(st.Env))
			for k, v := range st.Env {
				envVault[k] = v
			}
		}
		sanitized, _ := sanitizeStackForStorage(st)
		step.ResourceType = "stack"
		step.ResourceName = stackName
		step.Action = "create"
		step.Payload = marshalCompactJSON(sanitized)
		step.TargetPath = prev.TargetPath
		step.ProposedContent = redactDiffEnvLines(prev.After)
		step.Diff = redactDiffEnvLines(prev.Diff)
		step.ExpectedBeforeSHA = m.fileHashOrAbsent(prev.TargetPath)
		risk, reasons := assessStackRisk(st, "create", prev.Risk)
		reasons = appendUnique(reasons, fmt.Sprintf("instantiates App Store template %q", req.TemplateID))
		return preparedStep{step: step, preview: prev, risk: risk, reasons: reasons, envVault: envVault}, nil

	case "service":
		var s model.ServiceSpec
		if len(sr.Payload) > 0 {
			if err := decodeStrictJSON(sr.Payload, &s); err != nil {
				return preparedStep{}, fmt.Errorf("invalid service payload: %w", err)
			}
		}
		if s.Name == "" {
			s.Name = name
		}
		step.ResourceName = s.Name
		if err := model.ValidateName(s.Name); err != nil {
			return preparedStep{}, err
		}
		prev, err := m.runtime.PreviewService(s, action)
		if err != nil {
			return preparedStep{}, err
		}
		if action == "delete" {
			if g, ok := m.runtime.(serviceGetter); ok {
				if _, gErr := g.GetService(s.Name); errors.Is(gErr, store.ErrNotFound) {
					prev.Valid = false
					prev.Messages = appendUnique(prev.Messages, fmt.Sprintf("service %q does not exist", s.Name))
				}
			}
		}
		risk, reasons := assessServiceRisk(s, action, prev.Risk)
		step.TargetPath = prev.TargetPath
		step.ProposedContent = prev.After
		step.Diff = prev.Diff
		step.ExpectedBeforeSHA = m.fileHashOrAbsent(prev.TargetPath)
		return preparedStep{step: step, preview: prev, risk: risk, reasons: reasons}, nil

	case "firewall":
		if len(sr.Payload) == 0 {
			return preparedStep{}, errors.New("firewall payload is required")
		}
		var fwState model.FirewallState
		if err := decodeStrictJSON(sr.Payload, &fwState); err != nil {
			return preparedStep{}, fmt.Errorf("invalid firewall payload: %w", err)
		}
		currFW, err := m.firewall.GetState()
		if err != nil {
			return preparedStep{}, err
		}
		prev, err := m.firewall.Preview(fwState)
		if err != nil {
			return preparedStep{}, err
		}
		risk, reasons := assessFirewallRisk(fwState, prev.Risk)
		step.ResourceName = defaultStr(name, "rules")
		step.Action = "update"
		step.TargetPath = prev.TargetPath
		step.ProposedContent = prev.After
		step.Diff = prev.Diff
		step.ExpectedBeforeSHA = m.fileHashOrAbsent(prev.TargetPath)
		return preparedStep{step: step, preview: prev, risk: risk, reasons: reasons, fwRevision: currFW.Revision}, nil

	case "rollback":
		rev, err := m.store.GetRevision(name)
		if err != nil {
			return preparedStep{}, fmt.Errorf("revision %q not found: %w", name, err)
		}
		if _, err := isPlanPathBlocked(rev.Path); err != nil {
			return preparedStep{}, err
		}
		targetContent, err := m.resolveRevisionRestoreContent(rev)
		if err != nil {
			return preparedStep{}, err
		}
		curr, _ := m.store.ReadFile(rev.Path)
		d := diff.Unified(rev.Path, curr, targetContent, 3)
		risk, reasons := classifyFileRisk(rev.Path)
		reasons = appendUnique(reasons, fmt.Sprintf("rolls back %s to snapshot %s", rev.Path, rev.ID))
		if rev.SHA256 == "" && rev.PrevSHA256 != "" {
			reasons = appendUnique(reasons, "restores deleted file from pre-delete snapshot")
		}
		step.Action = "rollback"
		step.TargetPath = rev.Path
		step.ProposedContent = sanitizePreviewText(rev.Path, targetContent)
		step.Diff = d
		step.ExpectedBeforeSHA = m.fileHashOrAbsent(rev.Path)
		prev := model.PreviewResult{
			Valid:              true,
			Messages:           []string{fmt.Sprintf("rollback %s to revision %s", rev.Path, rev.ID)},
			TargetPath:         rev.Path,
			Before:             curr,
			After:              targetContent,
			Diff:               d,
			EquivalentCommands: []string{"keel rollback " + rev.ID},
			Risk:               risk,
		}
		return preparedStep{step: step, preview: prev, risk: risk, reasons: reasons}, nil

	case "adopt_drift":
		target := strings.TrimSpace(sr.TargetPath)
		if target == "" {
			target = name
		}
		norm, err := isPlanPathBlocked(target)
		if err != nil {
			return preparedStep{}, err
		}
		if _, err := m.store.SafePath(norm); err != nil {
			return preparedStep{}, err
		}
		curr, err := m.store.ReadFile(norm)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return preparedStep{}, err
		}
		risk, reasons := classifyFileRisk(norm)
		reasons = appendUnique(reasons, "adopts manual out-of-band disk change into Keel revision manifest")
		step.Action = "adopt"
		step.ResourceName = norm
		step.TargetPath = norm
		step.ProposedContent = sanitizePreviewText(norm, curr)
		step.ExpectedBeforeSHA = m.fileHashOrAbsent(norm)
		prev := model.PreviewResult{
			Valid:              true,
			Messages:           []string{"adopt drift on " + norm},
			TargetPath:         norm,
			After:              curr,
			EquivalentCommands: []string{"keel drift adopt " + norm},
			Risk:               risk,
		}
		return preparedStep{step: step, preview: prev, risk: risk, reasons: reasons}, nil

	case "file":
		norm, err := isPlanPathBlocked(sr.TargetPath)
		if err != nil {
			return preparedStep{}, err
		}
		if _, err := m.store.SafePath(norm); err != nil {
			return preparedStep{}, err
		}
		before, _ := m.store.ReadFile(norm)
		after := sr.ProposedContent
		if action == "delete" {
			after = ""
		}
		d := diff.Unified(norm, before, after, 3)
		risk, reasons := classifyFileRisk(norm)
		if action == "delete" {
			risk = "high"
			reasons = appendUnique(reasons, "deletes file "+norm)
		}
		step.ResourceName = defaultStr(name, norm)
		step.TargetPath = norm
		step.ProposedContent = sanitizePreviewText(norm, after)
		step.Diff = d
		step.ExpectedBeforeSHA = m.fileHashOrAbsent(norm)
		prev := model.PreviewResult{
			Valid:      true,
			Messages:   []string{"path passed FilePolicy & DataDir jail checks"},
			TargetPath: norm,
			Before:     before,
			After:      after,
			Diff:       d,
			Risk:       risk,
		}
		return preparedStep{step: step, preview: prev, risk: risk, reasons: reasons}, nil

	case "alert_rule", "schedule", "hosts":
		return m.prepareExtendedStepLocked(sr, step)

	default:
		return preparedStep{}, fmt.Errorf("unsupported resource_type %q", step.ResourceType)
	}
}

func (m *Manager) List(statusFilter string) ([]model.Plan, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ensureSummaryCacheLocked()
	now := time.Now().UTC()
	out := make([]model.Plan, 0, len(m.cachedPlans))
	for _, cached := range m.cachedPlans {
		status := cached.Status
		if status == "pending" && cached.ExpiresAt != nil && now.After(*cached.ExpiresAt) {
			status = "expired"
		}
		if statusFilter != "" && statusFilter != "all" && status != statusFilter {
			continue
		}
		p := clonePlan(cached)
		p.Status = status
		out = append(out, p)
	}
	return out, nil
}

// ListSummaries returns compact low-token projections without Diff/ProposedContent/Payload.
func (m *Manager) ListSummaries(statusFilter string, limit int) ([]PlanSummary, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ensureSummaryCacheLocked()
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	now := time.Now().UTC()
	out := make([]PlanSummary, 0, min(len(m.summaries), limit))
	for _, s := range m.summaries {
		status := s.Status
		if status == "pending" && s.ExpiresAt != nil && now.After(*s.ExpiresAt) {
			status = "expired"
		}
		if statusFilter != "" && statusFilter != "all" && status != statusFilter {
			continue
		}
		cp := clonePlanSummary(s)
		cp.Status = status
		out = append(out, cp)
		if len(out) >= limit {
			break
		}
	}
	return out, nil
}

func (m *Manager) Get(id string) (model.Plan, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, err := m.getLocked(id)
	if err != nil {
		return model.Plan{}, err
	}
	if p.Status == "pending" && p.ExpiresAt != nil && time.Now().UTC().After(*p.ExpiresAt) {
		p.Status = "expired"
	}
	return p, nil
}

func (m *Manager) CountPending() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ensureSummaryCacheLocked()
	now := time.Now().UTC()
	count := 0
	for _, s := range m.summaries {
		if s.Status != "pending" {
			continue
		}
		if s.ExpiresAt != nil && now.After(*s.ExpiresAt) {
			continue
		}
		count++
	}
	return count
}

func (m *Manager) ensureSummaryCacheLocked() {
	dirAbs := filepath.Join(m.store.DataDir(), "plans")
	var dirMod time.Time
	if fi, err := os.Stat(dirAbs); err == nil {
		dirMod = fi.ModTime()
	}
	if m.cacheLoaded && dirMod.Equal(m.cacheDirMod) {
		return
	}
	entries, err := m.store.ListFiles("plans")
	if err != nil {
		m.cachedPlans = []model.Plan{}
		m.summaries = []PlanSummary{}
		m.pendingCount = 0
		m.cacheLoaded = true
		m.cacheDirMod = dirMod
		return
	}
	cachedPlans := make([]model.Plan, 0, len(entries))
	for _, e := range entries {
		if e.IsDir || !strings.HasSuffix(e.Name, ".json") || strings.HasSuffix(e.Name, ".rollback.json") {
			continue
		}
		raw, rErr := m.store.ReadFile(e.Path)
		if rErr != nil {
			continue
		}
		var p model.Plan
		if json.Unmarshal([]byte(raw), &p) != nil {
			continue
		}
		cachedPlans = append(cachedPlans, p)
	}
	sort.Slice(cachedPlans, func(i, j int) bool {
		if cachedPlans[i].CreatedAt.Equal(cachedPlans[j].CreatedAt) {
			return cachedPlans[i].ID > cachedPlans[j].ID
		}
		return cachedPlans[i].CreatedAt.After(cachedPlans[j].CreatedAt)
	})
	summaries := make([]PlanSummary, 0, len(cachedPlans))
	pending := 0
	for _, p := range cachedPlans {
		add, rem := diff.SummarizeStats(p.Diff)
		stepCount := len(p.Steps)
		if stepCount == 0 {
			stepCount = 1
		}
		if p.Status == "pending" {
			pending++
		}
		summaries = append(summaries, PlanSummary{
			ID:           p.ID,
			Title:        p.Title,
			Source:       p.Source,
			Author:       p.Author,
			ResourceType: p.ResourceType,
			ResourceName: p.ResourceName,
			Action:       p.Action,
			Risk:         p.Risk,
			RiskReasons:  p.RiskReasons,
			Status:       p.Status,
			StepCount:    stepCount,
			ValidationOK: p.ValidationOK,
			DiffAdded:    add,
			DiffRemoved:  rem,
			ExpiresAt:    p.ExpiresAt,
			CreatedAt:    p.CreatedAt,
			DecidedAt:    p.DecidedAt,
			DecidedBy:    p.DecidedBy,
		})
	}
	m.cachedPlans = cachedPlans
	m.summaries = summaries
	m.pendingCount = pending
	m.cacheLoaded = true
	m.cacheDirMod = dirMod
}

func (m *Manager) invalidateCacheLocked() {
	m.cacheLoaded = false
	m.cachedPlans = nil
	m.summaries = nil
}

func clonePlan(p model.Plan) model.Plan {
	cp := p
	if p.RiskReasons != nil {
		cp.RiskReasons = append([]string(nil), p.RiskReasons...)
	}
	if p.Payload != nil {
		cp.Payload = append(model.RawJSON(nil), p.Payload...)
	}
	if p.EquivalentCommands != nil {
		cp.EquivalentCommands = append([]string(nil), p.EquivalentCommands...)
	}
	if p.ValidationMessages != nil {
		cp.ValidationMessages = append([]string(nil), p.ValidationMessages...)
	}
	if p.Steps != nil {
		steps := make([]model.PlanStep, len(p.Steps))
		for i, st := range p.Steps {
			steps[i] = st
			if st.Payload != nil {
				steps[i].Payload = append(model.RawJSON(nil), st.Payload...)
			}
		}
		cp.Steps = steps
	}
	if p.ExpiresAt != nil {
		t := *p.ExpiresAt
		cp.ExpiresAt = &t
	}
	if p.DecidedAt != nil {
		t := *p.DecidedAt
		cp.DecidedAt = &t
	}
	return cp
}

func clonePlanSummary(s PlanSummary) PlanSummary {
	cp := s
	if s.RiskReasons != nil {
		cp.RiskReasons = append([]string(nil), s.RiskReasons...)
	}
	if s.ExpiresAt != nil {
		t := *s.ExpiresAt
		cp.ExpiresAt = &t
	}
	if s.DecidedAt != nil {
		t := *s.DecidedAt
		cp.DecidedAt = &t
	}
	return cp
}

// Approve applies a validated pending plan. High-risk plans require ApproveWithOptions.
func (m *Manager) Approve(id, actor, source string) (model.Plan, error) {
	return m.ApproveWithOptions(id, actor, source, ApproveOptions{})
}

// ApproveWithOptions performs TTL, risk-confirmation, TOCTOU precondition, and
// pre-change snapshot checks, applies all steps sequentially, and runs LIFO
// compensating rollback if any step fails mid-batch.
func (m *Manager) ApproveWithOptions(id, actor, source string, opts ApproveOptions) (model.Plan, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	plan, err := m.getLocked(id)
	if err != nil {
		return model.Plan{}, err
	}
	if plan.Status != "pending" {
		return model.Plan{}, fmt.Errorf("%w: plan %s is %s", ErrPlanNotPending, id, plan.Status)
	}
	now := time.Now().UTC()
	if plan.ExpiresAt != nil && now.After(*plan.ExpiresAt) {
		plan.Status = "expired"
		plan.DecidedAt = &now
		plan.DecidedBy = actor
		plan.ApplyError = ErrPlanExpired.Error()
		_ = m.saveLocked(plan)
		m.cleanupPlanSecretsLocked(plan.ID, max(len(plan.Steps), 1))
		m.invalidateCacheLocked()
		return plan, ErrPlanExpired
	}
	if !plan.ValidationOK {
		return model.Plan{}, ErrPlanInvalid
	}
	if strings.EqualFold(plan.Risk, "high") && !opts.ConfirmHighRisk && !plan.ConfirmHighRisk {
		return model.Plan{}, fmt.Errorf("%w: %s", ErrHighRiskConfirmationRequired, strings.Join(plan.RiskReasons, "; "))
	}

	steps := plan.Steps
	if len(steps) == 0 {
		steps = []model.PlanStep{{
			ResourceType:      plan.ResourceType,
			ResourceName:      plan.ResourceName,
			Action:            plan.Action,
			TargetPath:        plan.TargetPath,
			ProposedContent:   plan.ProposedContent,
			Payload:           plan.Payload,
			ExpectedBeforeSHA: plan.ExpectedBeforeSHA256,
		}}
	}

	// Pre-flight check ALL steps for protected-path violations and TOCTOU drift BEFORE mutating anything.
	for i, st := range steps {
		if isExtendedResourceType(st.ResourceType) {
			if err := m.extendedApplierConfiguredLocked(st.ResourceType); err != nil {
				return model.Plan{}, fmt.Errorf("step %d: %w", i, err)
			}
			if st.ExpectedBeforeSHA != "" {
				currSHA, err := m.extendedHashOrAbsentLocked(st.ResourceType, st.ResourceName)
				if err != nil {
					return model.Plan{}, fmt.Errorf("step %d (%s %s): %w", i, st.ResourceType, st.ResourceName, err)
				}
				if currSHA != st.ExpectedBeforeSHA {
					return model.Plan{}, fmt.Errorf("%w: step %d (%s) expected=%s actual=%s", ErrPlanConflict, i, st.TargetPath, shortSHA(st.ExpectedBeforeSHA), shortSHA(currSHA))
				}
			}
			continue
		}
		if st.ResourceType == "file" || st.ResourceType == "rollback" || st.ResourceType == "adopt_drift" {
			if _, err := isPlanPathBlocked(st.TargetPath); err != nil {
				return model.Plan{}, fmt.Errorf("step %d: %w", i, err)
			}
		}
		if st.ExpectedBeforeSHA != "" {
			currSHA := m.fileHashOrAbsent(st.TargetPath)
			if currSHA != st.ExpectedBeforeSHA {
				return model.Plan{}, fmt.Errorf("%w: step %d (%s) expected=%s actual=%s", ErrPlanConflict, i, st.TargetPath, shortSHA(st.ExpectedBeforeSHA), shortSHA(currSHA))
			}
		}
		if st.ResourceType == "firewall" && plan.ExpectedRevision > 0 {
			currFW, err := m.firewall.GetState()
			if err != nil {
				return model.Plan{}, err
			}
			if currFW.Revision != plan.ExpectedRevision {
				return model.Plan{}, fmt.Errorf("%w: firewall revision expected=%d actual=%d", ErrPlanConflict, plan.ExpectedRevision, currFW.Revision)
			}
		}
	}

	var journal []rollbackEntry
	var firstPrevRevID string
	var lastAppliedRevID string
	var applyErr error

	for i := range steps {
		st := &steps[i]
		var stepSnapshots []rollbackEntry
		if isExtendedResourceType(st.ResourceType) {
			var snapErr error
			stepSnapshots, snapErr = m.snapshotExtendedStepLocked(i, *st)
			if snapErr != nil {
				applyErr = fmt.Errorf("step %d (%s %s): %w", i, st.ResourceType, st.ResourceName, snapErr)
				rbErr := m.replayRollbackEntriesLocked(journal, actor, source)
				if rbErr != nil {
					applyErr = fmt.Errorf("%w (compensating rollback incomplete: %v)", applyErr, rbErr)
				}
				break
			}
		} else {
			stepSnapshots = m.snapshotAffectedPathsLocked(i, *st, actor, source)
		}
		prevRevID := ""
		if len(stepSnapshots) > 0 {
			prevRevID = stepSnapshots[0].BeforeRevID
		}
		if firstPrevRevID == "" && prevRevID != "" {
			firstPrevRevID = prevRevID
		}

		appliedRevID, err := m.applyStepLocked(plan.ID, i, *st, plan.ExpectedRevision, actor, source)
		if err != nil {
			applyErr = fmt.Errorf("step %d (%s %s): %w", i, st.ResourceType, st.ResourceName, err)
			// Restore any partial writes from earlier steps in LIFO order.
			rbErr := m.replayRollbackEntriesLocked(journal, actor, source)
			if rbErr != nil {
				applyErr = fmt.Errorf("%w (compensating rollback incomplete: %v)", applyErr, rbErr)
			}
			break
		}
		st.PreviousRevisionID = prevRevID
		st.AppliedRevisionID = appliedRevID
		lastAppliedRevID = appliedRevID
		for k := range stepSnapshots {
			stepSnapshots[k].AppliedRevID = appliedRevID
		}
		journal = append(journal, stepSnapshots...)
	}

	m.cleanupPlanSecretsLocked(plan.ID, len(steps))
	plan.DecidedAt = &now
	plan.DecidedBy = actor
	plan.Steps = steps
	plan.PreviousRevisionID = firstPrevRevID
	plan.AppliedRevisionID = lastAppliedRevID
	// CRITICAL P0 FIX: RollbackRevisionID points to TRUE pre-change snapshot, NOT the post-apply revision.
	plan.RollbackRevisionID = firstPrevRevID
	if opts.ConfirmHighRisk {
		plan.ConfirmHighRisk = true
	}

	if applyErr != nil {
		plan.Status = "failed"
		plan.ApplyError = applyErr.Error()
		_ = m.saveLocked(plan)
		m.invalidateCacheLocked()
		_ = m.store.AppendAudit(model.AuditEvent{
			Actor:   actor,
			Source:  source,
			Action:  "plan.apply",
			Target:  plan.ID,
			Status:  "error",
			Summary: "failed to apply plan " + plan.Title + ": " + applyErr.Error(),
		})
		return plan, applyErr
	}

	_ = m.saveRollbackJournalLocked(plan.ID, journal)
	plan.Status = "applied"
	_ = m.saveLocked(plan)
	m.invalidateCacheLocked()

	_ = m.store.AppendAudit(model.AuditEvent{
		Actor:   actor,
		Source:  source,
		Action:  "plan.approve",
		Target:  plan.ID,
		Status:  "ok",
		Summary: fmt.Sprintf("approved and applied plan %s (%s, steps=%d)", plan.ID, plan.Title, len(steps)),
		Metadata: map[string]string{
			"previous_revision_id": plan.PreviousRevisionID,
			"applied_revision_id":  plan.AppliedRevisionID,
			"risk":                 plan.Risk,
		},
	})
	return plan, nil
}

func (m *Manager) applyStepLocked(planID string, idx int, st model.PlanStep, expectedFWRev int, actor, source string) (string, error) {
	switch st.ResourceType {
	case "site":
		if st.Action == "delete" {
			rev, err := m.proxy.DeleteSite(st.ResourceName, actor, source)
			return rev.ID, err
		}
		var s model.Site
		if err := decodeStrictJSON(st.Payload, &s); err != nil {
			return "", err
		}
		if s.Name == "" {
			s.Name = st.ResourceName
		}
		_, rev, _, err := m.proxy.SaveSite(s, actor, source)
		return rev.ID, err

	case "stack":
		if st.Action == "delete" {
			rev, err := m.runtime.DeleteStack(st.ResourceName, actor, source)
			return rev.ID, err
		}
		var s model.Stack
		if err := decodeStrictJSON(st.Payload, &s); err != nil {
			return "", err
		}
		if s.Name == "" {
			s.Name = st.ResourceName
		}
		if rawEnv, err := m.store.GetSecret(planEnvSecretKey(planID, idx)); err == nil && rawEnv != "" {
			var realEnv map[string]string
			if json.Unmarshal([]byte(rawEnv), &realEnv) == nil {
				s.Env = realEnv
				s.EnvMasked = false
			}
		}
		_, rev, err := m.runtime.SaveStack(s, actor, source)
		return rev.ID, err

	case "service":
		if st.Action == "delete" {
			rev, err := m.runtime.DeleteService(st.ResourceName, actor, source)
			return rev.ID, err
		}
		var s model.ServiceSpec
		if err := decodeStrictJSON(st.Payload, &s); err != nil {
			return "", err
		}
		if s.Name == "" {
			s.Name = st.ResourceName
		}
		_, rev, err := m.runtime.SaveService(s, actor, source)
		return rev.ID, err

	case "firewall":
		var fwState model.FirewallState
		if err := decodeStrictJSON(st.Payload, &fwState); err != nil {
			return "", err
		}
		settings, _ := m.store.LoadSettings()
		dur := time.Duration(settings.DeadmanSeconds) * time.Second
		if dur < minDeadmanFloor {
			dur = 60 * time.Second
		}
		revID, err := m.applyFirewallCompat(fwState, expectedFWRev, actor, source, dur)
		return revID, err

	case "rollback":
		rev, err := m.store.RollbackRevision(st.ResourceName, actor, source)
		if err != nil {
			return "", err
		}
		m.reconcileDerivedLocked(st.TargetPath, actor, source)
		return rev.ID, nil

	case "adopt_drift":
		rev, err := m.store.AdoptDrift(st.TargetPath, actor, source)
		if err != nil {
			return "", err
		}
		m.reconcileDerivedLocked(st.TargetPath, actor, source)
		return rev.ID, nil

	case "file":
		if st.Action == "delete" {
			rev, err := m.store.DeleteFile(st.TargetPath, store.WriteMeta{
				Target:  st.TargetPath,
				Summary: "delete via approved plan " + planID,
				Author:  actor,
				Source:  source,
			})
			if err != nil {
				return "", err
			}
			m.reconcileDerivedLocked(st.TargetPath, actor, source)
			return rev.ID, nil
		}
		rev, err := m.store.AtomicWrite(st.TargetPath, st.ProposedContent, store.WriteMeta{
			Target:  st.TargetPath,
			Summary: "apply approved plan " + planID,
			Author:  actor,
			Source:  source,
		})
		if err != nil {
			return "", err
		}
		m.reconcileDerivedLocked(st.TargetPath, actor, source)
		return rev.ID, nil

	case "alert_rule", "schedule", "hosts":
		return m.applyExtendedStepLocked(st, actor, source)

	default:
		return "", fmt.Errorf("unsupported resource_type %q", st.ResourceType)
	}
}

func (m *Manager) applyFirewallCompat(fwState model.FirewallState, expectedRev int, actor, source string, dur time.Duration) (string, error) {
	switch ap := m.firewall.(type) {
	case firewallApplierIntWithPrev:
		_, _, rev, _, err := ap.Apply(fwState, expectedRev, actor, source, dur)
		return rev.ID, err
	case firewallApplierInt:
		_, rev, _, err := ap.Apply(fwState, expectedRev, actor, source, dur)
		return rev.ID, err
	case firewallApplierInt64:
		_, rev, _, err := ap.Apply(fwState, int64(expectedRev), actor, source, dur)
		return rev.ID, err
	default:
		return "", errors.New("firewall manager does not implement Apply")
	}
}

// Rollback restores all files touched by an applied plan back to their true
// pre-change snapshots in LIFO order and reconciles rendered proxy/firewall configs.
func (m *Manager) Rollback(id, actor, source string, confirmHighRisk bool) (model.Plan, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	plan, err := m.getLocked(id)
	if err != nil {
		return model.Plan{}, err
	}
	if plan.Status != "applied" {
		return model.Plan{}, fmt.Errorf("plan %s is %s, only applied plans can be rolled back", id, plan.Status)
	}
	if (strings.EqualFold(plan.Risk, "high") || plan.ResourceType == "firewall") && !confirmHighRisk {
		return model.Plan{}, fmt.Errorf("%w: rolling back %s plan %s", ErrHighRiskConfirmationRequired, plan.Risk, id)
	}

	journal, err := m.loadRollbackJournalLocked(id)
	if err != nil || len(journal) == 0 {
		// Fallback for legacy plans created before v1.0.1 rollback journals.
		if plan.PreviousRevisionID == "" {
			return model.Plan{}, errors.New("plan has no pre-change rollback snapshot")
		}
		rev, rErr := m.store.RollbackRevision(plan.PreviousRevisionID, actor, source)
		if rErr != nil {
			return model.Plan{}, rErr
		}
		m.reconcileDerivedLocked(rev.Path, actor, source)
	} else {
		if err := m.replayRollbackEntriesLocked(journal, actor, source); err != nil {
			return model.Plan{}, err
		}
	}

	now := time.Now().UTC()
	plan.Status = "rolled_back"
	plan.DecidedAt = &now
	plan.DecidedBy = actor
	plan.ApplyError = "rolled back by " + actor
	_ = m.saveLocked(plan)
	m.invalidateCacheLocked()

	_ = m.store.AppendAudit(model.AuditEvent{
		Actor:   actor,
		Source:  source,
		Action:  "plan.rollback",
		Target:  plan.ID,
		Status:  "ok",
		Summary: fmt.Sprintf("rolled back plan %s (%s)", plan.ID, plan.Title),
	})
	return plan, nil
}

func (m *Manager) Reject(id, actor, source, reason string) (model.Plan, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	plan, err := m.getLocked(id)
	if err != nil {
		return model.Plan{}, err
	}
	if plan.Status != "pending" {
		return model.Plan{}, fmt.Errorf("%w: plan %s is %s", ErrPlanNotPending, id, plan.Status)
	}
	now := time.Now().UTC()
	plan.Status = "rejected"
	plan.DecidedAt = &now
	plan.DecidedBy = actor
	if reason != "" {
		plan.ApplyError = "rejected: " + reason
	}
	if err := m.saveLocked(plan); err != nil {
		return model.Plan{}, err
	}
	m.cleanupPlanSecretsLocked(plan.ID, max(len(plan.Steps), 1))
	m.invalidateCacheLocked()
	_ = m.store.AppendAudit(model.AuditEvent{
		Actor:   actor,
		Source:  source,
		Action:  "plan.reject",
		Target:  plan.ID,
		Status:  "ok",
		Summary: fmt.Sprintf("rejected plan %s (%s)", plan.ID, reason),
	})
	return plan, nil
}

// Prune removes expired/closed plans older than maxAge or exceeding maxClosed.
func (m *Manager) Prune(maxAge time.Duration, maxClosed int) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	entries, err := m.store.ListFiles("plans")
	if err != nil {
		return 0, err
	}
	type closedRec struct {
		id string
		at time.Time
	}
	var closed []closedRec
	cutoff := time.Now().UTC().Add(-maxAge)
	removed := 0
	for _, e := range entries {
		if e.IsDir || !strings.HasSuffix(e.Name, ".json") || strings.HasSuffix(e.Name, ".rollback.json") {
			continue
		}
		raw, rErr := m.store.ReadFile(e.Path)
		if rErr != nil {
			continue
		}
		var p model.Plan
		if json.Unmarshal([]byte(raw), &p) != nil {
			continue
		}
		if p.Status == "pending" {
			continue
		}
		ts := p.CreatedAt
		if p.DecidedAt != nil {
			ts = *p.DecidedAt
		}
		if maxAge > 0 && ts.Before(cutoff) {
			_ = m.store.RemovePrivate("plans/" + p.ID + ".json")
			_ = m.store.RemovePrivate("plans/" + p.ID + ".rollback.json")
			removed++
			continue
		}
		closed = append(closed, closedRec{id: p.ID, at: ts})
	}
	if maxClosed > 0 && len(closed) > maxClosed {
		sort.Slice(closed, func(i, j int) bool { return closed[i].at.After(closed[j].at) })
		for _, rec := range closed[maxClosed:] {
			_ = m.store.RemovePrivate("plans/" + rec.id + ".json")
			_ = m.store.RemovePrivate("plans/" + rec.id + ".rollback.json")
			removed++
		}
	}
	if removed > 0 {
		m.invalidateCacheLocked()
	}
	return removed, nil
}

func (m *Manager) snapshotAffectedPathsLocked(stepIdx int, st model.PlanStep, actor, source string) []rollbackEntry {
	paths := affectedPathsForStep(st)
	entries := make([]rollbackEntry, 0, len(paths))
	for _, p := range paths {
		if store.IsSecretRel(p) {
			continue
		}
		content, err := m.store.ReadFile(p)
		if errors.Is(err, store.ErrNotFound) {
			entries = append(entries, rollbackEntry{
				StepIndex:     stepIdx,
				Path:          p,
				Target:        p,
				ExistedBefore: false,
			})
			continue
		}
		if err != nil {
			continue
		}
		sha := diff.SHA256Hex(content)
		revID := m.latestRevisionIDForPath(p, sha)
		if revID == "" {
			// Ensure a durable revision exists before applying the plan.
			if rev, wErr := m.store.AtomicWrite(p, content, store.WriteMeta{
				Target:  p,
				Summary: "pre-plan snapshot for " + p,
				Author:  actor,
				Source:  source,
			}); wErr == nil {
				revID = rev.ID
			}
		}
		entries = append(entries, rollbackEntry{
			StepIndex:     stepIdx,
			Path:          p,
			Target:        p,
			ExistedBefore: true,
			BeforeContent: content,
			BeforeSHA256:  sha,
			BeforeRevID:   revID,
		})
	}
	return entries
}

func affectedPathsForStep(st model.PlanStep) []string {
	switch st.ResourceType {
	case "site":
		return []string{
			"sites/" + st.ResourceName + ".json",
			"reverse-proxy/Caddyfile",
			"reverse-proxy/nginx/" + st.ResourceName + ".conf",
		}
	case "stack":
		return []string{
			"stacks/" + st.ResourceName + "/compose.yaml",
			"stacks/" + st.ResourceName + "/meta.json",
		}
	case "service":
		return []string{"services/" + st.ResourceName + ".service"}
	case "firewall":
		return []string{"firewall/rules.json", "firewall/rules.nft"}
	case "rollback":
		if strings.HasPrefix(st.TargetPath, "sites/") {
			return []string{st.TargetPath, "reverse-proxy/Caddyfile"}
		}
		if st.TargetPath == "firewall/rules.json" {
			return []string{"firewall/rules.json", "firewall/rules.nft"}
		}
		return []string{st.TargetPath}
	default:
		if st.TargetPath != "" {
			return []string{st.TargetPath}
		}
		return nil
	}
}

func (m *Manager) replayRollbackEntriesLocked(entries []rollbackEntry, actor, source string) error {
	var errs []string
	touchedProxy := false
	touchedFW := false
	for i := len(entries) - 1; i >= 0; i-- {
		e := entries[i]
		if isExtendedResourceType(e.ResourceType) {
			if err := m.rollbackExtendedEntryLocked(e, actor, source); err != nil {
				errs = append(errs, fmt.Sprintf("%s %s: %v", e.ResourceType, e.ResourceName, err))
			}
			continue
		}
		if e.Path == "" || store.IsSecretRel(e.Path) {
			continue
		}
		if strings.HasPrefix(e.Path, "sites/") || strings.HasPrefix(e.Path, "reverse-proxy/") {
			touchedProxy = true
		}
		if strings.HasPrefix(e.Path, "firewall/") {
			touchedFW = true
		}
		if !e.ExistedBefore {
			if _, err := m.store.DeleteFile(e.Path, store.WriteMeta{
				Target:  e.Target,
				Summary: "rollback remove newly created " + e.Path,
				Author:  actor,
				Source:  source,
			}); err != nil && !errors.Is(err, store.ErrNotFound) {
				errs = append(errs, err.Error())
			}
			continue
		}
		if _, err := m.store.AtomicWrite(e.Path, e.BeforeContent, store.WriteMeta{
			Target:  e.Target,
			Summary: "rollback restore " + e.Path,
			Author:  actor,
			Source:  source,
		}); err != nil {
			errs = append(errs, err.Error())
		}
	}
	if touchedProxy {
		if r, ok := m.proxy.(configReconciler); ok {
			if err := r.ReconcileRenderedConfig(actor, source); err != nil {
				errs = append(errs, "proxy reconcile: "+err.Error())
			}
		}
	}
	if touchedFW {
		if r, ok := m.firewall.(configReconciler); ok {
			if err := r.ReconcileRenderedConfig(actor, source); err != nil {
				errs = append(errs, "firewall reconcile: "+err.Error())
			}
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

func (m *Manager) reconcileDerivedLocked(path, actor, source string) {
	if strings.HasPrefix(path, "sites/") {
		if r, ok := m.proxy.(configReconciler); ok {
			_ = r.ReconcileRenderedConfig(actor, source)
		}
	}
	if path == "firewall/rules.json" {
		if r, ok := m.firewall.(configReconciler); ok {
			_ = r.ReconcileRenderedConfig(actor, source)
		}
	}
}

func (m *Manager) latestRevisionIDForPath(relPath, sha string) string {
	revs, err := m.store.ListRevisions(relPath, 5)
	if err != nil {
		return ""
	}
	for _, r := range revs {
		if r.Path == relPath && (sha == "" || r.SHA256 == sha) {
			return r.ID
		}
	}
	return ""
}

func (m *Manager) resolveRevisionRestoreContent(rev model.Revision) (string, error) {
	if rev.SHA256 != "" {
		if rev.Content != "" {
			return rev.Content, nil
		}
		return m.readBlob(rev.SHA256)
	}
	if rev.PrevSHA256 != "" {
		return m.readBlob(rev.PrevSHA256)
	}
	return "", errors.New("revision has no restorable snapshot")
}

func (m *Manager) readBlob(sha string) (string, error) {
	if len(sha) != 64 {
		return "", fmt.Errorf("invalid revision blob hash %q", sha)
	}
	for _, r := range sha {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')) {
			return "", fmt.Errorf("invalid revision blob hash %q", sha)
		}
	}
	return m.store.ReadFile("revisions/blobs/" + sha)
}

func (m *Manager) fileHashOrAbsent(rel string) string {
	if rel == "" {
		return ""
	}
	content, err := m.store.ReadFile(rel)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return absentSentinel
		}
		return ""
	}
	return diff.SHA256Hex(content)
}

func (m *Manager) saveRollbackJournalLocked(planID string, entries []rollbackEntry) error {
	raw, err := json.Marshal(entries)
	if err != nil {
		return err
	}
	return m.store.WritePrivate("plans/"+planID+".rollback.json", string(raw)+"\n")
}

func (m *Manager) loadRollbackJournalLocked(planID string) ([]rollbackEntry, error) {
	raw, err := m.store.ReadPrivate("plans/" + planID + ".rollback.json")
	if err != nil {
		return nil, err
	}
	var out []rollbackEntry
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (m *Manager) cleanupPlanSecretsLocked(planID string, stepCount int) {
	for i := 0; i < stepCount; i++ {
		_ = m.store.DeleteSecret(planEnvSecretKey(planID, i))
	}
}

func planEnvSecretKey(planID string, stepIdx int) string {
	return fmt.Sprintf("plan_env_%s_%d", planID, stepIdx)
}

func (m *Manager) getLocked(id string) (model.Plan, error) {
	if id == "" || strings.ContainsAny(id, "/\\.") {
		return model.Plan{}, store.ErrNotFound
	}
	raw, err := m.store.ReadFile("plans/" + id + ".json")
	if err != nil {
		return model.Plan{}, err
	}
	var p model.Plan
	if err := json.Unmarshal([]byte(raw), &p); err != nil {
		return model.Plan{}, err
	}
	return p, nil
}

func (m *Manager) saveLocked(p model.Plan) error {
	raw, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	if err := m.store.WritePrivate("plans/"+p.ID+".json", string(raw)+"\n"); err != nil {
		return err
	}
	m.invalidateCacheLocked()
	return nil
}

func decodeStrictJSON(raw []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	return nil
}

func shortSHA(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}
