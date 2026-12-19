package plans

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/keel-panel/keel/internal/diff"
	"github.com/keel-panel/keel/internal/firewall"
	"github.com/keel-panel/keel/internal/model"
	"github.com/keel-panel/keel/internal/proxy"
	"github.com/keel-panel/keel/internal/runtime"
	"github.com/keel-panel/keel/internal/store"
)

type CreateRequest struct {
	Title           string          `json:"title"`
	Rationale       string          `json:"rationale,omitempty"`
	Source          string          `json:"source,omitempty"` // "manual" | "mcp" | "api"
	Author          string          `json:"author,omitempty"`
	ResourceType    string          `json:"resource_type"` // "site" | "stack" | "service" | "firewall" | "rollback" | "file"
	ResourceName    string          `json:"resource_name"`
	Action          string          `json:"action"` // "create" | "update" | "delete" | "rollback"
	Payload         json.RawMessage `json:"payload,omitempty"`
	TargetPath      string          `json:"target_path,omitempty"`
	ProposedContent string          `json:"proposed_content,omitempty"`
}

type Manager struct {
	mu       sync.Mutex
	store    *store.Store
	proxy    *proxy.Manager
	runtime  *runtime.Manager
	firewall *firewall.Manager
}

func New(st *store.Store, p *proxy.Manager, rt *runtime.Manager, fw *firewall.Manager) *Manager {
	return &Manager{store: st, proxy: p, runtime: rt, firewall: fw}
}

func (m *Manager) Create(req CreateRequest) (model.Plan, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if strings.TrimSpace(req.Title) == "" {
		req.Title = fmt.Sprintf("%s %s %s", req.Action, req.ResourceType, req.ResourceName)
	}
	if req.Source == "" {
		req.Source = "api"
	}
	if req.Author == "" {
		req.Author = "unknown"
	}
	if req.Action == "" {
		req.Action = "update"
	}

	plan := model.Plan{
		ID:           store.NewID("plan"),
		Title:        strings.TrimSpace(req.Title),
		Rationale:    strings.TrimSpace(req.Rationale),
		Source:       req.Source,
		Author:       req.Author,
		ResourceType: req.ResourceType,
		ResourceName: strings.TrimSpace(req.ResourceName),
		Action:       req.Action,
		Risk:         "medium",
		Status:       "pending",
		Payload:      req.Payload,
		CreatedAt:    time.Now().UTC(),
	}

	switch req.ResourceType {
	case "site":
		var s model.Site
		if len(req.Payload) > 0 {
			if err := json.Unmarshal(req.Payload, &s); err != nil {
				return model.Plan{}, fmt.Errorf("invalid site payload: %w", err)
			}
		}
		if s.Name == "" {
			s.Name = plan.ResourceName
		}
		plan.ResourceName = s.Name
		prev, err := m.proxy.PreviewSite(s, plan.Action)
		if err != nil {
			return model.Plan{}, err
		}
		applyPreview(&plan, prev)

	case "stack":
		var s model.Stack
		if len(req.Payload) > 0 {
			if err := json.Unmarshal(req.Payload, &s); err != nil {
				return model.Plan{}, fmt.Errorf("invalid stack payload: %w", err)
			}
		}
		if s.Name == "" {
			s.Name = plan.ResourceName
		}
		plan.ResourceName = s.Name
		prev, err := m.runtime.PreviewStack(s, plan.Action)
		if err != nil {
			return model.Plan{}, err
		}
		applyPreview(&plan, prev)

	case "service":
		var s model.ServiceSpec
		if len(req.Payload) > 0 {
			if err := json.Unmarshal(req.Payload, &s); err != nil {
				return model.Plan{}, fmt.Errorf("invalid service payload: %w", err)
			}
		}
		if s.Name == "" {
			s.Name = plan.ResourceName
		}
		plan.ResourceName = s.Name
		prev, err := m.runtime.PreviewService(s, plan.Action)
		if err != nil {
			return model.Plan{}, err
		}
		applyPreview(&plan, prev)

	case "firewall":
		var fwState model.FirewallState
		if err := json.Unmarshal(req.Payload, &fwState); err != nil {
			return model.Plan{}, fmt.Errorf("invalid firewall payload: %w", err)
		}
		prev, err := m.firewall.Preview(fwState)
		if err != nil {
			return model.Plan{}, err
		}
		applyPreview(&plan, prev)
		if plan.Risk != "high" {
			plan.Risk = "high"
		}

	case "rollback":
		rev, err := m.store.GetRevision(plan.ResourceName)
		if err != nil {
			return model.Plan{}, fmt.Errorf("revision %q not found: %w", plan.ResourceName, err)
		}
		curr, _ := m.store.ReadFile(rev.Path)
		plan.Action = "rollback"
		plan.TargetPath = rev.Path
		plan.ProposedContent = rev.Content
		plan.Diff = diff.Unified(rev.Path, curr, rev.Content, 3)
		plan.ValidationOK = true
		plan.ValidationMessages = []string{fmt.Sprintf("将 %s 回滚至快照 %s", rev.Path, rev.ID)}
		plan.EquivalentCommands = []string{"keel rollback " + rev.ID}
		plan.Risk = "medium"

	case "file":
		if _, err := m.store.SafePath(req.TargetPath); err != nil {
			return model.Plan{}, err
		}
		before, _ := m.store.ReadFile(req.TargetPath)
		plan.TargetPath = req.TargetPath
		plan.ProposedContent = req.ProposedContent
		plan.Diff = diff.Unified(req.TargetPath, before, req.ProposedContent, 3)
		plan.ValidationOK = true
		plan.ValidationMessages = []string{"文件路径已通过 DataDir 安全 Jail 校验"}

	default:
		return model.Plan{}, fmt.Errorf("unsupported resource_type %q", req.ResourceType)
	}

	if err := m.saveLocked(plan); err != nil {
		return model.Plan{}, err
	}
	_ = m.store.AppendAudit(model.AuditEvent{
		Actor:   plan.Author,
		Source:  plan.Source,
		Action:  "plan.create",
		Target:  plan.ResourceType + ":" + plan.ResourceName,
		Status:  "ok",
		Summary: fmt.Sprintf("created pending plan %s (%s, risk=%s)", plan.ID, plan.Title, plan.Risk),
		Metadata: map[string]string{
			"plan_id": plan.ID,
			"risk":    plan.Risk,
		},
	})
	return plan, nil
}

func (m *Manager) List(statusFilter string) ([]model.Plan, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	entries, err := m.store.ListFiles("plans")
	if err != nil {
		return nil, err
	}
	var out []model.Plan
	for _, e := range entries {
		if e.IsDir || !strings.HasSuffix(e.Name, ".json") {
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
		if statusFilter != "" && statusFilter != "all" && p.Status != statusFilter {
			continue
		}
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].ID > out[j].ID
		}
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	if out == nil {
		out = []model.Plan{}
	}
	return out, nil
}

func (m *Manager) Get(id string) (model.Plan, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.getLocked(id)
}

func (m *Manager) CountPending() int {
	list, err := m.List("pending")
	if err != nil {
		return 0
	}
	return len(list)
}

// Approve applies a validated pending plan atomically and records a rollback revision ID.
func (m *Manager) Approve(id, actor, source string) (model.Plan, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	plan, err := m.getLocked(id)
	if err != nil {
		return model.Plan{}, err
	}
	if plan.Status != "pending" {
		return model.Plan{}, fmt.Errorf("plan %s is %s, not pending", id, plan.Status)
	}
	if !plan.ValidationOK {
		return model.Plan{}, errors.New("cannot approve a plan that failed dry-run validation")
	}

	var applyErr error
	var revID string
	switch plan.ResourceType {
	case "site":
		if plan.Action == "delete" {
			rev, err := m.proxy.DeleteSite(plan.ResourceName, actor, source)
			applyErr = err
			revID = rev.ID
		} else {
			var s model.Site
			if err := json.Unmarshal(plan.Payload, &s); err != nil {
				applyErr = err
			} else {
				if s.Name == "" {
					s.Name = plan.ResourceName
				}
				_, rev, _, err := m.proxy.SaveSite(s, actor, source)
				applyErr = err
				revID = rev.ID
			}
		}
	case "stack":
		if plan.Action == "delete" {
			rev, err := m.runtime.DeleteStack(plan.ResourceName, actor, source)
			applyErr = err
			revID = rev.ID
		} else {
			var s model.Stack
			if err := json.Unmarshal(plan.Payload, &s); err != nil {
				applyErr = err
			} else {
				if s.Name == "" {
					s.Name = plan.ResourceName
				}
				_, rev, err := m.runtime.SaveStack(s, actor, source)
				applyErr = err
				revID = rev.ID
			}
		}
	case "service":
		if plan.Action == "delete" {
			rev, err := m.runtime.DeleteService(plan.ResourceName, actor, source)
			applyErr = err
			revID = rev.ID
		} else {
			var s model.ServiceSpec
			if err := json.Unmarshal(plan.Payload, &s); err != nil {
				applyErr = err
			} else {
				if s.Name == "" {
					s.Name = plan.ResourceName
				}
				_, rev, err := m.runtime.SaveService(s, actor, source)
				applyErr = err
				revID = rev.ID
			}
		}
	case "firewall":
		var fwState model.FirewallState
		if err := json.Unmarshal(plan.Payload, &fwState); err != nil {
			applyErr = err
		} else {
			settings, _ := m.store.LoadSettings()
			dur := time.Duration(settings.DeadmanSeconds) * time.Second
			_, rev, _, err := m.firewall.Apply(fwState, 0, actor, source, dur)
			applyErr = err
			revID = rev.ID
		}
	case "rollback":
		rev, err := m.store.RollbackRevision(plan.ResourceName, actor, source)
		applyErr = err
		revID = rev.ID
	case "file":
		rev, err := m.store.AtomicWrite(plan.TargetPath, plan.ProposedContent, store.WriteMeta{
			Target:  plan.TargetPath,
			Summary: "apply approved plan " + plan.ID,
			Author:  actor,
			Source:  source,
		})
		applyErr = err
		revID = rev.ID
	default:
		applyErr = fmt.Errorf("unsupported resource_type %q", plan.ResourceType)
	}

	now := time.Now().UTC()
	plan.DecidedAt = &now
	plan.DecidedBy = actor
	plan.RollbackRevisionID = revID
	if applyErr != nil {
		plan.Status = "failed"
		plan.ApplyError = applyErr.Error()
		_ = m.saveLocked(plan)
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
	plan.Status = "applied"
	_ = m.saveLocked(plan)
	_ = m.store.AppendAudit(model.AuditEvent{
		Actor:   actor,
		Source:  source,
		Action:  "plan.approve",
		Target:  plan.ID,
		Status:  "ok",
		Summary: fmt.Sprintf("approved and applied plan %s (%s)", plan.ID, plan.Title),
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
		return model.Plan{}, fmt.Errorf("plan %s is %s, not pending", id, plan.Status)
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
	return m.store.WritePrivate("plans/"+p.ID+".json", string(raw)+"\n")
}

func applyPreview(p *model.Plan, prev model.PreviewResult) {
	p.TargetPath = prev.TargetPath
	p.ProposedContent = prev.After
	p.Diff = prev.Diff
	p.EquivalentCommands = prev.EquivalentCommands
	p.ValidationOK = prev.Valid
	p.ValidationMessages = prev.Messages
	if prev.Risk != "" {
		p.Risk = prev.Risk
	}
}
