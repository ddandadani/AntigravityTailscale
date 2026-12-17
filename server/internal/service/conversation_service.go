package service

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/antigravity-pocket/antigravity-pocket/server/internal/adapter/acp"
	"github.com/antigravity-pocket/antigravity-pocket/server/internal/adapter/app"
	"github.com/antigravity-pocket/antigravity-pocket/server/internal/model"
	"github.com/antigravity-pocket/antigravity-pocket/server/internal/store"
)

// ConversationService provides a unified MVC facade over the Antigravity App adapter
// and the interactive ACP adapter, with paginated steps and safe artifact access.
type ConversationService struct {
	cfg       *store.ConfigStore
	appClient *app.LSClient
	acpMgr    *acp.Manager
	events    model.EventPublisher
}

func NewConversationService(
	cfg *store.ConfigStore,
	appClient *app.LSClient,
	acpMgr *acp.Manager,
	events model.EventPublisher,
) *ConversationService {
	return &ConversationService{
		cfg:       cfg,
		appClient: appClient,
		acpMgr:    acpMgr,
		events:    events,
	}
}

func (s *ConversationService) SetEventPublisher(events model.EventPublisher) {
	s.events = events
}

type ListConversationsResult struct {
	Conversations []model.Conversation `json:"conversations"`
	AppLive       bool                 `json:"appLive"`
	ACPAvailable  bool                 `json:"acpAvailable"`
}

func (s *ConversationService) List(ctx context.Context, includeArchived bool, sourceFilter string) ListConversationsResult {
	var combined []model.Conversation
	appLive := false
	if sourceFilter == "" || sourceFilter == string(model.SourceApp) {
		appList, live, err := s.appClient.ListConversations(ctx, includeArchived, 100)
		appLive = live
		if err == nil {
			combined = append(combined, appList...)
		}
	}
	if sourceFilter == "" || sourceFilter == string(model.SourceACP) {
		combined = append(combined, s.acpMgr.ListConversations(includeArchived)...)
	}
	if combined == nil {
		combined = []model.Conversation{}
	}
	sort.Slice(combined, func(i, j int) bool {
		if combined[i].Pinned != combined[j].Pinned {
			return combined[i].Pinned
		}
		return combined[i].UpdatedAt.After(combined[j].UpdatedAt)
	})
	return ListConversationsResult{
		Conversations: combined,
		AppLive:       appLive,
		ACPAvailable:  s.acpMgr.Available(),
	}
}

type ConversationDetail struct {
	Conversation model.Conversation  `json:"conversation"`
	Steps        []model.MessageStep `json:"steps"`
	TotalSteps   int                 `json:"totalSteps"`
	HasMore      bool                `json:"hasMore"`
	Artifacts    []model.Artifact    `json:"artifacts"`
}

// Get returns conversation metadata, paginated steps (latest tail when afterStep < 0), and artifacts.
func (s *ConversationService) Get(ctx context.Context, id string, afterStep, limit int) (ConversationDetail, error) {
	return s.GetPage(ctx, id, afterStep, -1, limit)
}

// GetPage supports three pagination modes:
//   - initial open (afterStep < 0, beforeStep < 0): returns the most recent `limit` steps (tail).
//   - load older history (beforeStep >= 0): returns up to `limit` steps strictly before `beforeStep`.
//   - incremental forward tail (afterStep >= 0): returns up to `limit` steps strictly after `afterStep`.
func (s *ConversationService) GetPage(ctx context.Context, id string, afterStep, beforeStep, limit int) (ConversationDetail, error) {
	if conv, steps, err := s.acpMgr.GetConversation(id); err == nil {
		paged, hasMore := paginateSteps(steps, afterStep, beforeStep, limit)
		return ConversationDetail{
			Conversation: conv,
			Steps:        paged,
			TotalSteps:   len(steps),
			HasMore:      hasMore,
			Artifacts:    []model.Artifact{},
		}, nil
	}

	if !model.IsValidConversationID(id) {
		return ConversationDetail{}, model.ErrInvalidPath
	}
	conv, err := s.appClient.GetConversation(ctx, id)
	if err != nil {
		return ConversationDetail{}, model.ErrNotFound
	}
	steps, _, _ := app.ReadTranscriptSteps(s.cfg.BrainDir, id, 0)
	if steps == nil {
		steps = []model.MessageStep{}
	}
	paged, hasMore := paginateSteps(steps, afterStep, beforeStep, limit)
	artifacts, _ := app.ListArtifacts(s.cfg.BrainDir, id)
	if artifacts == nil {
		artifacts = []model.Artifact{}
	}
	return ConversationDetail{
		Conversation: conv,
		Steps:        paged,
		TotalSteps:   len(steps),
		HasMore:      hasMore,
		Artifacts:    artifacts,
	}, nil
}

func paginateSteps(all []model.MessageStep, afterStep, beforeStep, limit int) ([]model.MessageStep, bool) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	var filtered []model.MessageStep
	switch {
	case beforeStep >= 0:
		filtered = make([]model.MessageStep, 0, len(all))
		for _, st := range all {
			if st.StepIndex < beforeStep {
				filtered = append(filtered, st)
			}
		}
		if len(filtered) > limit {
			return filtered[len(filtered)-limit:], true
		}
	case afterStep >= 0:
		filtered = make([]model.MessageStep, 0, len(all))
		for _, st := range all {
			if st.StepIndex > afterStep {
				filtered = append(filtered, st)
			}
		}
		if len(filtered) > limit {
			return filtered[:limit], true
		}
	default:
		// Initial open: return the LATEST `limit` steps so long conversations open at the end.
		if len(all) > limit {
			return all[len(all)-limit:], true
		}
		filtered = all
	}
	if filtered == nil {
		return []model.MessageStep{}, false
	}
	return filtered, false
}

func (s *ConversationService) GetFullStep(id string, stepIndex int) (model.MessageStep, error) {
	if !model.IsValidConversationID(id) {
		return model.MessageStep{}, model.ErrInvalidPath
	}
	return app.ReadFullStep(s.cfg.BrainDir, id, stepIndex)
}

type CreateConversationInput struct {
	Engine    string
	Title     string
	Prompt    string
	ProjectID string
	Cwd       string
	Model     string
	Thinking  string
	Mode      string
	Tags      []string
}

// ListProjects returns Antigravity desktop workspace projects (filtering out internal sidecars).
func (s *ConversationService) ListProjects() []model.Project {
	list, err := app.ListProjects(s.cfg.ConfigRootDir)
	if err != nil || list == nil {
		return []model.Project{}
	}
	return list
}

// ListSkills returns available Antigravity skills across project, global, and plugin scopes.
func (s *ConversationService) ListSkills(projectID string) []model.SkillSummary {
	var projectPath string
	if pid := strings.TrimSpace(projectID); pid != "" {
		for _, p := range s.ListProjects() {
			if p.ID == pid && p.Path != "" {
				// Enforce AllowedWorkspaceRoots before reading project-scoped .agents/skills.
				if validPath, err := acp.ValidateCwd(p.Path, s.cfg.Settings().AllowedWorkspaceRoots, s.cfg.DataDir); err == nil {
					projectPath = validPath
				}
				break
			}
		}
	}
	list, err := app.ListSkills(s.cfg.ConfigRootDir, projectPath)
	if err != nil || list == nil {
		return []model.SkillSummary{}
	}
	return list
}

func (s *ConversationService) Create(ctx context.Context, in CreateConversationInput) (model.Conversation, error) {
	mode, err := model.NormalizeExecutionMode(in.Mode)
	if err != nil {
		return model.Conversation{}, err
	}
	if mode == "turbo" && !s.cfg.Settings().AllowRemoteTurbo {
		return model.Conversation{}, fmt.Errorf("%w: remote turbo mode requires host opt-in (`pocketd config set allow-remote-turbo true`)", model.ErrForbidden)
	}
	resolvedModel, err := model.ResolveModelSpec(in.Model, in.Thinking)
	if err != nil {
		return model.Conversation{}, err
	}

	eng := strings.ToLower(strings.TrimSpace(in.Engine))
	if eng == "" {
		if s.acpMgr.Available() {
			eng = "acp"
		} else {
			eng = "app"
		}
	}

	cwd := strings.TrimSpace(in.Cwd)
	projectID := strings.TrimSpace(in.ProjectID)
	if projectID != "" && !model.IsValidConversationID(projectID) {
		return model.Conversation{}, fmt.Errorf("%w: invalid projectId", model.ErrBadRequest)
	}
	if eng == "acp" && cwd == "" && projectID != "" {
		for _, p := range s.ListProjects() {
			if p.ID == projectID && p.Path != "" {
				cwd = p.Path
				break
			}
		}
	}

	switch eng {
	case "acp":
		conv, err := s.acpMgr.CreateSession(ctx, acp.CreateSessionOptions{
			Title:         in.Title,
			ProjectID:     projectID,
			Cwd:           cwd,
			Model:         resolvedModel,
			Mode:          mode,
			InitialPrompt: in.Prompt,
			Tags:          in.Tags,
		})
		if err != nil {
			if errors.Is(err, acp.ErrACPUnavailable) {
				return model.Conversation{}, model.ErrServiceUnavailable
			}
			return model.Conversation{}, err
		}
		return conv, nil
	case "app":
		conv, err := s.appClient.CreateConversation(ctx, app.CreateOptions{
			Title:     in.Title,
			ProjectID: projectID,
			Model:     resolvedModel,
			Tags:      in.Tags,
			Prompt:    in.Prompt,
		})
		if err != nil {
			if errors.Is(err, app.ErrLSUnavailable) {
				return model.Conversation{}, model.ErrServiceUnavailable
			}
			return model.Conversation{}, err
		}
		if s.events != nil {
			s.events.Broadcast("conversation.updated", conv)
		}
		return conv, nil
	default:
		return model.Conversation{}, fmt.Errorf("%w: engine must be acp or app", model.ErrBadRequest)
	}
}

type UpdateConversationInput struct {
	Title    *string  `json:"title,omitempty"`
	Archived *bool    `json:"archived,omitempty"`
	Pinned   *bool    `json:"pinned,omitempty"`
	Starred  *bool    `json:"starred,omitempty"`
	Tags     []string `json:"tags,omitempty"`
	Model    *string  `json:"model,omitempty"`
	Thinking *string  `json:"thinking,omitempty"`
	Mode     *string  `json:"mode,omitempty"`
}

func (s *ConversationService) Update(ctx context.Context, id string, in UpdateConversationInput) (model.Conversation, error) {
	var resolvedModel *string
	if in.Model != nil || in.Thinking != nil {
		rawModel := ""
		if in.Model != nil {
			rawModel = *in.Model
		}
		rawThinking := ""
		if in.Thinking != nil {
			rawThinking = *in.Thinking
		}
		spec, err := model.ResolveModelSpec(rawModel, rawThinking)
		if err != nil {
			return model.Conversation{}, err
		}
		resolvedModel = &spec
	}

	var normMode *string
	if in.Mode != nil {
		m, err := model.NormalizeExecutionMode(*in.Mode)
		if err != nil {
			return model.Conversation{}, err
		}
		if m == "turbo" && !s.cfg.Settings().AllowRemoteTurbo {
			return model.Conversation{}, fmt.Errorf("%w: remote turbo mode requires host opt-in (`pocketd config set allow-remote-turbo true`)", model.ErrForbidden)
		}
		normMode = &m
	}

	// Try ACP session first (supports both annotations and live model/thinking/mode updates).
	if _, _, err := s.acpMgr.GetConversation(id); err == nil {
		var conv model.Conversation
		hasAnn := in.Title != nil || in.Pinned != nil || in.Starred != nil || in.Archived != nil || len(in.Tags) > 0
		if hasAnn {
			conv, err = s.acpMgr.UpdateConversation(id, in.Title, in.Pinned, in.Starred, in.Archived, in.Tags)
			if err != nil {
				return model.Conversation{}, err
			}
		}
		if resolvedModel != nil || normMode != nil {
			conv, err = s.acpMgr.UpdateSessionConfig(ctx, id, resolvedModel, normMode)
			if err != nil {
				return model.Conversation{}, err
			}
		} else if !hasAnn {
			conv, _, err = s.acpMgr.GetConversation(id)
			if err != nil {
				return model.Conversation{}, err
			}
		}
		return conv, nil
	}

	if !model.IsValidConversationID(id) {
		return model.Conversation{}, model.ErrInvalidPath
	}
	patch := app.UpdateAnnotations{
		Title:    in.Title,
		Archived: in.Archived,
		Pinned:   in.Pinned,
		Starred:  in.Starred,
		Tags:     in.Tags,
	}
	conv, err := s.appClient.UpdateConversation(ctx, id, patch)
	if err != nil {
		return model.Conversation{}, err
	}
	if s.events != nil {
		s.events.Broadcast("conversation.updated", conv)
	}
	return conv, nil
}

func (s *ConversationService) Delete(ctx context.Context, id string) error {
	if err := s.acpMgr.DeleteConversation(id); err == nil {
		return nil
	}
	if !model.IsValidConversationID(id) {
		return model.ErrInvalidPath
	}
	return s.appClient.DeleteConversation(ctx, id)
}

func (s *ConversationService) SendMessage(ctx context.Context, id, text string) error {
	err := s.acpMgr.SendMessage(ctx, id, text)
	if errors.Is(err, acp.ErrACPUnavailable) {
		return model.ErrServiceUnavailable
	}
	return err
}

func (s *ConversationService) ContinueInACP(ctx context.Context, id, cwd, modelName, thinking, modeName, prompt string) (model.Conversation, error) {
	if !model.IsValidConversationID(id) {
		return model.Conversation{}, model.ErrInvalidPath
	}
	mode, err := model.NormalizeExecutionMode(modeName)
	if err != nil {
		return model.Conversation{}, err
	}
	if mode == "turbo" && !s.cfg.Settings().AllowRemoteTurbo {
		return model.Conversation{}, fmt.Errorf("%w: remote turbo mode requires host opt-in (`pocketd config set allow-remote-turbo true`)", model.ErrForbidden)
	}
	resolvedModel, err := model.ResolveModelSpec(modelName, thinking)
	if err != nil {
		return model.Conversation{}, err
	}
	appConv, err := s.appClient.GetConversation(ctx, id)
	if err != nil {
		return model.Conversation{}, model.ErrNotFound
	}
	cwd = strings.TrimSpace(cwd)
	if cwd == "" && appConv.ProjectID != "" {
		for _, p := range s.ListProjects() {
			if p.ID == appConv.ProjectID && p.Path != "" {
				cwd = p.Path
				break
			}
		}
	}
	steps, _, _ := app.ReadTranscriptSteps(s.cfg.BrainDir, id, 0)

	var ctxSummary strings.Builder
	ctxSummary.WriteString(fmt.Sprintf("Continuing Antigravity Desktop conversation \"%s\" (ID: %s).\nRecent context:\n", appConv.Title, appConv.ID))
	var relevant []model.MessageStep
	for _, st := range steps {
		if (st.Role == "user" || st.Role == "assistant") && strings.TrimSpace(st.Content) != "" {
			relevant = append(relevant, st)
		}
	}
	if len(relevant) > 8 {
		relevant = relevant[len(relevant)-8:]
	}
	for _, st := range relevant {
		snippet := st.Content
		if len(snippet) > 600 {
			snippet = snippet[:600] + "..."
		}
		ctxSummary.WriteString(fmt.Sprintf("- [%s]: %s\n", strings.ToUpper(st.Role), snippet))
	}
	if strings.TrimSpace(prompt) != "" {
		ctxSummary.WriteString("\nNew follow-up request from mobile:\n")
		ctxSummary.WriteString(strings.TrimSpace(prompt))
	} else {
		ctxSummary.WriteString("\nPlease confirm you have this context and ask how I'd like to continue.")
	}

	conv, err := s.acpMgr.CreateSession(ctx, acp.CreateSessionOptions{
		Title:         appConv.Title + " (Mobile)",
		ProjectID:     appConv.ProjectID,
		Cwd:           cwd,
		Model:         resolvedModel,
		Mode:          mode,
		InitialPrompt: ctxSummary.String(),
		Tags:          []string{"continued-from-app", "parent:" + appConv.ID},
	})
	if err != nil {
		if errors.Is(err, acp.ErrACPUnavailable) {
			return model.Conversation{}, model.ErrServiceUnavailable
		}
		return model.Conversation{}, err
	}
	return conv, nil
}

func (s *ConversationService) Cancel(ctx context.Context, id string) error {
	return s.acpMgr.Cancel(ctx, id)
}

func (s *ConversationService) ListArtifacts(id string) ([]model.Artifact, error) {
	return app.ListArtifacts(s.cfg.BrainDir, id)
}

func (s *ConversationService) ReadArtifact(id, relPath string) (app.ArtifactData, error) {
	return app.ReadArtifact(s.cfg.BrainDir, id, relPath)
}
