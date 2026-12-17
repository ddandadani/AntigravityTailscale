package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/antigravity-pocket/antigravity-pocket/server/internal/model"
)

var ErrLSUnavailable = errors.New("antigravity language server not connected")

// LSClient communicates with Antigravity's local Connect HTTP+JSON ConversationService.
type LSClient struct {
	address    string
	csrfToken  string
	brainDir   string
	httpClient *http.Client
}

func NewLSClient(address, csrfToken, brainDir string) *LSClient {
	return &LSClient{
		address:   strings.TrimSpace(address),
		csrfToken: strings.TrimSpace(csrfToken),
		brainDir:  brainDir,
		httpClient: &http.Client{
			Timeout: 15 * time.Second,
		},
	}
}

func (c *LSClient) Configured() bool {
	return c.address != ""
}

func (c *LSClient) Ping(ctx context.Context) bool {
	if c.address == "" {
		return false
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+c.address+"/healthz", nil)
	if err != nil {
		return false
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	return resp.StatusCode >= 200 && resp.StatusCode < 500
}

type lsConversation struct {
	ID       string `json:"id"`
	Metadata struct {
		CreateTime           string   `json:"createTime"`
		ProjectID            string   `json:"projectId"`
		EnvironmentID        string   `json:"environmentId"`
		ParentConversationID string   `json:"parentConversationId"`
		RootConversationID   string   `json:"rootConversationId"`
		Tags                 []string `json:"tags"`
	} `json:"metadata"`
	Annotations struct {
		Title               string   `json:"title"`
		Tags                []string `json:"tags"`
		Archived            bool     `json:"archived"`
		Pinned              bool     `json:"pinned"`
		Starred             bool     `json:"starred"`
		ConversationGroupID string   `json:"conversationGroupId"`
	} `json:"annotations"`
	State struct {
		Summary    string `json:"summary"`
		RunState   string `json:"runState"`
		UpdateTime string `json:"updateTime"`
	} `json:"state"`
}

func (c *LSClient) call(ctx context.Context, method string, payload any, out any) error {
	if c.address == "" {
		return ErrLSUnavailable
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	url := fmt.Sprintf("http://%s/product.v1.ConversationService/%s", c.address, method)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Connect-Protocol-Version", "1")
	if c.csrfToken != "" {
		req.Header.Set("x-antigravity-csrf-token", c.csrfToken)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("ConversationService/%s failed (HTTP %d)", method, resp.StatusCode)
	}
	if out != nil && len(raw) > 0 {
		return json.Unmarshal(raw, out)
	}
	return nil
}

func (c *LSClient) ListConversations(ctx context.Context, includeArchived bool, pageSize int) ([]model.Conversation, bool, error) {
	if pageSize <= 0 || pageSize > 100 {
		pageSize = 50
	}
	if c.address != "" {
		var resp struct {
			Conversations []lsConversation `json:"conversations"`
		}
		err := c.call(ctx, "ListConversations", map[string]any{
			"pageSize":        pageSize,
			"includeArchived": includeArchived,
		}, &resp)
		if err == nil {
			out := make([]model.Conversation, 0, len(resp.Conversations))
			for _, item := range resp.Conversations {
				out = append(out, c.toModelConversation(item))
			}
			return out, true, nil
		}
	}
	diskList, err := c.listFromDisk()
	return diskList, false, err
}

func (c *LSClient) GetConversation(ctx context.Context, id string) (model.Conversation, error) {
	if !model.IsValidConversationID(id) {
		return model.Conversation{}, model.ErrInvalidPath
	}
	if c.address != "" {
		var resp lsConversation
		if err := c.call(ctx, "GetConversation", map[string]any{"conversationId": id}, &resp); err == nil && resp.ID != "" {
			return c.toModelConversation(resp), nil
		}
	}
	return c.getFromDisk(id)
}

type CreateOptions struct {
	Title     string
	ProjectID string
	Model     string
	Tags      []string
	Prompt    string
}

func (c *LSClient) CreateConversation(ctx context.Context, opts CreateOptions) (model.Conversation, error) {
	if c.address == "" {
		return model.Conversation{}, ErrLSUnavailable
	}
	req := map[string]any{}
	if opts.Title != "" {
		req["title"] = opts.Title
	}
	if opts.ProjectID != "" {
		req["projectId"] = opts.ProjectID
	}
	if opts.Model != "" {
		req["model"] = opts.Model
	}
	if len(opts.Tags) > 0 {
		req["tags"] = opts.Tags
	}
	if strings.TrimSpace(opts.Prompt) != "" {
		req["prompt"] = []map[string]string{{"text": opts.Prompt}}
	}

	var resp struct {
		Conversation lsConversation `json:"conversation"`
	}
	if err := c.call(ctx, "CreateConversation", req, &resp); err != nil {
		return model.Conversation{}, err
	}
	return c.toModelConversation(resp.Conversation), nil
}

type UpdateAnnotations struct {
	Title    *string  `json:"title,omitempty"`
	Archived *bool    `json:"archived,omitempty"`
	Pinned   *bool    `json:"pinned,omitempty"`
	Starred  *bool    `json:"starred,omitempty"`
	Tags     []string `json:"tags,omitempty"`
}

func (c *LSClient) UpdateConversation(ctx context.Context, id string, patch UpdateAnnotations) (model.Conversation, error) {
	if !model.IsValidConversationID(id) {
		return model.Conversation{}, model.ErrInvalidPath
	}
	if c.address == "" {
		return model.Conversation{}, ErrLSUnavailable
	}
	ann := map[string]any{}
	if patch.Title != nil {
		ann["title"] = *patch.Title
	}
	if patch.Archived != nil {
		ann["archived"] = *patch.Archived
	}
	if patch.Pinned != nil {
		ann["pinned"] = *patch.Pinned
	}
	if patch.Starred != nil {
		ann["starred"] = *patch.Starred
	}
	if len(patch.Tags) > 0 {
		ann["tags"] = patch.Tags
	}
	var resp lsConversation
	if err := c.call(ctx, "UpdateConversation", map[string]any{
		"conversationId": id,
		"annotations":    ann,
	}, &resp); err != nil {
		return model.Conversation{}, err
	}
	return c.toModelConversation(resp), nil
}

func (c *LSClient) DeleteConversation(ctx context.Context, id string) error {
	if !model.IsValidConversationID(id) {
		return model.ErrInvalidPath
	}
	if c.address == "" {
		return ErrLSUnavailable
	}
	return c.call(ctx, "DeleteConversation", map[string]any{"conversationId": id}, nil)
}

func (c *LSClient) toModelConversation(in lsConversation) model.Conversation {
	title := strings.TrimSpace(in.Annotations.Title)
	if title == "" {
		title = truncateTitle(in.State.Summary)
	}
	if title == "" {
		title = "Conversation " + shortID(in.ID)
	}
	createdAt, _ := time.Parse(time.RFC3339Nano, in.Metadata.CreateTime)
	updatedAt, _ := time.Parse(time.RFC3339Nano, in.State.UpdateTime)
	if updatedAt.IsZero() {
		updatedAt = createdAt
	}
	tags := in.Annotations.Tags
	if len(tags) == 0 {
		tags = in.Metadata.Tags
	}
	artifacts, _ := ListArtifacts(c.brainDir, in.ID)

	return model.Conversation{
		ID:        in.ID,
		Source:    model.SourceApp,
		Title:     title,
		Summary:   in.State.Summary,
		ProjectID: in.Metadata.ProjectID,
		RunState:  mapRunState(in.State.RunState),
		Pinned:    in.Annotations.Pinned,
		Starred:   in.Annotations.Starred,
		Archived:  in.Annotations.Archived,
		Tags:      tags,
		CreatedAt: createdAt,
		UpdatedAt: updatedAt,
		Capabilities: model.ConversationCaps{
			CanReply:         false,
			CanCancel:        false,
			CanContinueInACP: true,
			HasArtifacts:     len(artifacts) > 0,
		},
	}
}

func (c *LSClient) listFromDisk() ([]model.Conversation, error) {
	entries, err := os.ReadDir(c.brainDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []model.Conversation{}, nil
		}
		return nil, err
	}
	out := make([]model.Conversation, 0, len(entries))
	for _, entry := range entries {
		if !entry.IsDir() || !model.IsValidConversationID(entry.Name()) {
			continue
		}
		conv, err := c.getFromDisk(entry.Name())
		if err != nil {
			continue
		}
		out = append(out, conv)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].UpdatedAt.After(out[j].UpdatedAt)
	})
	return out, nil
}

func (c *LSClient) getFromDisk(id string) (model.Conversation, error) {
	if !model.IsValidConversationID(id) {
		return model.Conversation{}, model.ErrNotFound
	}
	tPath := TranscriptPath(c.brainDir, id)
	st, err := os.Stat(tPath)
	if err != nil {
		return model.Conversation{}, model.ErrNotFound
	}
	summary, createdAt := ReadFirstUserSummary(c.brainDir, id)
	if createdAt.IsZero() {
		createdAt = st.ModTime().UTC()
	}
	title := truncateTitle(summary)
	if title == "" {
		title = "Conversation " + shortID(id)
	}
	artifacts, _ := ListArtifacts(c.brainDir, id)
	return model.Conversation{
		ID:        id,
		Source:    model.SourceApp,
		Title:     title,
		Summary:   summary,
		RunState:  model.RunStateIdle,
		CreatedAt: createdAt,
		UpdatedAt: st.ModTime().UTC(),
		Capabilities: model.ConversationCaps{
			CanReply:         false,
			CanCancel:        false,
			CanContinueInACP: true,
			HasArtifacts:     len(artifacts) > 0,
		},
	}, nil
}

func mapRunState(raw string) model.RunState {
	switch raw {
	case "RUN_STATE_RUNNING":
		return model.RunStateRunning
	case "RUN_STATE_CANCELLING":
		return model.RunStateCancelling
	default:
		return model.RunStateIdle
	}
}

func truncateTitle(s string) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\n", " "))
	if len(s) <= 72 {
		return s
	}
	return strings.TrimSpace(s[:69]) + "..."
}

func shortID(id string) string {
	if len(id) <= 8 {
		return id
	}
	return id[:8]
}
