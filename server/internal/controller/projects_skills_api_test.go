package controller

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/antigravity-pocket/antigravity-pocket/server/internal/model"
)

func TestProjectsSkillsAndTurboHostBoundaryAPI(t *testing.T) {
	configRoot := t.TempDir()
	workspaceDir := filepath.Join(t.TempDir(), "my-project")
	if err := os.MkdirAll(filepath.Join(workspaceDir, ".agents", "skills", "proj-skill"), 0o755); err != nil {
		t.Fatalf("mkdir project skill: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(configRoot, "projects"), 0o755); err != nil {
		t.Fatalf("mkdir projects: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(configRoot, "skills", "global-skill"), 0o755); err != nil {
		t.Fatalf("mkdir global skill: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(configRoot, "plugins", "sample-plugin", "skills", "plugin-skill"), 0o755); err != nil {
		t.Fatalf("mkdir plugin skill: %v", err)
	}

	wsURI := "file:///" + strings.TrimPrefix(filepath.ToSlash(workspaceDir), "/")
	projectJSON := `{
		"id": "proj-demo",
		"name": "Demo Project",
		"projectResources": {
			"resources": [
				{"folderUri": "` + wsURI + `"}
			]
		}
	}`
	if err := os.WriteFile(filepath.Join(configRoot, "projects", "proj-demo.json"), []byte(projectJSON), 0o600); err != nil {
		t.Fatalf("write project json: %v", err)
	}
	if err := os.WriteFile(filepath.Join(workspaceDir, ".agents", "skills", "proj-skill", "SKILL.md"), []byte("---\nname: proj-skill\ndescription: Project scoped skill\n---\n"), 0o600); err != nil {
		t.Fatalf("write proj SKILL.md: %v", err)
	}
	if err := os.WriteFile(filepath.Join(configRoot, "skills", "global-skill", "SKILL.md"), []byte("---\nname: global-skill\ndescription: Global scoped skill\n---\n"), 0o600); err != nil {
		t.Fatalf("write global SKILL.md: %v", err)
	}
	if err := os.WriteFile(filepath.Join(configRoot, "plugins", "sample-plugin", "skills", "plugin-skill", "SKILL.md"), []byte("---\nname: plugin-skill\ndescription: Plugin scoped skill\n---\n"), 0o600); err != nil {
		t.Fatalf("write plugin SKILL.md: %v", err)
	}

	t.Setenv("POCKETD_CONFIG_ROOT", configRoot)
	env := newTestEnv(t, testTailnetOrigin)
	if err := env.cfg.UpdateSettings(func(st *model.HostSettings) {
		st.AllowedWorkspaceRoots = []string{workspaceDir}
	}); err != nil {
		t.Fatalf("allow workspaceDir: %v", err)
	}

	// 1. Unauthenticated GET /api/v1/projects and GET /api/v1/skills -> 401.
	for _, path := range []string{"/api/v1/projects", "/api/v1/skills?projectId=proj-demo"} {
		resp := env.tailnetReq(t, http.MethodGet, path, nil, map[string]string{
			"X-Forwarded-Proto": "https",
		})
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("unauthenticated GET %s status=%d, want 401", path, resp.StatusCode)
		}
	}

	cookie, csrf, _, _ := env.pairCookieDevice(t, "iPhone-Projects", true)

	// 2. Authenticated GET /api/v1/projects -> 200 with seeded project.
	projResp := env.tailnetReq(t, http.MethodGet, "/api/v1/projects", nil, map[string]string{
		"X-Forwarded-Proto": "https",
	}, cookie)
	defer func() { _ = projResp.Body.Close() }()
	if projResp.StatusCode != http.StatusOK {
		t.Fatalf("authenticated GET /api/v1/projects status=%d, want 200", projResp.StatusCode)
	}
	var projBody struct {
		Projects []model.Project `json:"projects"`
	}
	if err := json.NewDecoder(projResp.Body).Decode(&projBody); err != nil {
		t.Fatalf("decode projects: %v", err)
	}
	if len(projBody.Projects) != 1 || projBody.Projects[0].ID != "proj-demo" || projBody.Projects[0].Path != workspaceDir {
		t.Fatalf("unexpected projects response: %+v", projBody.Projects)
	}

	// 3. Authenticated GET /api/v1/skills?projectId=proj-demo -> 200 with project + global + plugin skills.
	skillsResp := env.tailnetReq(t, http.MethodGet, "/api/v1/skills?projectId=proj-demo", nil, map[string]string{
		"X-Forwarded-Proto": "https",
	}, cookie)
	defer func() { _ = skillsResp.Body.Close() }()
	if skillsResp.StatusCode != http.StatusOK {
		t.Fatalf("authenticated GET /api/v1/skills status=%d, want 200", skillsResp.StatusCode)
	}
	var skillsBody struct {
		Skills []model.SkillSummary `json:"skills"`
	}
	if err := json.NewDecoder(skillsResp.Body).Decode(&skillsBody); err != nil {
		t.Fatalf("decode skills: %v", err)
	}
	if len(skillsBody.Skills) != 3 {
		t.Fatalf("expected 3 skills (project+global+plugin), got %+v", skillsBody.Skills)
	}
	if skillsBody.Skills[0].Scope != "project" || skillsBody.Skills[0].Name != "proj-skill" ||
		skillsBody.Skills[1].Scope != "global" || skillsBody.Skills[1].Name != "global-skill" ||
		skillsBody.Skills[2].Scope != "plugin" || skillsBody.Skills[2].Name != "plugin-skill" {
		t.Fatalf("unexpected skills precedence/content: %+v", skillsBody.Skills)
	}

	// 4. POST /api/v1/conversations with mode: "turbo" -> 403 when allowRemoteTurbo is false.
	convResp := env.tailnetReq(t, http.MethodPost, "/api/v1/conversations", strings.NewReader(`{"title":"Turbo Test","mode":"turbo"}`), map[string]string{
		"X-Forwarded-Proto": "https",
		"Content-Type":      "application/json",
		"Origin":            testTailnetOrigin,
		"Sec-Fetch-Site":    "same-origin",
		CSRFHeader:          csrf,
	}, cookie)
	_ = convResp.Body.Close()
	if convResp.StatusCode != http.StatusForbidden {
		t.Fatalf("POST /api/v1/conversations with mode=turbo status=%d, want 403", convResp.StatusCode)
	}

	// 5. PATCH /api/v1/host/settings rejects {"allowRemoteTurbo":true} with 400 (DisallowUnknownFields).
	patchResp := env.tailnetReq(t, http.MethodPatch, "/api/v1/host/settings", strings.NewReader(`{"allowRemoteTurbo":true}`), map[string]string{
		"X-Forwarded-Proto": "https",
		"Content-Type":      "application/json",
		"Origin":            testTailnetOrigin,
		"Sec-Fetch-Site":    "same-origin",
		CSRFHeader:          csrf,
	}, cookie)
	_ = patchResp.Body.Close()
	if patchResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("PATCH /api/v1/host/settings with allowRemoteTurbo status=%d, want 400", patchResp.StatusCode)
	}
	if env.cfg.Settings().AllowRemoteTurbo {
		t.Fatal("AllowRemoteTurbo must remain false after rejected mobile PATCH")
	}

	// 6. Security: On secure/Tailnet requests, non-prefixed `agp_session` cookie (sibling *.ts.net cookie tossing)
	// MUST be rejected (401) even if it carries the exact valid token; only `__Host-agp_session` is accepted.
	tossedCookie := &http.Cookie{Name: CookieNameLocalDev, Value: cookie.Value}
	tossedResp := env.tailnetReq(t, http.MethodGet, "/api/v1/session", nil, map[string]string{
		"X-Forwarded-Proto": "https",
		"Origin":            testTailnetOrigin,
		"Sec-Fetch-Site":    "same-origin",
	}, tossedCookie)
	_ = tossedResp.Body.Close()
	if tossedResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("cookie-tossed agp_session over HTTPS status=%d, want 401", tossedResp.StatusCode)
	}

	// 7. Security: POST /api/v1/approvals/{id} MUST reject unoffered/mismatched/escalated optionId.
	reqDone := make(chan model.ApprovalDecision, 1)
	reqCtx, reqCancel := context.WithCancel(context.Background())
	defer reqCancel()
	go func() {
		dec, _ := env.apprSvc.Request(reqCtx, model.ApprovalRequest{
			Source:         "acp",
			ConversationID: "conv-h1",
			ToolName:       "run_command",
			Options: []model.ApprovalOption{
				{ID: "opt-once", Label: "Allow once", Kind: "allow_once"},
				{ID: "opt-deny", Label: "Deny", Kind: "reject_once"},
			},
		}, 10*time.Second)
		reqDone <- dec
	}()

	var apprID string
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if list := env.apprSvc.List(); len(list) > 0 {
			apprID = list[0].ID
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if apprID == "" {
		t.Fatal("pending approval did not register in time")
	}

	// Unoffered optionId (e.g., stripped allow_always id) -> 400.
	badOpt1 := env.tailnetReq(t, http.MethodPost, "/api/v1/approvals/"+apprID, strings.NewReader(`{"decision":"allow","optionId":"opt-always"}`), map[string]string{
		"X-Forwarded-Proto": "https",
		"Content-Type":      "application/json",
		"Origin":            testTailnetOrigin,
		"Sec-Fetch-Site":    "same-origin",
		CSRFHeader:          csrf,
	}, cookie)
	_ = badOpt1.Body.Close()
	if badOpt1.StatusCode != http.StatusBadRequest {
		t.Fatalf("unoffered optionId status=%d, want 400", badOpt1.StatusCode)
	}

	// Decision/Option kind mismatch (deny + allow_once optionId) -> 403.
	badOpt2 := env.tailnetReq(t, http.MethodPost, "/api/v1/approvals/"+apprID, strings.NewReader(`{"decision":"deny","optionId":"opt-once"}`), map[string]string{
		"X-Forwarded-Proto": "https",
		"Content-Type":      "application/json",
		"Origin":            testTailnetOrigin,
		"Sec-Fetch-Site":    "same-origin",
		CSRFHeader:          csrf,
	}, cookie)
	_ = badOpt2.Body.Close()
	if badOpt2.StatusCode != http.StatusForbidden {
		t.Fatalf("mismatched deny+opt-once status=%d, want 403", badOpt2.StatusCode)
	}

	// Valid matching decision + optionId succeeds -> 200.
	goodOpt := env.tailnetReq(t, http.MethodPost, "/api/v1/approvals/"+apprID, strings.NewReader(`{"decision":"deny","optionId":"opt-deny"}`), map[string]string{
		"X-Forwarded-Proto": "https",
		"Content-Type":      "application/json",
		"Origin":            testTailnetOrigin,
		"Sec-Fetch-Site":    "same-origin",
		CSRFHeader:          csrf,
	}, cookie)
	_ = goodOpt.Body.Close()
	if goodOpt.StatusCode != http.StatusOK {
		t.Fatalf("valid deny+opt-deny status=%d, want 200", goodOpt.StatusCode)
	}
	gotDec := <-reqDone
	if gotDec.Decision != "deny" || gotDec.OptionID != "opt-deny" {
		t.Fatalf("unexpected resolved decision: %+v", gotDec)
	}
}
