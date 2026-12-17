package app

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/antigravity-pocket/antigravity-pocket/server/internal/model"
)

func TestListProjects_FiltersSidecarsSymlinksAndParsesURIs(t *testing.T) {
	configRoot := t.TempDir()
	projectsDir := filepath.Join(configRoot, "projects")
	if err := os.MkdirAll(projectsDir, 0o755); err != nil {
		t.Fatalf("mkdir projectsDir: %v", err)
	}

	// Regular project with percent-encoded file:// URI (should decode %20).
	zetaJSON := `{
		"id": "proj-zeta",
		"name": "Zeta Workspace",
		"projectResources": {
			"resources": [
				{"folderUri": "file:///tmp/workspaces/zeta%20app"}
			]
		}
	}`
	if err := os.WriteFile(filepath.Join(projectsDir, "zeta.json"), []byte(zetaJSON), 0o600); err != nil {
		t.Fatalf("write zeta.json: %v", err)
	}

	// Regular project that should sort first case-insensitively ("alpha" < "Zeta").
	alphaJSON := `{
		"id": "proj-alpha",
		"name": "alpha-repo",
		"projectResources": {
			"resources": [
				{"folderUri": "file:///tmp/workspaces/alpha"}
			]
		},
		"sidecar": null
	}`
	if err := os.WriteFile(filepath.Join(projectsDir, "alpha.json"), []byte(alphaJSON), 0o600); err != nil {
		t.Fatalf("write alpha.json: %v", err)
	}

	// Internal sidecar pseudo-project: must be filtered out.
	sidecarJSON := `{
		"id": "proj-sidecar",
		"name": "Sidecar Internal",
		"projectResources": {
			"resources": [
				{"folderUri": "file:///tmp/workspaces/sidecar"}
			]
		},
		"sidecar": {"sidecarId": "x"}
	}`
	if err := os.WriteFile(filepath.Join(projectsDir, "sidecar.json"), []byte(sidecarJSON), 0o600); err != nil {
		t.Fatalf("write sidecar.json: %v", err)
	}

	// Invalid JSON: must be skipped without failing ListProjects.
	if err := os.WriteFile(filepath.Join(projectsDir, "broken.json"), []byte(`{"id":"broken",`), 0o600); err != nil {
		t.Fatalf("write broken.json: %v", err)
	}

	// Symlinked .json: must be skipped.
	outsideTarget := filepath.Join(t.TempDir(), "linked-project.json")
	linkedJSON := `{
		"id": "proj-linked",
		"name": "Linked Project",
		"projectResources": {
			"resources": [
				{"folderUri": "file:///tmp/workspaces/linked"}
			]
		}
	}`
	if err := os.WriteFile(outsideTarget, []byte(linkedJSON), 0o600); err != nil {
		t.Fatalf("write outsideTarget: %v", err)
	}
	if err := os.Symlink(outsideTarget, filepath.Join(projectsDir, "linked.json")); err != nil {
		t.Fatalf("symlink linked.json: %v", err)
	}

	got, err := ListProjects(configRoot)
	if err != nil {
		t.Fatalf("ListProjects: %v", err)
	}

	want := []model.Project{
		{
			ID:   "proj-alpha",
			Name: "alpha-repo",
			Path: filepath.FromSlash("/tmp/workspaces/alpha"),
		},
		{
			ID:   "proj-zeta",
			Name: "Zeta Workspace",
			Path: filepath.FromSlash("/tmp/workspaces/zeta app"),
		},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ListProjects() = %+v, want %+v", got, want)
	}
}

func TestListSkills_PrecedenceAndFrontmatter(t *testing.T) {
	configRoot := t.TempDir()
	projectDir := t.TempDir()

	writeSkill := func(baseDir, dirName, content string) {
		t.Helper()
		dir := filepath.Join(baseDir, dirName)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("mkdir skill dir %s: %v", dir, err)
		}
		if err := os.WriteFile(filepath.Join(dir, "SKILL.md"), []byte(content), 0o600); err != nil {
			t.Fatalf("write SKILL.md in %s: %v", dir, err)
		}
	}

	projectSkillsDir := filepath.Join(projectDir, ".agents", "skills")
	globalSkillsDir := filepath.Join(configRoot, "skills")
	pluginSkillsDir := filepath.Join(configRoot, "plugins", "demo-plugin", "skills")

	// Duplicate "shared-skill" across all three scopes -> project must win.
	writeSkill(projectSkillsDir, "shared-skill", `---
name: shared-skill
description: >-
  Project override with
  folded multiline description
---
body ignored
`)
	writeSkill(globalSkillsDir, "shared-skill", `---
name: shared-skill
description: Global version should lose to project
---
`)
	writeSkill(pluginSkillsDir, "shared-skill", `---
name: shared-skill
description: Plugin version should lose to project
---
`)

	// Duplicate "global-beats-plugin" in global & plugin -> global must win.
	writeSkill(globalSkillsDir, "global-beats-plugin", `---
name: global-beats-plugin
description: "Global wins over plugin"
---
`)
	writeSkill(pluginSkillsDir, "global-beats-plugin", `---
name: global-beats-plugin
description: "Plugin loses to global"
---
`)

	// Plugin-only skill with ANSI escape & bidi override chars -> must be sanitized.
	writeSkill(pluginSkillsDir, "ansi-skill", "---\nname: ansi-skill\ndescription: \"\x1b[31mRed\x1b[0m text\u202erev\u200b\"\n---\n")

	// Symlinked skill directory inside project skills -> must be skipped.
	outsideSkill := filepath.Join(t.TempDir(), "outside-skill")
	if err := os.MkdirAll(outsideSkill, 0o755); err != nil {
		t.Fatalf("mkdir outsideSkill: %v", err)
	}
	if err := os.WriteFile(filepath.Join(outsideSkill, "SKILL.md"), []byte("---\nname: symlinked-skill\ndescription: should not appear\n---\n"), 0o600); err != nil {
		t.Fatalf("write outside SKILL.md: %v", err)
	}
	if err := os.MkdirAll(projectSkillsDir, 0o755); err != nil {
		t.Fatalf("mkdir projectSkillsDir: %v", err)
	}
	if err := os.Symlink(outsideSkill, filepath.Join(projectSkillsDir, "symlinked-skill")); err != nil {
		t.Fatalf("symlink skill dir: %v", err)
	}

	got, err := ListSkills(configRoot, projectDir)
	if err != nil {
		t.Fatalf("ListSkills: %v", err)
	}

	want := []model.SkillSummary{
		{
			Name:        "shared-skill",
			Description: "Project override with folded multiline description",
			Scope:       "project",
			Source:      filepath.Base(projectDir),
		},
		{
			Name:        "global-beats-plugin",
			Description: "Global wins over plugin",
			Scope:       "global",
			Source:      "global",
		},
		{
			Name:        "ansi-skill",
			Description: "Red textrev",
			Scope:       "plugin",
			Source:      "demo-plugin",
		},
	}

	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ListSkills() = %+v, want %+v", got, want)
	}
}
