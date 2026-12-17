package app

import (
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/antigravity-pocket/antigravity-pocket/server/internal/model"
)

const (
	maxSkillHeaderBytes = 4096
	maxSkillsReturned   = 128
)

// ListSkills discovers available Antigravity skills across project, global, and plugin scopes
// using lightweight frontmatter-only reads (<= 4 KiB per file) in official precedence order:
// project (.agents/skills) > global (~/.gemini/config/skills) > plugin (~/.gemini/config/plugins/*/skills).
func ListSkills(configRoot, projectPath string) ([]model.SkillSummary, error) {
	seen := make(map[string]struct{})
	out := make([]model.SkillSummary, 0, 16)

	addFromDir := func(skillsDir, scope, source string) {
		root, err := os.OpenRoot(skillsDir)
		if err != nil {
			return
		}
		defer root.Close()

		entries, err := os.ReadDir(skillsDir)
		if err != nil {
			return
		}
		for _, ent := range entries {
			if len(out) >= maxSkillsReturned {
				return
			}
			if !ent.IsDir() || ent.Type()&os.ModeSymlink != 0 {
				continue
			}
			relSkillMD := filepath.Join(ent.Name(), "SKILL.md")
			info, err := root.Lstat(relSkillMD)
			if err != nil || !info.Mode().IsRegular() || !hasSingleHardLink(info) {
				continue
			}
			f, err := root.Open(relSkillMD)
			if err != nil {
				continue
			}
			if !hasSingleHardLinkFile(f) {
				_ = f.Close()
				continue
			}
			name, desc := parseSkillFrontmatterReader(f, ent.Name())
			_ = f.Close()
			if name == "" {
				continue
			}
			key := strings.ToLower(name)
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}
			out = append(out, model.SkillSummary{
				Name:        model.SanitizeDisplayString(name),
				Description: model.SanitizeDisplayString(desc),
				Scope:       scope,
				Source:      model.SanitizeDisplayString(source),
			})
		}
	}

	if strings.TrimSpace(projectPath) != "" {
		for _, rootName := range []string{".agents", ".agent"} {
			addFromDir(filepath.Join(projectPath, rootName, "skills"), "project", filepath.Base(projectPath))
		}
	}

	if strings.TrimSpace(configRoot) != "" {
		addFromDir(filepath.Join(configRoot, "skills"), "global", "global")

		pluginsDir := filepath.Join(configRoot, "plugins")
		if pEntries, err := os.ReadDir(pluginsDir); err == nil {
			for _, pEnt := range pEntries {
				if !pEnt.IsDir() || pEnt.Type()&os.ModeSymlink != 0 {
					continue
				}
				addFromDir(filepath.Join(pluginsDir, pEnt.Name(), "skills"), "plugin", pEnt.Name())
			}
		}
	}

	scopeRank := map[string]int{"project": 0, "global": 1, "plugin": 2}
	sort.Slice(out, func(i, j int) bool {
		if scopeRank[out[i].Scope] != scopeRank[out[j].Scope] {
			return scopeRank[out[i].Scope] < scopeRank[out[j].Scope]
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out, nil
}

func parseSkillFrontmatterReader(r io.Reader, fallbackName string) (name string, description string) {
	buf, err := io.ReadAll(io.LimitReader(r, maxSkillHeaderBytes))
	if err != nil {
		return "", ""
	}
	lines := strings.Split(strings.ReplaceAll(string(buf), "\r\n", "\n"), "\n")
	if len(lines) < 3 || strings.TrimSpace(lines[0]) != "---" {
		return fallbackName, ""
	}

	var descLines []string
	inFoldedDesc := false

	for i := 1; i < len(lines); i++ {
		line := lines[i]
		trimmed := strings.TrimSpace(line)
		if trimmed == "---" {
			break
		}
		if inFoldedDesc {
			if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
				if trimmed != "" {
					descLines = append(descLines, trimmed)
				}
				continue
			}
			inFoldedDesc = false
		}
		if strings.HasPrefix(trimmed, "name:") {
			name = trimYAMLValue(strings.TrimPrefix(trimmed, "name:"))
		} else if strings.HasPrefix(trimmed, "description:") {
			val := strings.TrimSpace(strings.TrimPrefix(trimmed, "description:"))
			if val == ">" || val == ">-" || val == "|" || val == "|-" {
				inFoldedDesc = true
			} else {
				description = trimYAMLValue(val)
			}
		}
	}

	if description == "" && len(descLines) > 0 {
		description = strings.Join(descLines, " ")
	}
	if name == "" {
		name = fallbackName
	}
	description = model.TruncateUTF8(description, 180)
	return name, description
}

func trimYAMLValue(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')) {
		return s[1 : len(s)-1]
	}
	return s
}
