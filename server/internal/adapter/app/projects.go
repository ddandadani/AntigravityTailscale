package app

import (
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/antigravity-pocket/antigravity-pocket/server/internal/model"
)

const maxProjectJSONBytes = 256 * 1024

type rawProjectConfig struct {
	ID               string `json:"id"`
	Name             string `json:"name"`
	ProjectResources struct {
		Resources []struct {
			FolderURI string `json:"folderUri"`
		} `json:"resources"`
	} `json:"projectResources"`
	Sidecar json.RawMessage `json:"sidecar"`
}

// ListProjects reads user workspace projects from <configRoot>/projects/*.json,
// skipping internal sidecar entries, symlinks, and oversized files.
func ListProjects(configRoot string) ([]model.Project, error) {
	if strings.TrimSpace(configRoot) == "" {
		return []model.Project{}, nil
	}
	dir := filepath.Join(configRoot, "projects")
	root, err := os.OpenRoot(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return []model.Project{}, nil
		}
		return nil, err
	}
	defer root.Close()

	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return []model.Project{}, nil
		}
		return nil, err
	}

	projects := make([]model.Project, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		if entry.Type()&os.ModeSymlink != 0 {
			continue
		}
		info, err := root.Lstat(entry.Name())
		if err != nil || !info.Mode().IsRegular() || !hasSingleHardLink(info) || info.Size() > maxProjectJSONBytes {
			continue
		}
		f, err := root.Open(entry.Name())
		if err != nil {
			continue
		}
		if !hasSingleHardLinkFile(f) {
			_ = f.Close()
			continue
		}
		raw, rerr := readBounded(f, maxProjectJSONBytes)
		_ = f.Close()
		if rerr != nil {
			continue
		}
		var pc rawProjectConfig
		if err := json.Unmarshal(raw, &pc); err != nil {
			continue
		}
		// Skip internal Antigravity plugin sidecar pseudo-projects.
		if len(pc.Sidecar) > 0 && string(pc.Sidecar) != "null" {
			continue
		}
		id := strings.TrimSpace(pc.ID)
		name := model.SanitizeDisplayString(strings.TrimSpace(pc.Name))
		if id == "" || name == "" || !model.IsValidConversationID(id) {
			continue
		}
		var folderPath string
		for _, res := range pc.ProjectResources.Resources {
			if p := fileURIToLocalPath(res.FolderURI); p != "" {
				folderPath = p
				break
			}
		}
		projects = append(projects, model.Project{
			ID:   id,
			Name: name,
			Path: folderPath,
		})
	}

	sort.Slice(projects, func(i, j int) bool {
		return strings.ToLower(projects[i].Name) < strings.ToLower(projects[j].Name)
	})
	return projects, nil
}

func fileURIToLocalPath(rawURI string) string {
	rawURI = strings.TrimSpace(rawURI)
	if rawURI == "" {
		return ""
	}
	u, err := url.Parse(rawURI)
	if err != nil || !strings.EqualFold(u.Scheme, "file") {
		return ""
	}
	// Reject remote UNC hosts (file://evil-host/share) - only local paths or localhost are valid.
	if u.Host != "" && !strings.EqualFold(u.Host, "localhost") {
		return ""
	}
	p := u.Path
	if p == "" {
		return ""
	}
	if runtime.GOOS == "windows" && len(p) >= 3 && p[0] == '/' && p[2] == ':' {
		p = p[1:]
	}
	return filepath.FromSlash(p)
}

func readBounded(f *os.File, limit int64) ([]byte, error) {
	buf := make([]byte, 0, 1024)
	tmp := make([]byte, 4096)
	var total int64
	for {
		n, err := f.Read(tmp)
		if n > 0 {
			total += int64(n)
			if total > limit {
				return nil, model.ErrPayloadTooLarge
			}
			buf = append(buf, tmp[:n]...)
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, err
		}
	}
	return buf, nil
}
