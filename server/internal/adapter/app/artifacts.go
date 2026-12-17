package app

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/antigravity-pocket/antigravity-pocket/server/internal/model"
)

const MaxArtifactBytes = 10 << 20 // 10 MiB

// ArtifactData contains safely read artifact bytes plus MIME and inline-safety classification.
type ArtifactData struct {
	Bytes        []byte
	ContentType  string
	SafeInline   bool
	DownloadName string
}

var excludedArtifactDirs = map[string]bool{
	"scratch":         true,
	"browser_sandbox": true,
}

// Strict allowlist of safe inline MIME types (never serves HTML, SVG, XHTML, XML, JS, or PDF inline).
var safeInlineMIMEByExt = map[string]string{
	".md":       "text/markdown; charset=utf-8",
	".markdown": "text/markdown; charset=utf-8",
	".txt":      "text/plain; charset=utf-8",
	".log":      "text/plain; charset=utf-8",
	".json":     "application/json; charset=utf-8",
	".jsonl":    "application/json; charset=utf-8",
	".png":      "image/png",
	".jpg":      "image/jpeg",
	".jpeg":     "image/jpeg",
	".webp":     "image/webp",
	".gif":      "image/gif",
}

func isForbiddenArtifactSegment(seg string) bool {
	if seg == "" || seg == "." || seg == ".." {
		return true
	}
	if strings.HasPrefix(seg, ".") {
		return true
	}
	return excludedArtifactDirs[strings.ToLower(seg)]
}

// ListArtifacts walks brain/<convID> via os.OpenRoot, skipping symlinks, dot-dirs, scratch, and browser_sandbox.
func ListArtifacts(brainDir, convID string) ([]model.Artifact, error) {
	if !model.IsValidConversationID(convID) {
		return nil, model.ErrInvalidPath
	}
	brainRoot, err := os.OpenRoot(brainDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []model.Artifact{}, nil
		}
		return nil, err
	}
	defer brainRoot.Close()

	convRoot, err := brainRoot.OpenRoot(convID)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []model.Artifact{}, nil
		}
		return nil, model.ErrInvalidPath
	}
	defer convRoot.Close()

	var artifacts []model.Artifact
	err = fs.WalkDir(convRoot.FS(), ".", func(rel string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if rel == "." {
			return nil
		}
		// Never follow or list symlinks.
		if d.Type()&fs.ModeSymlink != 0 {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if isForbiddenArtifactSegment(d.Name()) {
				return fs.SkipDir
			}
			return nil
		}
		name := d.Name()
		if strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".metadata.json") || strings.Contains(name, ".resolved") {
			return nil
		}
		info, err := d.Info()
		if err != nil || !info.Mode().IsRegular() || !hasSingleHardLinkEntry(convRoot, rel, info) {
			return nil
		}
		ct, _ := classifyArtifactMIME(name)
		artifacts = append(artifacts, model.Artifact{
			Path:        filepath.ToSlash(rel),
			Name:        name,
			ContentType: ct,
			SizeBytes:   info.Size(),
			UpdatedAt:   info.ModTime().UTC(),
		})
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(artifacts, func(i, j int) bool {
		return artifacts[i].UpdatedAt.After(artifacts[j].UpdatedAt)
	})
	return artifacts, nil
}

// ReadArtifact safely opens and reads an artifact strictly confined inside brain/<convID>
// using Go's os.OpenRoot (eliminating symlink TOCTOU races), rejecting FIFOs, hard links,
// excluded dirs, and files larger than MaxArtifactBytes.
func ReadArtifact(brainDir, convID, relPath string) (ArtifactData, error) {
	if !model.IsValidConversationID(convID) {
		return ArtifactData{}, model.ErrInvalidPath
	}

	raw := strings.TrimPrefix(strings.ReplaceAll(relPath, `\`, "/"), "/")
	if raw == "" || strings.Contains(raw, "\x00") {
		return ArtifactData{}, model.ErrInvalidPath
	}
	parts := strings.Split(raw, "/")
	for _, seg := range parts {
		if isForbiddenArtifactSegment(seg) {
			return ArtifactData{}, model.ErrInvalidPath
		}
	}
	cleanRel := filepath.Clean(strings.Join(parts, "/"))
	if cleanRel == "." || strings.HasPrefix(cleanRel, "..") || filepath.IsAbs(cleanRel) {
		return ArtifactData{}, model.ErrInvalidPath
	}
	base := filepath.Base(cleanRel)
	if strings.HasSuffix(base, ".metadata.json") || strings.Contains(base, ".resolved") {
		return ArtifactData{}, model.ErrNotFound
	}

	brainRoot, err := os.OpenRoot(brainDir)
	if err != nil {
		return ArtifactData{}, model.ErrNotFound
	}
	defer brainRoot.Close()

	convRoot, err := brainRoot.OpenRoot(convID)
	if err != nil {
		return ArtifactData{}, model.ErrNotFound
	}
	defer convRoot.Close()

	// Verify Lstat via OpenRoot rejects symlinks before opening.
	linfo, err := convRoot.Lstat(cleanRel)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ArtifactData{}, model.ErrNotFound
		}
		return ArtifactData{}, model.ErrInvalidPath
	}
	if linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() || !hasSingleHardLink(linfo) {
		return ArtifactData{}, model.ErrInvalidPath
	}
	if linfo.Size() > MaxArtifactBytes {
		return ArtifactData{}, model.ErrPayloadTooLarge
	}

	f, err := convRoot.Open(cleanRel)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ArtifactData{}, model.ErrNotFound
		}
		return ArtifactData{}, model.ErrInvalidPath
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || !hasSingleHardLinkFile(f) {
		return ArtifactData{}, model.ErrInvalidPath
	}
	if info.Size() > MaxArtifactBytes {
		return ArtifactData{}, model.ErrPayloadTooLarge
	}

	data, err := io.ReadAll(io.LimitReader(f, MaxArtifactBytes+1))
	if err != nil {
		return ArtifactData{}, err
	}
	if len(data) > MaxArtifactBytes {
		return ArtifactData{}, model.ErrPayloadTooLarge
	}

	name := filepath.Base(cleanRel)
	ct, safeInline := classifyArtifactMIME(name)
	return ArtifactData{
		Bytes:        data,
		ContentType:  ct,
		SafeInline:   safeInline,
		DownloadName: name,
	}, nil
}

func classifyArtifactMIME(name string) (string, bool) {
	ext := strings.ToLower(filepath.Ext(name))
	if ct, ok := safeInlineMIMEByExt[ext]; ok {
		return ct, true
	}
	return "application/octet-stream", false
}
