package app

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/fsnotify/fsnotify"

	"github.com/antigravity-pocket/antigravity-pocket/server/internal/model"
)

const MaxActiveFSWatches = 8

// Watcher tails active Antigravity transcript.jsonl files while strictly capping
// fsnotify directory descriptors (<= 8 most recently modified conversations and NO
// root brain/ kqueue watch, which on macOS opens O_EVTONLY FDs for every subdir)
// so pocketd stays ultra-lightweight (~20 FDs idle) and never hits EMFILE.
type Watcher struct {
	brainDir string
	maxWatch int
	onStep   func(conversationID string, step model.MessageStep)

	mu          sync.Mutex
	offsets     map[string]int64
	watchedDirs map[string]struct{}
}

func NewWatcher(brainDir string, onStep func(conversationID string, step model.MessageStep)) *Watcher {
	return &Watcher{
		brainDir:    brainDir,
		maxWatch:    MaxActiveFSWatches,
		onStep:      onStep,
		offsets:     make(map[string]int64),
		watchedDirs: make(map[string]struct{}),
	}
}

func (w *Watcher) ActiveWatchCount() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.watchedDirs)
}

func (w *Watcher) Run(ctx context.Context) error {
	fsw, err := fsnotify.NewWatcher()
	if err != nil {
		return err
	}
	defer fsw.Close()

	w.reconcileWatches(fsw, true)

	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case ev, ok := <-fsw.Events:
			if !ok {
				return nil
			}
			if ev.Op&(fsnotify.Create|fsnotify.Write) != 0 {
				w.handlePathEvent(fsw, ev.Name)
			}
		case <-fsw.Errors:
			// Periodic ticker guarantees catch-up on transient errors.
		case <-ticker.C:
			w.reconcileWatches(fsw, false)
			w.pollWatchedTranscripts()
		}
	}
}

type convDirEntry struct {
	convID  string
	logsDir string
	modTime time.Time
	size    int64
}

func (w *Watcher) reconcileWatches(fsw *fsnotify.Watcher, initial bool) {
	if _, err := os.Stat(w.brainDir); err != nil {
		return
	}
	// Intentionally avoid fsw.Add(w.brainDir): on macOS kqueue, watching a directory with
	// 100+ conversation subdirectories allocates one O_EVTONLY FD per child entry.
	// The lightweight 2s ticker sweep discovers newly created conversations with ~0% CPU.

	entries, err := os.ReadDir(w.brainDir)
	if err != nil {
		return
	}

	var candidates []convDirEntry
	for _, entry := range entries {
		if !entry.IsDir() || !model.IsValidConversationID(entry.Name()) {
			continue
		}
		convID := entry.Name()
		tPath := TranscriptPath(w.brainDir, convID)
		st, err := os.Stat(tPath)
		if err != nil || !st.Mode().IsRegular() {
			continue
		}
		candidates = append(candidates, convDirEntry{
			convID:  convID,
			logsDir: filepath.Dir(tPath),
			modTime: st.ModTime(),
			size:    st.Size(),
		})
	}

	// Keep fsnotify descriptors only on the N most recently active conversations.
	sort.Slice(candidates, func(i, j int) bool {
		return candidates[i].modTime.After(candidates[j].modTime)
	})

	desired := make(map[string]struct{}, w.maxWatch)
	present := make(map[string]struct{}, len(candidates))
	for i, c := range candidates {
		present[c.convID] = struct{}{}
		w.mu.Lock()
		if _, exists := w.offsets[c.convID]; !exists {
			if initial {
				w.offsets[c.convID] = c.size
			} else {
				w.offsets[c.convID] = 0
			}
		}
		w.mu.Unlock()

		if i < w.maxWatch {
			desired[c.logsDir] = struct{}{}
		}
		if !initial && i < w.maxWatch {
			w.tailConversation(c.convID)
		}
	}

	w.mu.Lock()
	for id := range w.offsets {
		if _, ok := present[id]; !ok {
			delete(w.offsets, id)
		}
	}
	for dir := range w.watchedDirs {
		if _, keep := desired[dir]; !keep {
			_ = fsw.Remove(dir)
			delete(w.watchedDirs, dir)
		}
	}
	for dir := range desired {
		if _, ok := w.watchedDirs[dir]; !ok && len(w.watchedDirs) < w.maxWatch {
			if err := fsw.Add(dir); err == nil {
				w.watchedDirs[dir] = struct{}{}
			}
		}
	}
	w.mu.Unlock()
}

func (w *Watcher) handlePathEvent(fsw *fsnotify.Watcher, name string) {
	if filepath.Base(name) == "transcript.jsonl" {
		logsDir := filepath.Dir(name)
		sysDir := filepath.Dir(logsDir)
		convDir := filepath.Dir(sysDir)
		convID := filepath.Base(convDir)
		if model.IsValidConversationID(convID) {
			w.tailConversation(convID)
		}
		return
	}
	if st, err := os.Stat(name); err == nil && st.IsDir() {
		w.reconcileWatches(fsw, false)
	}
}

func (w *Watcher) pollWatchedTranscripts() {
	w.mu.Lock()
	ids := make([]string, 0, len(w.offsets))
	for id := range w.offsets {
		ids = append(ids, id)
	}
	w.mu.Unlock()

	for _, id := range ids {
		w.tailConversation(id)
	}
}

func (w *Watcher) tailConversation(convID string) {
	tPath := TranscriptPath(w.brainDir, convID)
	st, err := os.Stat(tPath)
	if err != nil || !st.Mode().IsRegular() {
		return
	}

	w.mu.Lock()
	offset := w.offsets[convID]
	if st.Size() < offset {
		offset = 0
	}
	if st.Size() == offset {
		w.mu.Unlock()
		return
	}
	w.mu.Unlock()

	steps, newOffset, err := ReadTranscriptSteps(w.brainDir, convID, offset)
	if err != nil {
		return
	}

	w.mu.Lock()
	w.offsets[convID] = newOffset
	w.mu.Unlock()

	if w.onStep != nil {
		for _, step := range steps {
			w.onStep(convID, step)
		}
	}
}
