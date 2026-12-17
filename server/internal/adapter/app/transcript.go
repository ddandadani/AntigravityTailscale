package app

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/antigravity-pocket/antigravity-pocket/server/internal/model"
)

const (
	MaxTranscriptLineBytes = 16 << 20 // 16 MiB cap per JSONL line (prevents OOM DoS)
	maxConcurrentFullReads = 4
)

var (
	userRequestRe = regexp.MustCompile(`(?s)<USER_REQUEST>\s*(.*?)\s*</USER_REQUEST>`)
	metaBlockRe   = regexp.MustCompile(`(?s)<(?:ADDITIONAL_METADATA|USER_SETTINGS_CHANGE)>.*?</(?:ADDITIONAL_METADATA|USER_SETTINGS_CHANGE)>`)
	fullReadSem   = make(chan struct{}, maxConcurrentFullReads)
)

type rawTranscriptEntry struct {
	StepIndex       int           `json:"step_index"`
	Source          string        `json:"source"`
	Type            string        `json:"type"`
	Status          string        `json:"status"`
	CreatedAt       string        `json:"created_at"`
	Content         string        `json:"content"`
	Thinking        string        `json:"thinking"`
	Model           string        `json:"model"`
	InputTokens     int           `json:"input_tokens"`
	CacheReadTokens int           `json:"cache_read_tokens"`
	OutputTokens    int           `json:"output_tokens"`
	TruncatedFields []string      `json:"truncated_fields"`
	ToolCalls       []rawToolCall `json:"tool_calls"`
	Media           []rawMedia    `json:"media"`
}

type rawMedia struct {
	MimeType string `json:"mime_type"`
	URI      string `json:"uri"`
}

type rawToolCall struct {
	ID   string         `json:"id"`
	Name string         `json:"name"`
	Args map[string]any `json:"args"`
}

func TranscriptRelPath(convID string) string {
	return filepath.Join(convID, ".system_generated", "logs", "transcript.jsonl")
}

func TranscriptFullRelPath(convID string) string {
	return filepath.Join(convID, ".system_generated", "logs", "transcript_full.jsonl")
}

func TranscriptPath(brainDir, convID string) string {
	return filepath.Join(brainDir, TranscriptRelPath(convID))
}

func TranscriptFullPath(brainDir, convID string) string {
	return filepath.Join(brainDir, TranscriptFullRelPath(convID))
}

// openConfinedTranscript opens a transcript file safely via os.OpenRoot (rejects symlinks & FIFOs).
func openConfinedTranscript(brainDir, convID, filename string) (*os.File, error) {
	if !model.IsValidConversationID(convID) {
		return nil, model.ErrInvalidPath
	}
	brainRoot, err := os.OpenRoot(brainDir)
	if err != nil {
		return nil, err
	}
	defer brainRoot.Close()

	rel := filepath.Join(convID, ".system_generated", "logs", filename)
	f, err := brainRoot.Open(rel)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, model.ErrInvalidPath
	}
	return f, nil
}

// readBoundedLine reads one '\n'-terminated line up to maxBytes without ever allocating > maxBytes.
// If the line exceeds maxBytes, it drains until '\n' (or EOF) and reports oversized=true plus exact bytes consumed.
func readBoundedLine(r *bufio.Reader, maxBytes int) (line []byte, consumed int64, oversized bool, complete bool, err error) {
	var buf bytes.Buffer
	for {
		frag, readErr := r.ReadSlice('\n')
		consumed += int64(len(frag))
		if !oversized {
			if buf.Len()+len(frag) > maxBytes {
				oversized = true
				buf.Reset()
			} else {
				buf.Write(frag)
			}
		}
		if readErr == nil {
			return buf.Bytes(), consumed, oversized, true, nil
		}
		if errors.Is(readErr, bufio.ErrBufferFull) {
			continue
		}
		return buf.Bytes(), consumed, oversized, false, readErr
	}
}

// ReadTranscriptSteps parses JSONL transcript entries starting at byteOffset,
// capping individual lines at MaxTranscriptLineBytes so giant outputs cannot OOM pocketd.
func ReadTranscriptSteps(brainDir, convID string, byteOffset int64) ([]model.MessageStep, int64, error) {
	f, err := openConfinedTranscript(brainDir, convID, "transcript.jsonl")
	if err != nil {
		return nil, byteOffset, err
	}
	defer f.Close()
	return readStepsFromReader(f, byteOffset, -1)
}

// ReadTranscriptStepsFromPath reads directly from a path (useful for unit tests and fuzz harnesses).
func ReadTranscriptStepsFromPath(path string, byteOffset int64) ([]model.MessageStep, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, byteOffset, err
	}
	defer f.Close()
	return readStepsFromReader(f, byteOffset, -1)
}

func readStepsFromReader(f *os.File, byteOffset int64, maxSteps int) ([]model.MessageStep, int64, error) {
	if byteOffset > 0 {
		if _, err := f.Seek(byteOffset, io.SeekStart); err != nil {
			return nil, byteOffset, err
		}
	}

	reader := bufio.NewReaderSize(f, 64*1024)
	pos := byteOffset
	var steps []model.MessageStep
	syntheticIdx := 0

	for {
		line, consumed, oversized, complete, err := readBoundedLine(reader, MaxTranscriptLineBytes)
		if consumed > 0 {
			if oversized {
				if complete {
					pos += consumed
					steps = append(steps, model.MessageStep{
						StepIndex: syntheticIdx,
						Role:      "system",
						Content:   "[Step omitted: transcript line exceeded 16 MiB safety limit]",
						Status:    "DONE",
						Truncated: true,
					})
					syntheticIdx++
				}
			} else {
				trimmed := bytes.TrimSpace(line)
				if len(trimmed) > 0 {
					if step, ok := ParseTranscriptLine(trimmed); ok {
						steps = append(steps, step)
						syntheticIdx = step.StepIndex + 1
						pos += consumed
					} else if complete {
						pos += consumed
					}
				} else if complete {
					pos += consumed
				}
			}
		}
		if maxSteps > 0 && len(steps) >= maxSteps {
			break
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return steps, pos, err
		}
	}
	return steps, pos, nil
}

// ReadFirstUserSummary streams transcript.jsonl and stops immediately at the first user turn.
func ReadFirstUserSummary(brainDir, convID string) (string, time.Time) {
	f, err := openConfinedTranscript(brainDir, convID, "transcript.jsonl")
	if err != nil {
		return "", time.Time{}
	}
	defer f.Close()

	reader := bufio.NewReaderSize(f, 32*1024)
	for i := 0; i < 64; i++ {
		line, consumed, oversized, _, err := readBoundedLine(reader, 1<<20)
		if consumed > 0 && !oversized {
			if step, ok := ParseTranscriptLine(bytes.TrimSpace(line)); ok {
				if step.Role == "user" && strings.TrimSpace(step.Content) != "" {
					return strings.TrimSpace(step.Content), step.CreatedAt
				}
			}
		}
		if err != nil {
			break
		}
	}
	return "", time.Time{}
}

// ReadFullStep streams transcript_full.jsonl line-by-line (never buffering all steps in RAM)
// guarded by a concurrency semaphore to prevent parallel OOM amplification.
func ReadFullStep(brainDir, convID string, stepIndex int) (model.MessageStep, error) {
	if !model.IsValidConversationID(convID) {
		return model.MessageStep{}, model.ErrInvalidPath
	}
	fullReadSem <- struct{}{}
	defer func() { <-fullReadSem }()

	f, err := openConfinedTranscript(brainDir, convID, "transcript_full.jsonl")
	if err != nil {
		f, err = openConfinedTranscript(brainDir, convID, "transcript.jsonl")
		if err != nil {
			return model.MessageStep{}, model.ErrNotFound
		}
	}
	defer f.Close()

	reader := bufio.NewReaderSize(f, 64*1024)
	for {
		line, consumed, oversized, _, readErr := readBoundedLine(reader, MaxTranscriptLineBytes)
		if consumed > 0 && !oversized {
			if step, ok := ParseTranscriptLine(bytes.TrimSpace(line)); ok && step.StepIndex == stepIndex {
				return step, nil
			}
		}
		if readErr != nil {
			break
		}
	}
	return model.MessageStep{}, model.ErrNotFound
}

// ParseTranscriptLine parses a single Antigravity JSONL transcript line cleanly.
func ParseTranscriptLine(line []byte) (model.MessageStep, bool) {
	if len(line) == 0 || len(line) > MaxTranscriptLineBytes {
		return model.MessageStep{}, false
	}
	var raw rawTranscriptEntry
	if err := json.Unmarshal(line, &raw); err != nil {
		return model.MessageStep{}, false
	}

	createdAt, _ := time.Parse(time.RFC3339Nano, raw.CreatedAt)
	step := model.MessageStep{
		StepIndex:       raw.StepIndex,
		Status:          raw.Status,
		Model:           raw.Model,
		Thinking:        strings.TrimSpace(raw.Thinking),
		Truncated:       len(raw.TruncatedFields) > 0,
		InputTokens:     raw.InputTokens,
		OutputTokens:    raw.OutputTokens,
		CacheReadTokens: raw.CacheReadTokens,
		CreatedAt:       createdAt,
	}

	switch {
	case raw.Type == "USER_INPUT" || strings.HasPrefix(raw.Source, "USER"):
		step.Role = "user"
		step.Content = extractUserContent(raw.Content)
		if att := formatMediaAttachments(raw.Media); att != "" {
			if step.Content != "" {
				step.Content += "\n" + att
			} else {
				step.Content = att
			}
		}
	case raw.Type == "PLANNER_RESPONSE":
		step.Role = "assistant"
		step.Content = strings.TrimSpace(raw.Content)
		if len(raw.ToolCalls) > 0 {
			step.ToolCalls = make([]model.ToolCallInfo, 0, len(raw.ToolCalls))
			for _, tc := range raw.ToolCalls {
				step.ToolCalls = append(step.ToolCalls, model.ToolCallInfo{
					ID:     tc.ID,
					Name:   tc.Name,
					Args:   normalizeToolArgs(tc.Args),
					Status: raw.Status,
				})
			}
		}
	case raw.Type == "GENERIC":
		step.Role = "tool"
		step.Content = cleanToolOutput(raw.Content)
	default:
		step.Role = "system"
		step.Content = strings.TrimSpace(raw.Content)
	}

	return step, true
}

func extractUserContent(raw string) string {
	if m := userRequestRe.FindStringSubmatch(raw); len(m) == 2 {
		return strings.TrimSpace(m[1])
	}
	cleaned := metaBlockRe.ReplaceAllString(raw, "")
	return strings.TrimSpace(cleaned)
}

func formatMediaAttachments(media []rawMedia) string {
	if len(media) == 0 {
		return ""
	}
	parts := make([]string, 0, len(media))
	for _, m := range media {
		kind := "attachment"
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(m.MimeType)), "image/") {
			kind = "image"
		}
		uri := strings.ReplaceAll(strings.TrimSpace(m.URI), "\\", "/")
		base := filepath.Base(uri)
		if base == "" || base == "." || base == "/" {
			parts = append(parts, "["+kind+"]")
		} else {
			parts = append(parts, "["+kind+": "+base+"]")
		}
	}
	return strings.Join(parts, " ")
}

func cleanToolOutput(raw string) string {
	lines := strings.Split(raw, "\n")
	start := 0
	for start < len(lines) && start < 3 {
		l := strings.TrimSpace(lines[start])
		if strings.HasPrefix(l, "Created At:") || strings.HasPrefix(l, "Completed At:") {
			start++
			continue
		}
		break
	}
	return strings.TrimSpace(strings.Join(lines[start:], "\n"))
}

func normalizeToolArgs(in map[string]any) map[string]any {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		if s, ok := v.(string); ok {
			var decoded any
			if err := json.Unmarshal([]byte(s), &decoded); err == nil {
				out[k] = decoded
				continue
			}
		}
		out[k] = v
	}
	return out
}
