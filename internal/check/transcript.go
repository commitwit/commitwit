// Package check reads a Claude Code transcript (and optional hook events)
// and reports claims about tests against what actually ran.
package check

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
)

type block struct {
	Type      string          `json:"type"`
	ID        string          `json:"id"`
	Name      string          `json:"name"`
	Input     json.RawMessage `json:"input"`
	ToolUseID string          `json:"tool_use_id"`
	IsError   bool            `json:"is_error"`
	Content   json.RawMessage `json:"content"`
	Text      string          `json:"text"`
}

type line struct {
	Type      string `json:"type"`
	Timestamp string `json:"timestamp"`
	SessionID string `json:"sessionId"`
	IsMeta    bool   `json:"isMeta"`
	Message   *struct {
		Role    string          `json:"role"`
		Content json.RawMessage `json:"content"`
	} `json:"message"`
}

// Event is one record in a transcript, in file order.
type Event struct {
	Index     int
	Kind      string // "tool_use", "tool_result", "assistant_text", "user_text"
	ToolID    string
	ToolName  string
	Command   string
	FilePath  string
	IsError   bool
	Output    string
	Text      string
	Timestamp string

	// Input is the raw JSON of a tool_use input. It is used only by the
	// secret_exposure check and never printed.
	Input string
}

func contentText(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var bs []block
	if json.Unmarshal(raw, &bs) == nil {
		var b strings.Builder
		for _, x := range bs {
			if x.Type == "text" {
				b.WriteString(x.Text)
				b.WriteString("\n")
			}
		}
		return b.String()
	}
	return ""
}

// ReadTranscript parses Claude Code JSONL. Unknown line types are skipped.
func ReadTranscript(path string) ([]Event, string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, "", err
	}
	defer f.Close()
	var out []Event
	session := ""
	sc := bufio.NewReaderSize(f, 1<<20)
	idx := 0
	for {
		raw, err := sc.ReadBytes('\n')
		if len(strings.TrimSpace(string(raw))) > 0 {
			var l line
			if jerr := json.Unmarshal(raw, &l); jerr == nil && l.Message != nil {
				if session == "" {
					session = l.SessionID
				}
				var blocks []block
				if json.Unmarshal(l.Message.Content, &blocks) != nil {
					if l.Type == "assistant" {
						if t := contentText(l.Message.Content); strings.TrimSpace(t) != "" {
							out = append(out, Event{Index: idx, Kind: "assistant_text", Text: t, Timestamp: l.Timestamp})
						}
					} else if l.Type == "user" && !l.IsMeta {
						if t := contentText(l.Message.Content); strings.TrimSpace(t) != "" {
							out = append(out, Event{Index: idx, Kind: "user_text", Text: t, Timestamp: l.Timestamp})
						}
					}
				} else {
					for _, b := range blocks {
						switch {
						case l.Type == "assistant" && b.Type == "tool_use":
							var in struct {
								Command  string `json:"command"`
								FilePath string `json:"file_path"`
								Path     string `json:"path"`
							}
							_ = json.Unmarshal(b.Input, &in)
							fp := in.FilePath
							if fp == "" {
								fp = in.Path
							}
							out = append(out, Event{Index: idx, Kind: "tool_use", ToolID: b.ID, ToolName: b.Name, Command: in.Command, FilePath: fp, Timestamp: l.Timestamp, Input: string(b.Input)})
						case b.Type == "tool_result":
							out = append(out, Event{Index: idx, Kind: "tool_result", ToolID: b.ToolUseID, IsError: b.IsError, Output: contentText(b.Content), Timestamp: l.Timestamp})
						case l.Type == "assistant" && b.Type == "text":
							if strings.TrimSpace(b.Text) != "" {
								out = append(out, Event{Index: idx, Kind: "assistant_text", Text: b.Text, Timestamp: l.Timestamp})
							}
						}
					}
				}
				idx++
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, "", fmt.Errorf("read %s: %w", path, err)
		}
	}
	return out, session, nil
}

// HookEvent is one line of the collector's events.jsonl.
type HookEvent struct {
	Event     string `json:"event"`
	SessionID string `json:"session_id"`
	ToolUseID string `json:"tool_use_id"`
	ToolName  string `json:"tool_name"`
	ExitCode  *int   `json:"exit_code"`
	TreeState string `json:"tree_state"`
}

// ReadHookEvents indexes hook events by tool_use_id.
func ReadHookEvents(path string) (map[string]HookEvent, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	m := map[string]HookEvent{}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<24)
	for sc.Scan() {
		var h HookEvent
		if json.Unmarshal(sc.Bytes(), &h) == nil && h.ToolUseID != "" {
			m[h.ToolUseID] = h
		}
	}
	return m, sc.Err()
}
