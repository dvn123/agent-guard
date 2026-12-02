package core

import (
	"strings"
	"testing"
)

func TestToolInputSelectsPresentKeyOverTruthiness(t *testing.T) {
	// The INPUT chain selects on key PRESENCE, not truthiness: an empty
	// tool_input is a valid selection and must not fall through to a later
	// key in the payload.
	payload := map[string]any{
		"tool_input": map[string]any{},
		"arguments":  map[string]any{"command": "should not be selected"},
	}
	got := toolInput(payload)
	m, ok := got.(map[string]any)
	if !ok || len(m) != 0 {
		t.Fatalf("toolInput = %#v, want empty map (tool_input wins on presence)", got)
	}
}

func TestToolInputKeyChainPriority(t *testing.T) {
	for _, key := range []string{"tool_input", "toolInput", "input", "arguments", "parameters"} {
		payload := map[string]any{key: map[string]any{"command": "echo hi"}}
		got := toolInput(payload)
		m, ok := got.(map[string]any)
		if !ok || m["command"] != "echo hi" {
			t.Errorf("toolInput with key %q = %#v, want command echoed", key, got)
		}
	}
}

func TestToolInputCursorFlatShellPayload(t *testing.T) {
	// Cursor's beforeShellExecution has no tool_name concept; the command
	// sits at the payload's top level.
	payload := map[string]any{"hook_event_name": "beforeShellExecution", "command": "cat secrets.env", "cwd": "/tmp"}
	got := toolInput(payload).(map[string]any)
	if got["command"] != "cat secrets.env" {
		t.Fatalf("toolInput = %#v, want flat command captured", got)
	}
}

func TestToolInputCursorFlatReadPayload(t *testing.T) {
	payload := map[string]any{"hook_event_name": "beforeReadFile", "file_path": "/tmp/notes.txt", "content": "key=abc"}
	got := toolInput(payload).(map[string]any)
	if got["file_path"] != "/tmp/notes.txt" || got["content"] != "key=abc" {
		t.Fatalf("toolInput = %#v, want file_path+content captured", got)
	}
}

func TestToolInputEmptyWhenNothingMatches(t *testing.T) {
	got := toolInput(map[string]any{"hook_event_name": "PreToolUse"})
	m, ok := got.(map[string]any)
	if !ok || len(m) != 0 {
		t.Fatalf("toolInput = %#v, want empty map", got)
	}
}

func TestPreTextWalksNestedStrings(t *testing.T) {
	payload := map[string]any{
		"tool_input": map[string]any{
			"command": "echo hi",
			"nested":  map[string]any{"list": []any{"a", "b"}},
		},
	}
	text := preText(payload)
	for _, want := range []string{"echo hi", "a", "b"} {
		if !strings.Contains(text, want) {
			t.Errorf("preText(%q) missing %q", text, want)
		}
	}
}

func TestPreTextSkipsTranscriptPath(t *testing.T) {
	// transcript_path is Claude Code plumbing, never a tool argument; it must
	// never be scanned even though it can contain arbitrary filesystem paths.
	payload := map[string]any{
		"tool_input": map[string]any{
			"transcript_path": "/should/not/appear/anywhere",
			"command":         "echo hi",
		},
	}
	text := preText(payload)
	if strings.Contains(text, "should/not/appear") {
		t.Fatalf("preText(%q) leaked transcript_path", text)
	}
}

func TestPostTextOutputContainerSkipsEchoedInputOutsideContainer(t *testing.T) {
	// A top-level "command" key mirrors tool input and must be skipped when
	// it sits OUTSIDE an output container.
	payload := map[string]any{
		"tool_name": "Bash",
		"command":   "cat ~/.ssh/id_rsa",
		"tool_response": map[string]any{
			"output": "some clean stdout",
		},
	}
	text := postText(payload)
	if strings.Contains(text, "id_rsa") {
		t.Fatalf("postText(%q) leaked the echoed top-level command", text)
	}
	if !strings.Contains(text, "some clean stdout") {
		t.Fatalf("postText(%q) missing real output", text)
	}
}

func TestPostTextScansNestedKeyNamedCommandInsideOutputContainer(t *testing.T) {
	// Once inside a recognized output container, everything is genuine
	// output, including a nested key that happens to be named "command".
	payload := map[string]any{
		"tool_response": map[string]any{
			"output": map[string]any{"command": "this looks like input but IS output"},
		},
	}
	text := postText(payload)
	if !strings.Contains(text, "this looks like input but IS output") {
		t.Fatalf("postText(%q) dropped nested output value under a skip-shaped key", text)
	}
}

func TestPostTextFallsBackToWholePayloadMinusSkipKeys(t *testing.T) {
	// OpenCode's tool.execute.after payload has no recognized output
	// container key at all in some shapes; the fallback walk must still
	// surface real content while excluding echoed-input keys.
	payload := map[string]any{
		"tool_input": map[string]any{"cmd": "cat file"},
		"title":      "a genuine output field",
	}
	text := postText(payload)
	if strings.Contains(text, "cat file") {
		t.Fatalf("postText(%q) leaked skip-key content via fallback", text)
	}
	if !strings.Contains(text, "a genuine output field") {
		t.Fatalf("postText(%q) missing fallback content", text)
	}
}

func TestHookModeMapsEventsAcrossTools(t *testing.T) {
	cases := map[string]string{
		"PreToolUse":           "pre",
		"preToolUse":           "pre",
		"beforeShellExecution": "pre",
		"beforeReadFile":       "pre",
		"UserPromptSubmit":     "pre",
		"UserPromptExpansion":  "pre",
		"PreInvocation":        "pre",
		"PostToolUse":          "post",
		"postToolUse":          "post",
		"afterShellExecution":  "post",
		"PostToolBatch":        "post",
		"SessionStart":         "",
		"Stop":                 "",
		"":                     "",
	}
	for event, want := range cases {
		got := hookMode(map[string]any{"hook_event_name": event})
		if got != want {
			t.Errorf("hookMode(%q) = %q, want %q", event, got, want)
		}
	}
}

func TestHookModeReadsCamelCaseEventName(t *testing.T) {
	// Cursor and Antigravity payloads use hookEventName, not hook_event_name.
	for event, want := range map[string]string{
		"beforeShellExecution": "pre",
		"PreInvocation":        "pre",
		"PreToolUse":           "pre",
		"PostToolUse":          "post",
	} {
		got := hookMode(map[string]any{"hookEventName": event})
		if got != want {
			t.Fatalf("hookMode(camelCase %q) = %q, want %q", event, got, want)
		}
	}
}

func TestPreTextHandlesPromptAndAntigravityPayloads(t *testing.T) {
	t.Run("UserPromptSubmit", func(t *testing.T) {
		payload := map[string]any{
			"hook_event_name": "UserPromptSubmit",
			"prompt":          "use this token",
			"transcript_path": "/ignored/path",
		}
		text := preText(payload)
		if text != "use this token" {
			t.Fatalf("preText = %q, want prompt text only", text)
		}
	})

	t.Run("UserPromptExpansion", func(t *testing.T) {
		payload := map[string]any{
			"hook_event_name": "UserPromptExpansion",
			"command_args":    "secret-arg",
			"prompt":          "/deploy secret-arg",
		}
		text := preText(payload)
		if !strings.Contains(text, "secret-arg") || !strings.Contains(text, "/deploy secret-arg") {
			t.Fatalf("preText = %q, want command_args and prompt", text)
		}
	})

	t.Run("AntigravityPreInvocation", func(t *testing.T) {
		payload := map[string]any{
			"hookEventName":  "PreInvocation",
			"lastUserInput":  "check my key",
			"transcriptPath": "/ignored/transcript.jsonl",
		}
		if text := preText(payload); text != "check my key" {
			t.Fatalf("preText = %q, want lastUserInput only", text)
		}
	})

	t.Run("AntigravityPreToolUse", func(t *testing.T) {
		payload := map[string]any{
			"hookEventName": "PreToolUse",
			"lastUserInput": "user prompt must not leak into tool scan",
			"toolCall": map[string]any{
				"id":   "toolu_01",
				"name": "run_command",
				"args": map[string]any{"CommandLine": "echo hello"},
			},
		}
		if text := preText(payload); text != "echo hello" {
			t.Fatalf("preText = %q, want toolCall.args only", text)
		}
	})
}

func TestPostTextHandlesPostToolBatchAndAntigravityPostToolUse(t *testing.T) {
	t.Run("PostToolBatchScansResponsesOnly", func(t *testing.T) {
		payload := map[string]any{
			"hook_event_name": "PostToolBatch",
			"session_id":      "sess-1",
			"tool_calls": []any{
				map[string]any{
					"tool_name":     "Bash",
					"tool_input":    map[string]any{"command": "echo ignored-input"},
					"tool_response": "Exit code 1\nleaked-error-body",
				},
			},
		}
		text := postText(payload)
		if strings.Contains(text, "ignored-input") {
			t.Fatalf("postText(%q) leaked tool_input", text)
		}
		if !strings.Contains(text, "leaked-error-body") {
			t.Fatalf("postText(%q) missed tool_response", text)
		}
	})

	t.Run("PostToolBatchEmptyResponsesDoNotFallBackToMetadata", func(t *testing.T) {
		payload := map[string]any{
			"hook_event_name": "PostToolBatch",
			"session_id":      "sess-1",
			"tool_calls":      []any{map[string]any{"tool_name": "Bash", "tool_response": ""}},
		}
		if text := postText(payload); text != "" {
			t.Fatalf("postText = %q, want empty string", text)
		}
	})

	t.Run("AntigravityPostToolUseScansErrorOnly", func(t *testing.T) {
		withErr := map[string]any{
			"hookEventName": "PostToolUse",
			"lastUserInput": "ignored prompt",
			"toolCall": map[string]any{
				"id":   "toolu_01",
				"name": "run_command",
				"args": map[string]any{"CommandLine": "ignored cmd"},
			},
			"error": "exit status 1: leaked-err",
		}
		if text := postText(withErr); text != "exit status 1: leaked-err" {
			t.Fatalf("postText(with error) = %q", text)
		}

		noErr := map[string]any{
			"hookEventName":  "PostToolUse",
			"conversationId": "conv-123",
			"lastUserInput":  "ignored prompt",
			"toolCall": map[string]any{
				"id":   "toolu_01",
				"name": "run_command",
				"args": map[string]any{"CommandLine": "ignored cmd"},
			},
		}
		if text := postText(noErr); text != "" {
			t.Fatalf("postText(without error) = %q, want empty string", text)
		}
	})
}
