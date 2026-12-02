package integration

import (
	"encoding/json"

	"github.com/dvn123/agent-guard/internal/core"
)

// antigravityAdapter renders JSON decisions for Antigravity's hook protocol
// (hooks.json): PreToolUse allow/deny, PreInvocation terminate with user-only
// errorMessage, and PostToolUse overwriteResult for failed-call error text.
// Antigravity PostToolUse does not receive normal tool stdout on stdin, only
// toolCall and an optional error string.
type antigravityAdapter struct{}

func (antigravityAdapter) Emit(payload map[string]any, decision core.Decision) Output {
	switch core.HookEventName(payload) {
	case "PreInvocation":
		if !decision.Verdict.Block {
			return Output{Stdout: "{}\n"}
		}
		body, _ := json.Marshal(map[string]any{
			"injectSteps": []map[string]any{
				{"errorMessage": map[string]string{"userMessage": reason(decision)}},
			},
			"terminationBehavior": "terminate",
		})
		return Output{Stdout: string(body) + "\n"}
	case "PostToolUse":
		if !decision.Verdict.Block {
			return Output{Stdout: "{}\n"}
		}
		body, _ := json.Marshal(map[string]string{
			"overwriteResult": replacement(decision),
		})
		return Output{Stdout: string(body) + "\n"}
	}

	if decision.Mode == "post" {
		if !decision.Verdict.Block {
			return Output{Stdout: "{}\n"}
		}
		body, _ := json.Marshal(map[string]string{
			"overwriteResult": replacement(decision),
		})
		return Output{Stdout: string(body) + "\n"}
	}

	if !decision.Verdict.Block {
		return Output{Stdout: "{\"decision\":\"allow\"}\n"}
	}
	body, _ := json.Marshal(map[string]string{
		"decision": "deny",
		"reason":   reason(decision),
	})
	return Output{Stdout: string(body) + "\n"}
}
