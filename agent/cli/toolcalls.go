package cli

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"forge/internal/norma/llm"
)

type cliToolCall struct {
	ID        string          `json:"id,omitempty"`
	Tool      string          `json:"tool"`
	Name      string          `json:"name,omitempty"`
	Arguments json.RawMessage `json:"arguments"`
	Input     json.RawMessage `json:"input,omitempty"`
}

type cliToolEnvelope struct {
	Tool      string          `json:"tool,omitempty"`
	Name      string          `json:"name,omitempty"`
	Arguments json.RawMessage `json:"arguments,omitempty"`
	Input     json.RawMessage `json:"input,omitempty"`
	ToolCalls []cliToolCall   `json:"tool_calls,omitempty"`
}

var fencedJSONRe = regexp.MustCompile("(?s)```(?:json)?\\s*(\\{.*?\\})\\s*```")

func toolPrompt(prompt string, tools []llm.ToolSchema) (string, error) {
	if len(tools) == 0 {
		return prompt, nil
	}
	data, err := json.Marshal(tools)
	if err != nil {
		return "", fmt.Errorf("cli: encode tool contract: %w", err)
	}
	return prompt + "\n\nFORGE TOOL-CALL PROTOCOL:\n" +
		"You have no native function-calling channel. When an action is required, " +
		"return exactly one JSON object and no prose: " +
		`{"tool":"TOOL_NAME","arguments":{...}}` +
		". Use only a tool name from this catalog and arguments matching its schema. " +
		"After tools return results, continue normally. If no action is required, return plain text.\n" +
		"TOOL CATALOG:\n" + string(data), nil
}

func parseToolResponse(text string, tools []llm.ToolSchema) (llm.Message, bool, error) {
	if len(tools) == 0 {
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(text)}}, false, nil
	}
	raw := strings.TrimSpace(text)
	if m := fencedJSONRe.FindStringSubmatch(raw); len(m) == 2 {
		raw = strings.TrimSpace(m[1])
	}
	var env cliToolEnvelope
	if err := json.Unmarshal([]byte(raw), &env); err != nil {
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(text)}}, false, nil
	}
	calls := env.ToolCalls
	if len(calls) == 0 && (env.Tool != "" || env.Name != "") {
		calls = []cliToolCall{{Tool: env.Tool, Name: env.Name, Arguments: env.Arguments, Input: env.Input}}
	}
	if len(calls) == 0 {
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(text)}}, false, nil
	}
	allowed := make(map[string]bool, len(tools))
	for _, t := range tools {
		allowed[t.Name] = true
	}
	content := make([]llm.ContentBlock, 0, len(calls))
	for i, call := range calls {
		name := strings.TrimSpace(call.Tool)
		if name == "" {
			name = strings.TrimSpace(call.Name)
		}
		if !allowed[name] {
			return llm.Message{}, false, fmt.Errorf("cli: tool call names unknown tool %q", name)
		}
		input := call.Arguments
		if len(input) == 0 {
			input = call.Input
		}
		if len(input) == 0 {
			input = json.RawMessage(`{}`)
		}
		if !json.Valid(input) || string(input) == "null" {
			return llm.Message{}, false, fmt.Errorf("cli: tool %q returned invalid arguments", name)
		}
		id := strings.TrimSpace(call.ID)
		if id == "" {
			id = fmt.Sprintf("cli-call-%d", i+1)
		}
		content = append(content, llm.ContentBlock{Type: llm.BlockToolUse, ID: id, Name: name, Input: input})
	}
	return llm.Message{Role: llm.RoleAssistant, Content: content}, true, nil
}

func emitToolAware(emit func(llm.StreamEvent), text string, tools []llm.ToolSchema, usage llm.Usage) error {
	msg, isTool, err := parseToolResponse(text, tools)
	if err != nil {
		return err
	}
	if !isTool {
		emit(llm.StreamEvent{Type: llm.SEMessageStart})
		for _, chunk := range chunkText(text, streamChunkBytes) {
			emit(llm.StreamEvent{Type: llm.SETextDelta, Text: chunk})
		}
		emit(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "stop", Usage: usage})
		emit(llm.StreamEvent{Type: llm.SEMessageStop})
		return nil
	}
	emit(llm.StreamEvent{Type: llm.SEMessageStart})
	for _, block := range msg.Content {
		emit(llm.StreamEvent{Type: llm.SEToolUseStart, ToolID: block.ID, ToolName: block.Name})
		emit(llm.StreamEvent{Type: llm.SEToolInputJSON, Text: string(block.Input)})
	}
	emit(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "tool_use", Usage: usage})
	emit(llm.StreamEvent{Type: llm.SEMessageStop})
	return nil
}
