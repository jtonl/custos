package preprocess

import (
	"bytes"
	"encoding/json"
	"io"
	"math"
	"os"
	"strings"

	"github.com/jtonl/custos/internal/config"
	"github.com/jtonl/custos/internal/shell"
)

const transcriptTailBytes = 256 * 1024

type transcriptMetrics struct {
	ContextTokens      int
	ModelContextWindow int
	RateLimit5hPct     int
	TurnToolCalls      int
	TurnInputTokens    int
	PriorPollStreak    int
}

// computeEffectiveTurnBudget scales ask_turn_input_tokens by remaining 5-hour quota headroom
// when rate_limit_5h_pct is reported: B_eff = B_turn * max((100 - u)/100, min_headroom_scale).
func computeEffectiveTurnBudget(cfg config.ContextGuardConfig, used5hPct int) int {
	if cfg.AskTurnInputTokens <= 0 {
		return 0
	}
	if used5hPct <= 0 {
		return cfg.AskTurnInputTokens
	}
	minScale := cfg.MinHeadroomScale
	if minScale <= 0 || minScale > 1 {
		minScale = 0.15
	}
	scale := float64(100-used5hPct) / 100.0
	if scale < minScale {
		scale = minScale
	}
	return int(math.Round(float64(cfg.AskTurnInputTokens) * scale))
}

// computeEstimatedCallsRemaining estimates how many calls remain in the 5h window at the current context size.
func computeEstimatedCallsRemaining(cfg config.ContextGuardConfig, contextTokens, used5hPct int) int {
	if cfg.BurnRatePctPerM <= 0 || contextTokens <= 0 || used5hPct <= 0 || used5hPct >= 100 {
		return 0
	}
	perCallPct := cfg.BurnRatePctPerM * (float64(contextTokens) / 1_000_000.0)
	if perCallPct <= 0 {
		return 0
	}
	return int(float64(100-used5hPct) / perCallPct)
}

// readTranscriptMetrics tail-reads up to 256 KB of a session JSONL transcript
// (Codex rollout, Claude Code, or Antigravity) to extract context size, quota,
// current-turn tool call count, cumulative turn input tokens, and trailing polling streak.
func readTranscriptMetrics(path string) transcriptMetrics {
	if strings.TrimSpace(path) == "" {
		return transcriptMetrics{}
	}
	f, err := os.Open(path)
	if err != nil {
		return transcriptMetrics{}
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil || info.IsDir() || info.Size() == 0 {
		return transcriptMetrics{}
	}

	size := info.Size()
	offset := int64(0)
	if size > transcriptTailBytes {
		offset = size - transcriptTailBytes
	}
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return transcriptMetrics{}
	}
	buf, err := io.ReadAll(f)
	if err != nil || len(buf) == 0 {
		return transcriptMetrics{}
	}

	// If we seeked into the middle of a line, drop the partial leading line.
	if offset > 0 {
		if nl := bytes.IndexByte(buf, '\n'); nl >= 0 {
			buf = buf[nl+1:]
		} else {
			return transcriptMetrics{}
		}
	}

	var m transcriptMetrics
	var callPolls []bool
	seenClaudeMsgID := map[string]bool{}
	codexTurnFromTokenCount := 0
	codexTurnFromUsageRec := 0

	resetTurn := func() {
		m.TurnToolCalls = 0
		m.TurnInputTokens = 0
		callPolls = callPolls[:0]
		clear(seenClaudeMsgID)
		codexTurnFromTokenCount = 0
		codexTurnFromUsageRec = 0
	}

	for _, rawLine := range bytes.Split(buf, []byte{'\n'}) {
		rawLine = bytes.TrimSpace(rawLine)
		if len(rawLine) == 0 {
			continue
		}
		var obj map[string]any
		if err := json.Unmarshal(rawLine, &obj); err != nil {
			continue
		}

		typ, _ := obj["type"].(string)
		switch typ {
		case "event_msg":
			payload, _ := obj["payload"].(map[string]any)
			if payload == nil {
				continue
			}
			pt, _ := payload["type"].(string)
			switch pt {
			case "task_started":
				resetTurn()
			case "token_count":
				if tok := parseCodexTokenCount(payload, &m); tok > 0 {
					codexTurnFromTokenCount += tok
				}
			}

		case "token_usage_record":
			if payload, ok := obj["payload"].(map[string]any); ok {
				if usage, ok := payload["usage"].(map[string]any); ok {
					if tok := intField(usage, "input_tokens"); tok > 0 {
						m.ContextTokens = tok
						codexTurnFromUsageRec += tok
					}
				}
			}

		case "response_item":
			payload, _ := obj["payload"].(map[string]any)
			if payload == nil {
				continue
			}
			rt, _ := payload["type"].(string)
			if rt == "custom_tool_call" || rt == "function_call" || rt == "local_shell_call" {
				m.TurnToolCalls++
				name, _ := payload["name"].(string)
				args, _ := payload["input"].(string)
				if args == "" {
					args, _ = payload["arguments"].(string)
				}
				callPolls = append(callPolls, isRawCallPolling(name, args))
			}

		case "user":
			// Claude Code user prompt boundary (ignore tool_result messages).
			if msg, ok := obj["message"].(map[string]any); ok {
				if !isClaudeToolResult(msg) {
					resetTurn()
				}
			}

		case "assistant":
			// Claude Code assistant message with usage and tool_use blocks.
			if msg, ok := obj["message"].(map[string]any); ok {
				if model, _ := msg["model"].(string); model != "<synthetic>" {
					if usage, ok := msg["usage"].(map[string]any); ok {
						tok := intField(usage, "input_tokens") +
							intField(usage, "cache_creation_input_tokens") +
							intField(usage, "cache_read_input_tokens")
						if tok > 0 {
							m.ContextTokens = tok
							msgID, _ := msg["id"].(string)
							if msgID == "" || !seenClaudeMsgID[msgID] {
								if msgID != "" {
									seenClaudeMsgID[msgID] = true
								}
								m.TurnInputTokens += tok
							}
						}
					}
				}
				if content, ok := msg["content"].([]any); ok {
					for _, item := range content {
						block, ok := item.(map[string]any)
						if !ok || block["type"] != "tool_use" {
							continue
						}
						m.TurnToolCalls++
						name, _ := block["name"].(string)
						inp, _ := block["input"].(map[string]any)
						cmd, _ := inp["command"].(string)
						callPolls = append(callPolls, isRawCallPolling(name, cmd))
					}
				}
			}

		case "USER_INPUT":
			// Antigravity user turn boundary.
			resetTurn()

		case "PLANNER_RESPONSE":
			// Antigravity model response: input_tokens and cache_read_tokens are disjoint top-level fields.
			tok := intField(obj, "input_tokens") + intField(obj, "cache_read_tokens")
			if tok > 0 {
				m.ContextTokens = tok
				m.TurnInputTokens += tok
			}
			if toolCalls, ok := obj["tool_calls"].([]any); ok {
				for _, item := range toolCalls {
					tc, ok := item.(map[string]any)
					if !ok {
						continue
					}
					m.TurnToolCalls++
					name, _ := tc["name"].(string)
					args, _ := tc["args"].(map[string]any)
					cmd, _ := args["CommandLine"].(string)
					callPolls = append(callPolls, isRawCallPolling(name, cmd))
				}
			}

		default:
			// Generic usage record fallback.
			for _, key := range []string{"usage", "tokenUsage"} {
				if usage, ok := obj[key].(map[string]any); ok {
					tok := intField(usage, "input_tokens") + intField(usage, "inputTokens") +
						intField(usage, "cache_read_input_tokens") + intField(usage, "cachedInputTokens")
					if tok > 0 {
						m.ContextTokens = tok
						m.TurnInputTokens += tok
					}
				}
			}
		}
	}

	// Avoid double-counting Codex token_count + token_usage_record pairs.
	if codexTurnFromTokenCount > 0 {
		m.TurnInputTokens += codexTurnFromTokenCount
	} else if codexTurnFromUsageRec > 0 {
		m.TurnInputTokens += codexTurnFromUsageRec
	}

	// Count trailing consecutive polling calls in the current turn.
	streak := 0
	for i := len(callPolls) - 1; i >= 0; i-- {
		if !callPolls[i] {
			break
		}
		streak++
	}
	m.PriorPollStreak = streak
	return m
}

func parseCodexTokenCount(payload map[string]any, m *transcriptMetrics) int {
	tok := 0
	if info, ok := payload["info"].(map[string]any); ok {
		if ltu, ok := info["last_token_usage"].(map[string]any); ok {
			if t := intField(ltu, "input_tokens"); t > 0 {
				m.ContextTokens = t
				tok = t
			}
		}
		if win := intField(info, "model_context_window"); win > 0 {
			m.ModelContextWindow = win
		}
	}
	if rl, ok := payload["rate_limits"].(map[string]any); ok {
		if primary, ok := rl["primary"].(map[string]any); ok {
			if pct, ok := primary["used_percent"].(float64); ok {
				m.RateLimit5hPct = int(math.Round(pct))
			}
		}
	}
	return tok
}

func isClaudeToolResult(msg map[string]any) bool {
	content, ok := msg["content"].([]any)
	if !ok {
		return false
	}
	for _, item := range content {
		if block, ok := item.(map[string]any); ok && block["type"] == "tool_result" {
			return true
		}
	}
	return false
}

func intField(m map[string]any, key string) int {
	v, ok := m[key]
	if !ok || v == nil {
		return 0
	}
	switch n := v.(type) {
	case float64:
		return int(n)
	case int:
		return n
	default:
		return 0
	}
}

func isRawCallPolling(name, argText string) bool {
	lowerName := strings.ToLower(strings.TrimSpace(name))
	if lowerName == "write_stdin" || lowerName == "writestdin" || lowerName == "relay_wait" {
		return true
	}
	if lowerName == "exec" && strings.Contains(argText, "write_stdin(") && !strings.Contains(argText, "exec_command(") {
		return true
	}
	trimmed := strings.TrimSpace(argText)
	if trimmed == "" {
		return false
	}
	// Quick heuristic for shell polling commands recorded in transcripts.
	lowerArg := strings.ToLower(trimmed)
	for _, pat := range []string{"sleep ", "watch ", "tail -f", "ps -eo", "ps -c ", "ps aux"} {
		if strings.Contains(lowerArg, pat) {
			return true
		}
	}
	return false
}

// isCurrentCallPolling checks whether the incoming PreToolUse call is a polling/wait check.
func isCurrentCallPolling(ev Event, analysis *shell.Analysis) bool {
	switch ev.ToolName {
	case "WriteStdin":
		if poll, ok := ev.ToolInput["is_poll"].(bool); ok {
			return poll
		}
		return true
	case "relay_wait":
		return true
	case "Bash":
		if analysis == nil || len(analysis.Commands) == 0 {
			return false
		}
		hasPollCmd := false
		for _, cmd := range analysis.Commands {
			base := strings.ToLower(cmd.BaseName)
			switch base {
			case "sleep", "watch", "ps", "pgrep":
				hasPollCmd = true
			case "tail":
				for _, a := range cmd.Args {
					if a == "-f" || a == "-F" || a == "--follow" {
						hasPollCmd = true
					}
				}
			case "ls", "grep", "egrep", "rg", "head", "wc", "true":
				// Benign status companions alongside ps/sleep.
			default:
				return false
			}
		}
		return hasPollCmd
	default:
		return false
	}
}
