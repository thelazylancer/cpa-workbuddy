package workbuddy

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"regexp"
	"strings"
	"unicode"
)

const (
	maxMarkupBlockBytes = 256 * 1024
)

// splitSSEJSONObjects splits glued JSON objects emitted inside a single SSE
// data: line (e.g. `{...}{...}`). Valid single JSON payloads take the fast
// path with zero extra allocations.
func splitSSEJSONObjects(payload []byte) [][]byte {
	trimmed := bytes.TrimSpace(payload)
	if len(trimmed) == 0 || trimmed[0] != '{' || json.Valid(trimmed) {
		return [][]byte{payload}
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	var parts [][]byte
	for {
		var obj json.RawMessage
		if err := dec.Decode(&obj); err != nil {
			if err == io.EOF {
				break
			}
			return [][]byte{payload}
		}
		p := bytes.TrimSpace(obj)
		if len(p) == 0 || p[0] != '{' {
			return [][]byte{payload}
		}
		parts = append(parts, bytes.Clone(p))
	}
	if len(parts) < 2 {
		return [][]byte{payload}
	}
	return parts
}

func syntheticToolCallID() string {
	var buf [8]byte
	_, _ = rand.Read(buf[:])
	return "call_wb_" + hex.EncodeToString(buf[:])
}

type dsmlVariant struct {
	sep         string
	open        string
	close       string
	invokeClose string
	paramClose  string
	invokeRE    *regexp.Regexp
	paramRE     *regexp.Regexp
}

var (
	dsmlNameRE      = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.:-]{0,63}$`)
	dsmlVariantList = buildDSMLVariants()
	dsmlMaxOpener   = maxDSMLOpenerLen()
)

func buildDSMLVariants() []dsmlVariant {
	seps := []string{"｜｜", "｜", "|"}
	blockNames := []string{"calls", "function_calls"}
	out := make([]dsmlVariant, 0, len(seps)*len(blockNames))
	for _, sep := range seps {
		escaped := regexp.QuoteMeta("<" + sep + "DSML" + sep)
		invokeRE := regexp.MustCompile(escaped + `\s+invoke\s+name="([^"]*)"\s*>`)
		paramRE := regexp.MustCompile(escaped + `\s+parameter\s+name="([^"]*)"(?:\s+string="(true|false)")?\s*>`)
		for _, name := range blockNames {
			out = append(out, dsmlVariant{
				sep:         sep,
				open:        "<" + sep + "DSML" + sep + " " + name + ">",
				close:       "</" + sep + "DSML" + sep + " " + name + ">",
				invokeClose: "</" + sep + "DSML" + sep + " invoke>",
				paramClose:  "</" + sep + "DSML" + sep + " parameter>",
				invokeRE:    invokeRE,
				paramRE:     paramRE,
			})
		}
	}
	return out
}

func maxDSMLOpenerLen() int {
	maxLen := 0
	for _, v := range dsmlVariantList {
		if len(v.open) > maxLen {
			maxLen = len(v.open)
		}
	}
	return maxLen
}

type recoveredToolCall struct {
	ID        string
	Name      string
	Arguments string
}

// dsmlMarkupRepair is a byte-exact streaming state machine that recovers
// leaked DeepSeek DSML tool-call blocks back into structured tool calls.
type dsmlMarkupRepair struct {
	allowed   map[string]bool
	hold      string
	inBlock   bool
	variant   dsmlVariant
	converted int
}

func newDSMLMarkupRepair(allowed map[string]bool) *dsmlMarkupRepair {
	return &dsmlMarkupRepair{allowed: allowed}
}

func endsPartialDSMLOpener(s string) bool {
	if s == "" {
		return false
	}
	limit := min(dsmlMaxOpener, len(s))
	for size := 1; size <= limit; size++ {
		tail := s[len(s)-size:]
		for _, v := range dsmlVariantList {
			if strings.HasPrefix(v.open, tail) {
				return true
			}
		}
	}
	return false
}

func (r *dsmlMarkupRepair) hasPending() bool {
	return r.inBlock || r.hold != ""
}

func (r *dsmlMarkupRepair) feed(text string) (string, []recoveredToolCall) {
	s := r.hold + text
	r.hold = ""
	var emit strings.Builder
	var calls []recoveredToolCall

	for {
		if !r.inBlock {
			best := -1
			var chosen dsmlVariant
			for _, cand := range dsmlVariantList {
				if idx := strings.Index(s, cand.open); idx >= 0 && (best < 0 || idx < best) {
					best = idx
					chosen = cand
				}
			}
			if best < 0 {
				if endsPartialDSMLOpener(s) {
					r.hold = s
				} else {
					emit.WriteString(s)
				}
				break
			}
			if endsPartialDSMLOpener(s[best:]) && len(s)-best < dsmlMaxOpener {
				emit.WriteString(s[:best])
				r.hold = s[best:]
				break
			}
			emit.WriteString(s[:best])
			s = s[best+len(chosen.open):]
			r.inBlock = true
			r.variant = chosen
			continue
		}
		end := strings.Index(s, r.variant.close)
		if end < 0 {
			if len(s) > maxMarkupBlockBytes {
				emit.WriteString(r.variant.open)
				emit.WriteString(s)
				r.inBlock = false
				break
			}
			r.hold = s
			break
		}
		inner := s[:end]
		s = s[end+len(r.variant.close):]
		r.inBlock = false
		if parsed, ok := r.parseBlock(inner, r.variant); ok {
			calls = append(calls, parsed...)
			r.converted += len(parsed)
			continue
		}
		emit.WriteString(r.variant.open)
		emit.WriteString(inner)
		emit.WriteString(r.variant.close)
	}
	return emit.String(), calls
}

func (r *dsmlMarkupRepair) flush() string {
	out := r.hold
	if r.inBlock {
		out = r.variant.open + out
	}
	r.hold = ""
	r.inBlock = false
	return out
}

func (r *dsmlMarkupRepair) parseBlock(inner string, v dsmlVariant) ([]recoveredToolCall, bool) {
	strict := len(r.allowed) > 0
	var out []recoveredToolCall
	pos := 0
	for {
		loc := v.invokeRE.FindStringSubmatchIndex(inner[pos:])
		if loc == nil {
			break
		}
		matchStart := pos + loc[0]
		matchEnd := pos + loc[1]
		nameStart := pos + loc[2]
		nameEnd := pos + loc[3]
		if strings.TrimSpace(inner[pos:matchStart]) != "" {
			return nil, false
		}
		name := inner[nameStart:nameEnd]
		closeIdx := strings.Index(inner[matchEnd:], v.invokeClose)
		if closeIdx < 0 {
			return nil, false
		}
		paramBody := inner[matchEnd : matchEnd+closeIdx]
		args, ok := parseDSMLParams(paramBody, v.paramRE, v.paramClose)
		if !ok {
			return nil, false
		}
		if strict {
			if !r.allowed[name] {
				return nil, false
			}
		} else if !dsmlNameRE.MatchString(name) {
			return nil, false
		}
		out = append(out, recoveredToolCall{
			ID:        syntheticToolCallID(),
			Name:      name,
			Arguments: args,
		})
		pos = matchEnd + closeIdx + len(v.invokeClose)
	}
	if len(out) == 0 || strings.TrimSpace(inner[pos:]) != "" {
		return nil, false
	}
	return out, true
}

func parseDSMLParams(body string, paramRE *regexp.Regexp, paramClose string) (string, bool) {
	args := make(map[string]any)
	pos := 0
	for {
		loc := paramRE.FindStringSubmatchIndex(body[pos:])
		if loc == nil {
			break
		}
		matchStart := pos + loc[0]
		matchEnd := pos + loc[1]
		if strings.TrimSpace(body[pos:matchStart]) != "" {
			return "", false
		}
		name := body[pos+loc[2] : pos+loc[3]]
		isStr := loc[4] >= 0 && body[pos+loc[4]:pos+loc[5]] == "true"
		closeIdx := strings.Index(body[matchEnd:], paramClose)
		if closeIdx < 0 {
			return "", false
		}
		raw := body[matchEnd : matchEnd+closeIdx]
		pos = matchEnd + closeIdx + len(paramClose)
		if isStr {
			args[name] = raw
			continue
		}
		var parsed any
		if json.Unmarshal([]byte(raw), &parsed) == nil {
			args[name] = parsed
		} else {
			args[name] = raw
		}
	}
	if strings.TrimSpace(body[pos:]) != "" {
		return "", false
	}
	encoded, err := json.Marshal(args)
	if err != nil {
		return "", false
	}
	return string(encoded), true
}

// Hy4 leaked markup recovery (aggregated Chat completion only).
var (
	hy4LeadingClosersRE = regexp.MustCompile(`^(?:\r?\n)*(?:</(?:parameter|invoke|function_results)>[ \t]*(?:\r?\n|$))+(?:\r?\n)?`)
	hy4ThinkOpenRE      = regexp.MustCompile(`^[\r\n]*<(mm:think|think:[A-Za-z0-9_-]{1,32})>`)
	hy4OrphanThinkRE    = regexp.MustCompile(`(?:\r?\n)?</(?:mm:)?think>[ \t\r\n]*$`)
	hy4ToolOpenRE       = regexp.MustCompile(`<tool_calls:([A-Za-z0-9_-]{1,32})>[ \t\r\n]*`)
	hy4FenceLineRE      = regexp.MustCompile("^[ \t]{0,3}(`{3,}|~{3,})")
)

// isInsideMarkdownFence reports whether offset falls inside a fenced code
// block or inline backtick span so documentation examples are never rewritten.
func isInsideMarkdownFence(text string, offset int) bool {
	if offset <= 0 {
		return false
	}
	if offset > len(text) {
		offset = len(text)
	}
	prefix := text[:offset]
	var fence string
	ticks := 0
	for _, line := range strings.Split(prefix, "\n") {
		if m := hy4FenceLineRE.FindStringSubmatch(line); m != nil {
			delim := m[1]
			if fence == "" {
				fence = delim
				continue
			}
			if delim[0] == fence[0] && len(delim) >= len(fence) && strings.TrimSpace(line[len(m[0]):]) == "" {
				fence = ""
				continue
			}
		}
		if fence != "" {
			continue
		}
		for i := 0; i < len(line); i++ {
			if line[i] == '`' {
				j := i
				for j < len(line) && line[j] == '`' {
					j++
				}
				n := j - i
				if ticks == 0 {
					ticks = n
				} else if ticks == n {
					ticks = 0
				}
				i = j - 1
			}
		}
	}
	return fence != "" || ticks != 0
}

func repairHy4Aggregated(content string, allowed map[string]bool) (newContent, reasoning string, calls []recoveredToolCall) {
	if !strings.Contains(content, "<") {
		return content, "", nil
	}
	text := content
	if loc := hy4LeadingClosersRE.FindStringIndex(text); loc != nil {
		text = text[loc[1]:]
	}
	if m := hy4ThinkOpenRE.FindStringSubmatchIndex(text); m != nil {
		tag := text[m[2]:m[3]]
		closeTag := "</" + tag + ">"
		if closeIdx := strings.Index(text[m[1]:], closeTag); closeIdx >= 0 {
			inner := text[m[1] : m[1]+closeIdx]
			if !isInsideMarkdownFence(inner, len(inner)) {
				reasoning = strings.Trim(inner, "\r\n")
				rest := text[m[1]+closeIdx+len(closeTag):]
				rest = strings.TrimLeft(rest, " \t")
				rest = strings.TrimPrefix(rest, "\r\n")
				rest = strings.TrimPrefix(rest, "\n")
				text = rest
			}
		}
	}
	if loc := hy4OrphanThinkRE.FindStringIndex(text); loc != nil && !isInsideMarkdownFence(text, loc[0]) {
		text = text[:loc[0]]
	}

	if len(allowed) > 0 {
		if idx := strings.Index(text, "<tool_calls:"); idx >= 0 && len(text)-idx <= maxMarkupBlockBytes && !isInsideMarkdownFence(text, idx) {
			if idx == 0 || strings.ContainsRune("\n.!?。！？…", rune(text[idx-1])) {
				if parsed, ok := parseHy4ToolBlock(text[idx:], allowed); ok {
					text = text[:idx]
					calls = parsed
				}
			}
		}
	}
	return text, reasoning, calls
}

func parseHy4ToolBlock(tail string, allowed map[string]bool) ([]recoveredToolCall, bool) {
	m := hy4ToolOpenRE.FindStringSubmatchIndex(tail)
	if m == nil || m[0] != 0 {
		return nil, false
	}
	suffix := regexp.QuoteMeta(tail[m[2]:m[3]])
	callOpenRE := regexp.MustCompile(`^<tool_call:` + suffix + `>\s*([A-Za-z0-9_][A-Za-z0-9_.:-]{0,63})\s*`)
	fieldRE := regexp.MustCompile(`^<arg_key:` + suffix + `>([^<]+)</arg_key:` + suffix + `>\s*<arg_value:` + suffix + `>([^<]*)</arg_value:` + suffix + `>\s*`)
	callCloseRE := regexp.MustCompile(`^</tool_call:` + suffix + `>\s*`)
	blockCloseRE := regexp.MustCompile(`^</tool_calls:` + suffix + `>\s*$`)

	pos := m[1]
	var out []recoveredToolCall
	for {
		cm := callOpenRE.FindStringSubmatchIndex(tail[pos:])
		if cm == nil {
			break
		}
		name := tail[pos+cm[2] : pos+cm[3]]
		if !allowed[name] {
			return nil, false
		}
		pos += cm[1]
		args := make(map[string]any)
		for {
			fm := fieldRE.FindStringSubmatchIndex(tail[pos:])
			if fm == nil {
				break
			}
			k := tail[pos+fm[2] : pos+fm[3]]
			rawV := tail[pos+fm[4] : pos+fm[5]]
			if _, dup := args[k]; dup {
				return nil, false
			}
			var parsed any
			if json.Unmarshal([]byte(rawV), &parsed) == nil {
				args[k] = parsed
			} else {
				args[k] = rawV
			}
			pos += fm[1]
		}
		closeLoc := callCloseRE.FindStringIndex(tail[pos:])
		if closeLoc == nil {
			return nil, false
		}
		pos += closeLoc[1]
		encoded, err := json.Marshal(args)
		if err != nil {
			return nil, false
		}
		out = append(out, recoveredToolCall{
			ID:        syntheticToolCallID(),
			Name:      name,
			Arguments: string(encoded),
		})
	}
	if len(out) == 0 || !blockCloseRE.MatchString(tail[pos:]) {
		return nil, false
	}
	return out, true
}

func collectDeclaredToolAllowlist(body map[string]json.RawMessage) map[string]bool {
	if body == nil {
		return nil
	}
	if tc := strings.ToLower(strings.TrimSpace(compatibilityString(body["tool_choice"]))); tc == "none" {
		return nil
	}
	var tools []map[string]json.RawMessage
	if raw := body["tools"]; len(raw) == 0 || json.Unmarshal(raw, &tools) != nil || len(tools) == 0 {
		return nil
	}
	allowed := make(map[string]bool, len(tools))
	for _, t := range tools {
		var fn map[string]json.RawMessage
		if json.Unmarshal(t["function"], &fn) == nil && fn != nil {
			if name := compatibilityString(fn["name"]); name != "" {
				allowed[name] = true
			}
		} else if name := compatibilityString(t["name"]); name != "" {
			allowed[name] = true
		}
	}
	if len(allowed) == 0 {
		return nil
	}
	return allowed
}

func repairAggregatedMarkup(content string, allowed map[string]bool) (newContent, reasoning string, calls []recoveredToolCall) {
	if strings.Contains(content, "DSML") {
		repair := newDSMLMarkupRepair(allowed)
		emit, found := repair.feed(content)
		emit += repair.flush()
		if len(found) > 0 {
			return emit, "", found
		}
	}
	if strings.Contains(content, "<") {
		return repairHy4Aggregated(content, allowed)
	}
	return content, "", nil
}

func toolCallDeltaFrames(calls []recoveredToolCall, modelJSON json.RawMessage) [][]byte {
	frames := make([][]byte, 0, len(calls))
	for i, c := range calls {
		chunk := map[string]any{
			"object": "chat.completion.chunk",
			"model":  modelJSON,
			"choices": []map[string]any{{
				"index": 0,
				"delta": map[string]any{
					"tool_calls": []map[string]any{{
						"index": i,
						"id":    c.ID,
						"type":  "function",
						"function": map[string]string{
							"name":      c.Name,
							"arguments": c.Arguments,
						},
					}},
				},
				"finish_reason": nil,
			}},
		}
		raw, err := json.Marshal(chunk)
		if err != nil {
			continue
		}
		frame := make([]byte, 0, len(raw)+8)
		frame = append(frame, "data: "...)
		frame = append(frame, raw...)
		frame = append(frame, '\n', '\n')
		frames = append(frames, frame)
	}
	return frames
}

var thinkTagPairs = []struct {
	open  string
	close string
}{
	{open: "<thinking>", close: "</thinking>"},
	{open: "<think>", close: "</think>"},
}

// thinkTagSplitter incrementally separates <thinking>...</thinking> and
// <think>...</think> blocks from streaming delta.content into reasoning_content.
type thinkTagSplitter struct {
	hold    string
	inThink bool
	close   string
}

func (s *thinkTagSplitter) hasPending() bool {
	return s.inThink || s.hold != ""
}

func endsPartialLiteral(text string, candidates ...string) bool {
	if text == "" {
		return false
	}
	low := strings.ToLower(text)
	for _, c := range candidates {
		maxLen := min(len(c)-1, len(low))
		for size := 1; size <= maxLen; size++ {
			if strings.HasPrefix(c, low[len(low)-size:]) {
				return true
			}
		}
	}
	return false
}

func (s *thinkTagSplitter) feed(text string) (contentOut, reasoningOut string) {
	buf := s.hold + text
	s.hold = ""
	var content, reasoning strings.Builder

	for len(buf) > 0 {
		low := strings.ToLower(buf)
		if !s.inThink {
			bestIdx := -1
			chosen := thinkTagPairs[0]
			for _, pair := range thinkTagPairs {
				if idx := strings.Index(low, pair.open); idx >= 0 && (bestIdx < 0 || idx < bestIdx) {
					bestIdx = idx
					chosen = pair
				}
			}
			if bestIdx < 0 {
				if endsPartialLiteral(buf, "<thinking>", "<think>") {
					// Emit everything strictly before the trailing '<' candidate.
					cut := strings.LastIndexByte(buf, '<')
					if cut >= 0 && endsPartialLiteral(buf[cut:], "<thinking>", "<think>") {
						content.WriteString(buf[:cut])
						s.hold = buf[cut:]
						break
					}
				}
				content.WriteString(buf)
				break
			}
			content.WriteString(buf[:bestIdx])
			buf = buf[bestIdx+len(chosen.open):]
			s.inThink = true
			s.close = chosen.close
			continue
		}
		endIdx := strings.Index(low, s.close)
		if endIdx < 0 {
			if endsPartialLiteral(buf, s.close) {
				cut := strings.LastIndexByte(buf, '<')
				if cut >= 0 && endsPartialLiteral(buf[cut:], s.close) {
					reasoning.WriteString(buf[:cut])
					s.hold = buf[cut:]
					break
				}
			}
			reasoning.WriteString(buf)
			break
		}
		reasoning.WriteString(buf[:endIdx])
		buf = buf[endIdx+len(s.close):]
		s.inThink = false
		s.close = ""
	}
	return content.String(), reasoning.String()
}

func (s *thinkTagSplitter) flush() (contentOut, reasoningOut string) {
	if s.hold == "" {
		s.inThink = false
		s.close = ""
		return "", ""
	}
	out := s.hold
	wasThink := s.inThink
	s.hold = ""
	s.inThink = false
	s.close = ""
	if wasThink {
		return "", out
	}
	return out, ""
}

// stripReasoningEcho removes a duplicated leading reasoning prefix from
// final content when upstream echoes verbatim reasoning (>= 16 chars) into
// the assistant message body.
func stripReasoningEcho(reasoning, content string) string {
	r := strings.TrimSpace(reasoning)
	if len(r) < 16 || content == "" {
		return content
	}
	trimmed := strings.TrimLeftFunc(content, unicode.IsSpace)
	if strings.HasPrefix(trimmed, r) {
		return strings.TrimLeftFunc(trimmed[len(r):], unicode.IsSpace)
	}
	return content
}
