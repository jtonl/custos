package preprocess

import (
	"io"
	"os"
	"regexp"
	"slices"
	"strings"

	"github.com/jtonl/custos/internal/config"
	"github.com/jtonl/custos/internal/shell"
)

// Attribution is an attribution line in a commit message or a pull request text. The line itself
// is never stored, so it reaches neither the reason nor the audit log.
type Attribution struct {
	Command string `json:"command"` // such as "git commit"
	Where   string `json:"where"`   // "message", "trailer", "body", "subject" or the name of a file
	Kind    string `json:"kind"`
}

// attributionKinds name a line that matched one of the configured patterns. The first that fits wins.
var attributionKinds = []struct {
	name string
	re   *regexp.Regexp
}{
	{"Co-Authored-By", regexp.MustCompile(`(?i)^\s*co-authored-by:`)},
	{"Generated with/by", regexp.MustCompile(`(?i)\bgenerated\s+(?:with|by)\b`)},
	{"attribution", regexp.MustCompile(``)},
}

// buildAttribution returns the attribution lines in the texts that a shell command hands to git or gh.
// A text, or a part of one, that is not known before the command runs gives no finding.
func buildAttribution(ev Event, cwd string, cfg config.GitGuardConfig) []Attribution {
	if !cfg.Enabled || !cfg.BlockAttribution || ev.HookEventName != "PreToolUse" || ev.ToolName != "Bash" {
		return nil
	}
	command, _ := ev.ToolInput["command"].(string)
	patterns, err := cfg.AttributionRegexps()
	if err != nil {
		return nil // config.Load refuses such a configuration
	}
	var hits []Attribution
	for _, m := range shell.Messages(command, commandDir(ev, cwd), readMessageFile) {
		for line := range strings.Lines(m.Text) {
			line = strings.TrimRight(line, "\r\n")
			if !slices.ContainsFunc(patterns, func(re *regexp.Regexp) bool { return re.MatchString(line) }) {
				continue
			}
			h := Attribution{Command: m.Command, Where: m.Where, Kind: attributionKind(line)}
			if !slices.Contains(hits, h) {
				hits = append(hits, h)
			}
		}
	}
	return hits
}

func attributionKind(line string) string {
	for _, k := range attributionKinds {
		if k.re.MatchString(line) {
			return k.name
		}
	}
	return ""
}

// readMessageFile returns the content of a regular file, cut off at maxContentBytes.
func readMessageFile(path string) (string, bool) {
	// Checked before opening: opening a named pipe would block the evaluation.
	if info, err := os.Stat(path); err != nil || !info.Mode().IsRegular() {
		return "", false
	}
	f, err := os.Open(path)
	if err != nil {
		return "", false
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxContentBytes))
	return string(data), err == nil
}
