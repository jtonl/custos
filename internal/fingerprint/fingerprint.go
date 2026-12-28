// Package fingerprint parses credential files as plain text and emits only key names and SHA-256 prefixes.
// Raw values and raw source lines are never returned or included in error messages.
package fingerprint

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
)

// Entry represents a single key's non-reversible fingerprint.
type Entry struct {
	Key    string `json:"key"`
	SHA256 string `json:"sha256_prefix"`
	Length int    `json:"length"`
}

// File reads path as plain text (JSON object or KEY=VALUE / INI lines) and returns sorted key fingerprints.
// It never includes file contents or raw values in returned entries or errors.
func File(path string) ([]Entry, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %q: %w", path, err)
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, nil
	}

	var kv map[string]string
	if trimmed[0] == '{' {
		kv, err = parseJSONObject(trimmed)
		if err != nil {
			return nil, fmt.Errorf("parse JSON in %q: invalid JSON object", path)
		}
	} else {
		kv = parseEnvOrINI(trimmed)
	}

	keys := make([]string, 0, len(kv))
	for k := range kv {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	entries := make([]Entry, 0, len(keys))
	for _, k := range keys {
		val := kv[k]
		sum := sha256.Sum256([]byte(val))
		entries = append(entries, Entry{
			Key:    k,
			SHA256: hex.EncodeToString(sum[:])[:12],
			Length: len(val),
		})
	}
	return entries, nil
}

func parseJSONObject(data []byte) (map[string]string, error) {
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, err
	}
	out := make(map[string]string, len(raw))
	for k, v := range raw {
		switch x := v.(type) {
		case string:
			out[k] = x
		default:
			b, _ := json.Marshal(x)
			out[k] = string(b)
		}
	}
	return out, nil
}

func parseEnvOrINI(data []byte) map[string]string {
	out := make(map[string]string)
	section := ""
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.TrimSpace(line[1 : len(line)-1])
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		if k == "" {
			continue
		}
		v = strings.TrimSpace(v)
		// Strip matching outer single or double quotes.
		if len(v) >= 2 && ((v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'')) {
			v = v[1 : len(v)-1]
		}
		if section != "" {
			k = section + "." + k
		}
		out[k] = v
	}
	return out
}
