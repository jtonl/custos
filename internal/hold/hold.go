// Package hold stores and loads holds: short-lived files with which an outside tool asks custos
// to pause or block a class of tool calls. custos does not know why a hold exists.
package hold

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// SchemaVersion is the hold file format version this build reads and writes.
const SchemaVersion = 1

// RuleID is carried by every verdict a hold produces.
const RuleID = "CUSTOS-HOLD-001"

// Actions a hold may request, weakest first.
const (
	ActionAsk  = "ask"
	ActionDeny = "deny"
)

// Bounds on what one hold may contain.
const (
	MaxNameLen     = 64        // id and source, in characters
	MaxReasonLen   = 300       // reason, in characters
	MaxMatchValues = 16        // values per match field
	MaxValueLen    = 1024      // bytes per match value
	MaxFileSize    = 16 * 1024 // bytes per hold file
)

// clockSkew tolerates a hold file written by a process whose clock runs slightly ahead.
const clockSkew = time.Minute

// Names are lowercase so that two ids never share a file on a case-insensitive file system.
var nameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*$`)

// Hold is the documented content of one hold file.
type Hold struct {
	Schema    int       `json:"schema"`
	ID        string    `json:"id"`
	Source    string    `json:"source"`
	Action    string    `json:"action"`
	Reason    string    `json:"reason"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
	Match     Match     `json:"match"`
}

// Match selects tool calls. Every non-empty field must match; within a field any value may match.
type Match struct {
	Tool    []string `json:"tool,omitempty"`
	Command []string `json:"command,omitempty"`
	Path    []string `json:"path,omitempty"`
	Harness []string `json:"harness,omitempty"`
	Session []string `json:"session,omitempty"`
}

// ValidateName checks an id or a source against the filename-safe character set and length.
func ValidateName(field, s string) error {
	if s == "" {
		return fmt.Errorf("%s is required", field)
	}
	if len(s) > MaxNameLen {
		return fmt.Errorf("%s is longer than %d characters", field, MaxNameLen)
	}
	if !nameRE.MatchString(s) {
		return fmt.Errorf("%s %q may contain only lowercase letters, digits, '.', '_' and '-', and must start with a letter or digit", field, s)
	}
	return nil
}

// SanitizeReason reduces s to one bounded line without control or invisible formatting characters.
func SanitizeReason(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	s = strings.Map(func(r rune) rune {
		if r == utf8.RuneError || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if r := []rune(s); len(r) > MaxReasonLen {
		s = strings.TrimSpace(string(r[:MaxReasonLen]))
	}
	return s
}

// validate checks everything about a hold that does not depend on the configuration.
func (h Hold) validate() error {
	if h.Schema != SchemaVersion {
		return fmt.Errorf("unsupported schema %d (want %d)", h.Schema, SchemaVersion)
	}
	if err := ValidateName("id", h.ID); err != nil {
		return err
	}
	if err := ValidateName("source", h.Source); err != nil {
		return err
	}
	if h.Action != ActionAsk && h.Action != ActionDeny {
		return fmt.Errorf("action %q must be ask or deny", h.Action)
	}
	if h.Reason == "" {
		return errors.New("reason is required")
	}
	if h.CreatedAt.IsZero() || h.ExpiresAt.IsZero() {
		return errors.New("created_at and expires_at are required")
	}
	if !h.ExpiresAt.After(h.CreatedAt) {
		return errors.New("expires_at must be after created_at")
	}
	for _, f := range []struct {
		name   string
		values []string
	}{
		{"tool", h.Match.Tool},
		{"command", h.Match.Command},
		{"path", h.Match.Path},
		{"harness", h.Match.Harness},
		{"session", h.Match.Session},
	} {
		if len(f.values) > MaxMatchValues {
			return fmt.Errorf("match field %s has more than %d values", f.name, MaxMatchValues)
		}
		for _, v := range f.values {
			if strings.TrimSpace(v) == "" {
				return fmt.Errorf("match field %s has an empty value", f.name)
			}
			if len(v) > MaxValueLen {
				return fmt.Errorf("match field %s has a value longer than %d bytes", f.name, MaxValueLen)
			}
			if strings.ContainsFunc(v, unicode.IsControl) {
				return fmt.Errorf("match field %s has a value with control characters", f.name)
			}
			if f.name == "path" && !filepath.IsAbs(v) {
				return fmt.Errorf("match path %q must be absolute", v)
			}
		}
	}
	return nil
}

// decode parses one hold file. Unknown fields are refused: a misspelt match field would otherwise
// widen the hold to every tool call.
func decode(data []byte) (Hold, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var h Hold
	if err := dec.Decode(&h); err != nil {
		return Hold{}, fmt.Errorf("parse: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return Hold{}, errors.New("parse: unexpected data after the hold object")
	}
	h.Reason = SanitizeReason(h.Reason)
	if err := h.validate(); err != nil {
		return Hold{}, err
	}
	return h, nil
}
