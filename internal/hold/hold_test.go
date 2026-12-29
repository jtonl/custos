package hold

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jtonl/custos/internal/config"
)

var now = time.Date(2030, 1, 2, 10, 0, 0, 0, time.UTC)

func newStore(t *testing.T, mutate func(*config.HoldsConfig)) *Store {
	t.Helper()
	cfg := config.Default().Holds
	cfg.Enabled = true
	cfg.Dir = filepath.Join(t.TempDir(), "holds")
	cfg.Sources = map[string]string{"mytool": "deny", "asker": "ask"}
	if mutate != nil {
		mutate(&cfg)
	}
	s, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return s
}

func sample(id string) Hold {
	return Hold{ID: id, Source: "mytool", Action: ActionDeny, Reason: "busy"}
}

func mustPlace(t *testing.T, s *Store, h Hold, ttl time.Duration, at time.Time) {
	t.Helper()
	if _, err := s.Place(h, ttl, at); err != nil {
		t.Fatalf("Place %s: %v", h.ID, err)
	}
}

// writeRaw bypasses Place, as an outside tool writing files itself would.
func writeRaw(t *testing.T, s *Store, name string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.dir, name), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func encode(t *testing.T, h Hold) []byte {
	t.Helper()
	b, err := json.Marshal(h)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestPlaceRefusals(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Hold)
		ttl    time.Duration
		want   string // empty: accepted
	}{
		{"valid", func(*Hold) {}, time.Hour, ""},
		{"ttl at the maximum", func(*Hold) {}, 6 * time.Hour, ""},
		{"ttl over the maximum", func(*Hold) {}, 6*time.Hour + time.Second, "max_ttl"},
		{"missing ttl", func(*Hold) {}, 0, "ttl is required"},
		{"negative ttl", func(*Hold) {}, -time.Hour, "ttl is required"},
		{"id at the maximum length", func(h *Hold) { h.ID = strings.Repeat("a", MaxNameLen) }, time.Hour, ""},
		{"id too long", func(h *Hold) { h.ID = strings.Repeat("a", MaxNameLen+1) }, time.Hour, "longer than"},
		{"missing id", func(h *Hold) { h.ID = "" }, time.Hour, "id is required"},
		{"id with separator", func(h *Hold) { h.ID = "a/b" }, time.Hour, "may contain only"},
		{"id climbing out", func(h *Hold) { h.ID = ".." }, time.Hour, "may contain only"},
		{"id with uppercase", func(h *Hold) { h.ID = "Build" }, time.Hour, "may contain only"},
		{"id with trailing newline", func(h *Hold) { h.ID = "build\n" }, time.Hour, "may contain only"},
		{"source with space", func(h *Hold) { h.Source = "my tool" }, time.Hour, "may contain only"},
		{"missing source", func(h *Hold) { h.Source = "" }, time.Hour, "source is required"},
		{"unlisted source", func(h *Hold) { h.Source = "stranger" }, time.Hour, "not listed"},
		{"ask-only source asks", func(h *Hold) { h.Source, h.Action = "asker", ActionAsk }, time.Hour, ""},
		{"ask-only source denies", func(h *Hold) { h.Source = "asker" }, time.Hour, "at most ask"},
		{"deny source asks", func(h *Hold) { h.Action = ActionAsk }, time.Hour, ""},
		{"unknown action", func(h *Hold) { h.Action = "allow" }, time.Hour, "must be ask or deny"},
		{"reason only control characters", func(h *Hold) { h.Reason = "\x00\x1b\n" }, time.Hour, "reason is required"},
		{"relative path", func(h *Hold) { h.Match.Path = []string{"a/b"} }, time.Hour, "must be absolute"},
		{"empty match value", func(h *Hold) { h.Match.Command = []string{" "} }, time.Hour, "empty value"},
		{"too many match values", func(h *Hold) { h.Match.Tool = strings.Split(strings.Repeat("x,", MaxMatchValues)+"x", ",") }, time.Hour, "more than"},
		{"match value too long", func(h *Hold) { h.Match.Tool = []string{strings.Repeat("x", MaxValueLen+1)} }, time.Hour, "longer than"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := newStore(t, nil)
			h := sample("build")
			tc.mutate(&h)
			_, err := s.Place(h, tc.ttl, now)
			live, _ := s.Load(now)
			if tc.want == "" {
				if err != nil || len(live) != 1 {
					t.Fatalf("err=%v live=%v, want the hold placed", err, live)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
			if len(live) != 0 {
				t.Fatalf("refused hold is live: %+v", live)
			}
		})
	}
}

func TestDisabledTouchesNothing(t *testing.T) {
	s := newStore(t, nil)
	mustPlace(t, s, sample("build"), time.Hour, now)
	s.enabled = false
	if live, problems := s.Load(now); len(live)+len(problems) != 0 {
		t.Fatalf("disabled Load = %v, %v", live, problems)
	}
	if _, err := s.Place(sample("other"), time.Hour, now); err != ErrDisabled {
		t.Fatalf("disabled Place err = %v, want ErrDisabled", err)
	}
}

func TestSanitizeReason(t *testing.T) {
	tests := map[string]string{
		"plain reason":                              "plain reason",
		"two\r\nlines\tand tab":                     "two lines and tab",
		"esc\x1b[31mred\x00":                        "esc[31mred",
		"bidi\u202eflip\u200b":                      "bidiflip",
		"line\u2028separator":                       "line separator",
		"  padded  ":                                "padded",
		strings.Repeat("é", MaxReasonLen+10):        strings.Repeat("é", MaxReasonLen),
		strings.Repeat("x", MaxReasonLen-1) + " yy": strings.Repeat("x", MaxReasonLen-1),
	}
	for in, want := range tests {
		if got := SanitizeReason(in); got != want {
			t.Errorf("SanitizeReason(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestExpiryAndCleanup(t *testing.T) {
	s := newStore(t, nil)
	mustPlace(t, s, sample("short"), time.Minute, now)
	mustPlace(t, s, sample("long"), time.Hour, now)

	if live, _ := s.Load(now.Add(59 * time.Second)); len(live) != 2 {
		t.Fatalf("before expiry: %+v", live)
	}
	later := now.Add(time.Minute)
	live, problems := s.Load(later)
	if len(live) != 1 || live[0].ID != "long" || len(problems) != 0 {
		t.Fatalf("at expiry: live=%+v problems=%v", live, problems)
	}
	short := filepath.Join(s.dir, "short.json")
	if _, err := os.Stat(short); err != nil {
		t.Fatalf("Load must not delete: %v", err)
	}
	if _, err := s.Release("absent", "", later); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(short); !os.IsNotExist(err) {
		t.Fatalf("release must clean up expired holds, stat err = %v", err)
	}
	if _, err := os.Stat(filepath.Join(s.dir, "long.json")); err != nil {
		t.Fatalf("live hold removed: %v", err)
	}
}

func TestCleanRemovesOldLeftovers(t *testing.T) {
	s := newStore(t, nil)
	mustPlace(t, s, sample("build"), time.Hour, now)
	if err := s.MarkAsked("old", "s1"); err != nil {
		t.Fatal(err)
	}
	if err := s.MarkAsked("new", "s1"); err != nil {
		t.Fatal(err)
	}
	writeRaw(t, s, tmpPrefix+"old", nil)
	writeRaw(t, s, tmpPrefix+"new", nil)
	for path, at := range map[string]time.Time{
		s.markerPath("old", "s1"):             now.Add(-markerRetention - time.Hour),
		s.markerPath("new", "s1"):             now.Add(-markerRetention + time.Hour),
		filepath.Join(s.dir, tmpPrefix+"old"): now.Add(-2 * tmpRetention),
		filepath.Join(s.dir, tmpPrefix+"new"): now,
	} {
		if err := os.Chtimes(path, at, at); err != nil {
			t.Fatal(err)
		}
	}
	s.Clean(now)
	for id, want := range map[string]bool{"old": false, "new": true} {
		if got, err := s.Asked(id, "s1"); err != nil || got != want {
			t.Errorf("Asked(%s) = %v, %v; want %v", id, got, err, want)
		}
		_, err := os.Stat(filepath.Join(s.dir, tmpPrefix+id))
		if (err == nil) != want {
			t.Errorf("temporary file %s: err = %v, want kept = %v", id, err, want)
		}
	}
}

func TestLoadIgnoresBadFiles(t *testing.T) {
	good := sample("good")
	good.Schema = SchemaVersion
	good.CreatedAt, good.ExpiresAt = now, now.Add(time.Hour)
	with := func(mutate func(*Hold)) func(*testing.T) []byte {
		return func(t *testing.T) []byte {
			h := good
			mutate(&h)
			return encode(t, h)
		}
	}
	text := func(s string) func(*testing.T) []byte { return func(*testing.T) []byte { return []byte(s) } }
	tests := []struct {
		name string
		file string
		data func(*testing.T) []byte
		want string // empty: honoured
	}{
		{"valid", "good.json", with(func(*Hold) {}), ""},
		{"malformed", "good.json", text("{not json"), "parse"},
		{"empty", "good.json", text(""), "parse"},
		{"trailing data", "good.json", func(t *testing.T) []byte { return append(encode(t, good), "{}"...) }, "unexpected data"},
		{"oversized", "good.json", func(t *testing.T) []byte {
			return append(encode(t, good), strings.Repeat(" ", MaxFileSize)...)
		}, "larger than"},
		{"unknown match field", "good.json", func(t *testing.T) []byte {
			return []byte(strings.Replace(string(encode(t, good)), `"match":{}`, `"match":{"comand":["git"]}`, 1))
		}, "unknown field"},
		{"other schema", "good.json", with(func(h *Hold) { h.Schema = 2 }), "unsupported schema"},
		{"name differs from id", "other.json", with(func(*Hold) {}), "does not match id"},
		{"unlisted source", "good.json", with(func(h *Hold) { h.Source = "stranger" }), "not listed"},
		{"ask-only source denies", "good.json", with(func(h *Hold) { h.Source = "asker" }), "at most ask"},
		{"lifetime over the maximum", "good.json", with(func(h *Hold) { h.ExpiresAt = now.Add(7 * time.Hour) }), "max_ttl"},
		{"created in the future", "good.json", with(func(h *Hold) { h.CreatedAt = now.Add(2 * time.Minute) }), "in the future"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := newStore(t, nil)
			mustPlace(t, s, sample("neighbour"), time.Hour, now)
			writeRaw(t, s, tc.file, tc.data(t))
			live, problems := s.Load(now)
			if tc.want == "" {
				if len(live) != 2 || len(problems) != 0 {
					t.Fatalf("live=%+v problems=%v", live, problems)
				}
				return
			}
			if len(live) != 1 || live[0].ID != "neighbour" {
				t.Fatalf("live = %+v, want only the neighbour", live)
			}
			if len(problems) != 1 || !strings.Contains(problems[0].Error(), tc.want) {
				t.Fatalf("problems = %v, want %q", problems, tc.want)
			}
		})
	}
}

func TestLoadIgnoresNonRegularFile(t *testing.T) {
	s := newStore(t, nil)
	mustPlace(t, s, sample("build"), time.Hour, now)
	if err := os.Symlink(filepath.Join(s.dir, "build.json"), filepath.Join(s.dir, "link.json")); err != nil {
		t.Fatal(err)
	}
	live, problems := s.Load(now)
	if len(live) != 1 || len(problems) != 1 || !strings.Contains(problems[0].Error(), "not a regular file") {
		t.Fatalf("live=%+v problems=%v", live, problems)
	}
}

func TestHoldCap(t *testing.T) {
	s := newStore(t, func(c *config.HoldsConfig) { c.MaxHolds = 2 })
	mustPlace(t, s, sample("a"), time.Hour, now)
	mustPlace(t, s, sample("b"), time.Hour, now)
	if live, problems := s.Load(now); len(live) != 2 || len(problems) != 0 {
		t.Fatalf("at the cap: live=%+v problems=%v", live, problems)
	}
	if _, err := s.Place(sample("c"), time.Hour, now); err == nil {
		t.Fatal("a hold over the cap must be refused")
	}
	mustPlace(t, s, sample("b"), time.Hour, now) // replacing stays possible

	c := sample("c")
	c.Schema, c.CreatedAt, c.ExpiresAt = SchemaVersion, now, now.Add(time.Hour)
	writeRaw(t, s, "c.json", encode(t, c))
	live, problems := s.Load(now)
	if len(live) != 2 || live[0].ID != "a" || live[1].ID != "b" {
		t.Fatalf("over the cap: %+v", live)
	}
	if len(problems) != 1 || !strings.Contains(problems[0].Error(), "1 hold file(s) over") {
		t.Fatalf("problems = %v", problems)
	}
}

func TestReleaseBySource(t *testing.T) {
	s := newStore(t, nil)
	mustPlace(t, s, sample("build"), time.Hour, now)
	if removed, err := s.Release("build", "asker", now); removed || err != nil {
		t.Fatalf("other source: removed=%v err=%v", removed, err)
	}
	if removed, err := s.Release("build", "mytool", now); !removed || err != nil {
		t.Fatalf("own source: removed=%v err=%v", removed, err)
	}
	if removed, err := s.Release("build", "", now); removed || err != nil {
		t.Fatalf("missing: removed=%v err=%v", removed, err)
	}
	if _, err := s.Release("../build", "", now); err == nil {
		t.Fatal("an unsafe id must be refused")
	}
}

func TestNewRejectsInvalidConfig(t *testing.T) {
	valid := config.Default().Holds
	valid.Enabled, valid.Dir = true, t.TempDir()
	if _, err := New(valid); err != nil {
		t.Fatalf("valid config: %v", err)
	}
	for name, mutate := range map[string]func(*config.HoldsConfig){
		"unparseable ttl":   func(c *config.HoldsConfig) { c.MaxTTL = "soon" },
		"zero ttl":          func(c *config.HoldsConfig) { c.MaxTTL = "0s" },
		"zero cap":          func(c *config.HoldsConfig) { c.MaxHolds = 0 },
		"huge cap":          func(c *config.HoldsConfig) { c.MaxHolds = maxHoldsLimit + 1 },
		"bad source":        func(c *config.HoldsConfig) { c.Sources = map[string]string{"My Tool": "ask"} },
		"bad action":        func(c *config.HoldsConfig) { c.Sources = map[string]string{"mytool": "halt"} },
		"relative hold dir": func(c *config.HoldsConfig) { c.Dir = "holds" },
	} {
		c := valid
		mutate(&c)
		if _, err := New(c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The example in the documentation must be a file this build accepts.
func TestDocumentedFileFormat(t *testing.T) {
	doc, err := os.ReadFile("../../docs/holds.md")
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, m := range regexp.MustCompile("(?s)```json\n(.*?)```").FindAllSubmatch(doc, -1) {
		if !strings.Contains(string(m[1]), `"schema"`) {
			continue
		}
		found++
		h, err := decode(m[1])
		if err != nil {
			t.Fatalf("documented hold file: %v", err)
		}
		s := newStore(t, nil)
		writeRaw(t, s, h.ID+".json", m[1])
		if live, problems := s.Load(now); len(live) != 1 {
			t.Fatalf("documented hold file not live: %v", problems)
		}
	}
	if found != 1 {
		t.Fatalf("found %d documented hold files, want 1", found)
	}
}
