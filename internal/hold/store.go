package hold

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/jtonl/custos/internal/config"
)

const (
	fileSuffix = ".json"
	tmpPrefix  = ".tmp-"
	askedDir   = "asked"

	// maxDirEntries bounds the directory read during evaluation.
	maxDirEntries = 1024
	// maxHoldsLimit is the highest max_holds the configuration may set.
	maxHoldsLimit = 1024
	// tmpRetention and markerRetention say when the hold commands remove leftovers.
	tmpRetention    = time.Hour
	markerRetention = 30 * 24 * time.Hour
)

// ErrDisabled is returned when the configuration does not enable holds.
var ErrDisabled = errors.New("holds are disabled; set holds.enabled and list the source in holds.sources")

// Store reads and writes the hold directory under one validated configuration.
type Store struct {
	dir      string
	enabled  bool
	maxTTL   time.Duration
	maxHolds int
	sources  map[string]string
}

// New validates cfg. The directory is not touched.
func New(cfg config.HoldsConfig) (*Store, error) {
	maxTTL, err := time.ParseDuration(cfg.MaxTTL)
	if err != nil {
		return nil, fmt.Errorf("holds.max_ttl: %w", err)
	}
	if maxTTL <= 0 {
		return nil, fmt.Errorf("holds.max_ttl %q must be positive", cfg.MaxTTL)
	}
	if cfg.MaxHolds < 1 || cfg.MaxHolds > maxHoldsLimit {
		return nil, fmt.Errorf("holds.max_holds %d must be between 1 and %d", cfg.MaxHolds, maxHoldsLimit)
	}
	for name, action := range cfg.Sources {
		if err := ValidateName("holds.sources name", name); err != nil {
			return nil, err
		}
		if action != ActionAsk && action != ActionDeny {
			return nil, fmt.Errorf("holds.sources[%q] is %q; want ask or deny", name, action)
		}
	}
	if cfg.Enabled && !filepath.IsAbs(cfg.Dir) {
		return nil, fmt.Errorf("holds.dir %q does not resolve to an absolute path", cfg.Dir)
	}
	return &Store{
		dir:      cfg.Dir,
		enabled:  cfg.Enabled,
		maxTTL:   maxTTL,
		maxHolds: cfg.MaxHolds,
		sources:  cfg.Sources,
	}, nil
}

// Enabled reports whether the configuration honours holds at all.
func (s *Store) Enabled() bool { return s.enabled }

// permit applies the trust configuration and the maximum lifetime.
func (s *Store) permit(h Hold) error {
	allowed, ok := s.sources[h.Source]
	if !ok {
		return fmt.Errorf("source %q is not listed in holds.sources", h.Source)
	}
	if h.Action == ActionDeny && allowed != ActionDeny {
		return fmt.Errorf("source %q may request at most %s", h.Source, allowed)
	}
	if ttl := h.ExpiresAt.Sub(h.CreatedAt); ttl > s.maxTTL {
		return fmt.Errorf("ttl %s is longer than holds.max_ttl %s", ttl, s.maxTTL)
	}
	return nil
}

// Load returns the live, permitted holds for one evaluation and the problems it skipped over.
// It reads the directory once and at most max_holds files, and never deletes anything.
func (s *Store) Load(now time.Time) ([]Hold, []error) {
	if !s.enabled {
		return nil, nil
	}
	names, truncated, err := s.names(maxDirEntries)
	if err != nil {
		return nil, []error{err}
	}
	var problems []error
	if truncated {
		problems = append(problems, fmt.Errorf("hold directory has more than %d entries; the rest were ignored", maxDirEntries))
	}
	if extra := len(names) - s.maxHolds; extra > 0 {
		problems = append(problems, fmt.Errorf("%d hold file(s) over holds.max_holds %d were ignored", extra, s.maxHolds))
		names = names[:s.maxHolds]
	}
	live, _, more := s.read(names, now)
	return live, append(problems, more...)
}

// read decodes the named files and separates live, permitted holds from expired ones.
func (s *Store) read(names []string, now time.Time) (live, expired []Hold, problems []error) {
	for _, name := range names {
		h, err := s.readFile(name)
		if errors.Is(err, fs.ErrNotExist) {
			continue // released since the directory was read
		}
		if err == nil && !h.ExpiresAt.After(now) {
			expired = append(expired, h)
			continue
		}
		if err == nil && h.CreatedAt.After(now.Add(clockSkew)) {
			err = errors.New("created_at is in the future")
		}
		if err == nil {
			err = s.permit(h)
		}
		if err != nil {
			problems = append(problems, fmt.Errorf("hold file %q ignored: %w", name, err))
			continue
		}
		live = append(live, h)
	}
	return live, expired, problems
}

// names lists the hold file names in lexical order, reading at most limit entries (limit <= 0: all).
func (s *Store) names(limit int) (names []string, truncated bool, err error) {
	d, err := os.Open(s.dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("read hold directory: %w", err)
	}
	defer d.Close()

	n := -1
	if limit > 0 {
		n = limit + 1
	}
	entries, err := d.ReadDir(n)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, false, fmt.Errorf("read hold directory: %w", err)
	}
	if limit > 0 && len(entries) > limit {
		entries, truncated = entries[:limit], true
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), fileSuffix) && !strings.HasPrefix(e.Name(), ".") {
			names = append(names, e.Name())
		}
	}
	slices.Sort(names)
	return names, truncated, nil
}

func (s *Store) readFile(name string) (Hold, error) {
	path := filepath.Join(s.dir, name)
	// Checked before opening: opening a named pipe would block the evaluation.
	info, err := os.Lstat(path)
	if err != nil {
		return Hold{}, err
	}
	if !info.Mode().IsRegular() {
		return Hold{}, errors.New("not a regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return Hold{}, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, MaxFileSize+1))
	if err != nil {
		return Hold{}, err
	}
	if len(data) > MaxFileSize {
		return Hold{}, fmt.Errorf("larger than %d bytes", MaxFileSize)
	}
	h, err := decode(data)
	if err != nil {
		return Hold{}, err
	}
	if name != h.ID+fileSuffix {
		return Hold{}, fmt.Errorf("file name does not match id %q", h.ID)
	}
	return h, nil
}

// Place validates h, stamps its lifetime and writes it atomically, replacing a hold with the same id.
func (s *Store) Place(h Hold, ttl time.Duration, now time.Time) (Hold, error) {
	if !s.enabled {
		return Hold{}, ErrDisabled
	}
	if ttl <= 0 {
		return Hold{}, errors.New("ttl is required and must be positive")
	}
	h.Schema = SchemaVersion
	h.Reason = SanitizeReason(h.Reason)
	h.CreatedAt = now.UTC()
	h.ExpiresAt = h.CreatedAt.Add(ttl)
	if err := h.validate(); err != nil {
		return Hold{}, err
	}
	if err := s.permit(h); err != nil {
		return Hold{}, err
	}
	data, err := json.MarshalIndent(h, "", "  ")
	if err != nil {
		return Hold{}, fmt.Errorf("encode hold: %w", err)
	}
	data = append(data, '\n')
	if len(data) > MaxFileSize {
		return Hold{}, fmt.Errorf("hold is larger than %d bytes", MaxFileSize)
	}

	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return Hold{}, fmt.Errorf("create hold directory: %w", err)
	}
	s.Clean(now)

	// A hold beyond the cap would be written but never read.
	name := h.ID + fileSuffix
	names, _, err := s.names(0)
	if err != nil {
		return Hold{}, err
	}
	if !slices.Contains(names, name) && len(names) >= s.maxHolds {
		return Hold{}, fmt.Errorf("the hold directory already has %d hold files (holds.max_holds %d)", len(names), s.maxHolds)
	}

	tmp, err := os.CreateTemp(s.dir, tmpPrefix)
	if err != nil {
		return Hold{}, fmt.Errorf("write hold: %w", err)
	}
	defer os.Remove(tmp.Name()) // no-op after a successful rename
	_, werr := tmp.Write(data)
	if err := errors.Join(werr, tmp.Close()); err != nil {
		return Hold{}, fmt.Errorf("write hold: %w", err)
	}
	if err := os.Rename(tmp.Name(), filepath.Join(s.dir, name)); err != nil {
		return Hold{}, fmt.Errorf("write hold: %w", err)
	}
	return h, nil
}

// Release removes the hold with the given id. A non-empty source must also match. It reports
// whether a hold was removed; a missing hold is not an error.
func (s *Store) Release(id, source string, now time.Time) (bool, error) {
	if err := ValidateName("id", id); err != nil {
		return false, err
	}
	if source != "" {
		if err := ValidateName("source", source); err != nil {
			return false, err
		}
	}
	if s.dir == "" {
		return false, nil
	}
	s.Clean(now)
	name := id + fileSuffix
	if source != "" {
		h, err := s.readFile(name)
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		if err != nil {
			return false, fmt.Errorf("cannot confirm the source of hold file %q: %w", name, err)
		}
		if h.Source != source {
			return false, nil
		}
	}
	err := os.Remove(filepath.Join(s.dir, name))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("release hold: %w", err)
	}
	return true, nil
}

// Clean removes expired holds, abandoned temporary files and old markers. It is best effort:
// whatever cannot be removed is already ignored by Load.
func (s *Store) Clean(now time.Time) {
	names, _, err := s.names(0)
	if err != nil {
		return
	}
	_, expired, _ := s.read(names, now)
	for _, h := range expired {
		_ = os.Remove(filepath.Join(s.dir, h.ID+fileSuffix))
	}
	removeOld(s.dir, tmpPrefix, now.Add(-tmpRetention))
	removeOld(filepath.Join(s.dir, askedDir), "", now.Add(-markerRetention))
}

func removeOld(dir, prefix string, before time.Time) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), prefix) || !e.Type().IsRegular() {
			continue
		}
		if info, err := e.Info(); err == nil && info.ModTime().Before(before) {
			_ = os.Remove(filepath.Join(dir, e.Name()))
		}
	}
}

// markerPath hashes the pair because a session identifier is not guaranteed to be filename-safe.
func (s *Store) markerPath(id, session string) string {
	sum := sha256.Sum256([]byte(id + "\x00" + session))
	return filepath.Join(s.dir, askedDir, hex.EncodeToString(sum[:]))
}

// Asked reports whether custos already asked for hold id in session.
func (s *Store) Asked(id, session string) (bool, error) {
	if session == "" {
		return false, nil
	}
	_, err := os.Lstat(s.markerPath(id, session))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read ask marker for hold %q: %w", id, err)
	}
	return true, nil
}

// MarkAsked records that custos asked for hold id in session.
func (s *Store) MarkAsked(id, session string) error {
	if session == "" {
		return nil
	}
	path := s.markerPath(id, session)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("write ask marker for hold %q: %w", id, err)
	}
	if err := os.WriteFile(path, []byte(id+"\n"), 0o600); err != nil {
		return fmt.Errorf("write ask marker for hold %q: %w", id, err)
	}
	return nil
}
