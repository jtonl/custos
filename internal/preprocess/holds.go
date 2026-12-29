package preprocess

import (
	"path/filepath"
	"strings"
	"time"

	"github.com/jtonl/custos/internal/config"
	"github.com/jtonl/custos/internal/hold"
)

// Holds is the hold state passed to the holds and policy_lockdown policies.
type Holds struct {
	Dir    string       `json:"dir,omitempty"` // canonical hold directory, when holds are enabled
	Active []ActiveHold `json:"active,omitempty"`

	// Problems lists what was ignored, for the audit log.
	Problems []error `json:"-"`
}

// ActiveHold is one live, permitted hold with its match values normalized for comparison.
type ActiveHold struct {
	ID       string     `json:"id"`
	Source   string     `json:"source"`
	Action   string     `json:"action"`
	Reason   string     `json:"reason"`
	Asked    bool       `json:"asked"` // custos already asked for this hold in this session
	Tools    []string   `json:"tools,omitempty"`
	Commands [][]string `json:"commands,omitempty"` // base name followed by subcommand words
	Paths    []string   `json:"paths,omitempty"`
	Harness  []string   `json:"harness,omitempty"`
	Sessions []string   `json:"sessions,omitempty"`
}

func buildHolds(ev Event, cwd string, cfg config.HoldsConfig, now time.Time) Holds {
	if !cfg.Enabled {
		return Holds{}
	}
	var out Holds
	if filepath.IsAbs(cfg.Dir) {
		out.Dir = ResolvePath(cwd, cfg.Dir)
	}
	store, err := hold.New(cfg)
	if err != nil {
		out.Problems = []error{err}
		return out
	}
	live, problems := store.Load(now)
	out.Problems = problems
	for _, h := range live {
		a := ActiveHold{
			ID:       h.ID,
			Source:   h.Source,
			Action:   h.Action,
			Reason:   h.Reason,
			Tools:    h.Match.Tool,
			Harness:  h.Match.Harness,
			Sessions: h.Match.Session,
		}
		for _, c := range h.Match.Command {
			words := strings.Fields(c)
			words[0] = filepath.Base(words[0])
			a.Commands = append(a.Commands, words)
		}
		for _, p := range h.Match.Path {
			a.Paths = append(a.Paths, ResolvePath(cwd, p))
		}
		if h.Action == hold.ActionAsk {
			asked, err := store.Asked(h.ID, ev.SessionID)
			if err != nil {
				out.Problems = append(out.Problems, err)
			}
			a.Asked = asked
		}
		out.Active = append(out.Active, a)
	}
	return out
}
