package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/jtonl/custos/internal/adapter"
	"github.com/jtonl/custos/internal/config"
	"github.com/jtonl/custos/internal/engine"
	"github.com/jtonl/custos/internal/hold"
	"github.com/jtonl/custos/internal/preprocess"
)

// maxReportedProblems bounds one audit record.
const maxReportedProblems = 5

// markAsked records the ask holds that this verdict puts in front of a person.
func markAsked(cfg config.HoldsConfig, session string, v engine.Verdict) []error {
	if v.Action != "ask" || session == "" {
		return nil
	}
	var problems []error
	for _, d := range v.Decisions {
		if d.RuleID != hold.RuleID || d.HoldID == "" {
			continue
		}
		store, err := hold.New(cfg)
		if err == nil {
			err = store.MarkAsked(d.HoldID, session)
		}
		if err != nil {
			problems = append(problems, err)
		}
	}
	return problems
}

func summarizeProblems(problems []error) error {
	parts := make([]string, 0, maxReportedProblems+1)
	for i, p := range problems {
		if i == maxReportedProblems {
			parts = append(parts, fmt.Sprintf("%d more", len(problems)-i))
			break
		}
		parts = append(parts, p.Error())
	}
	return errors.New("holds: " + strings.Join(parts, "; "))
}

// valueList is a flag that may be repeated.
type valueList []string

func (l *valueList) String() string { return strings.Join(*l, ", ") }

func (l *valueList) Set(v string) error {
	*l = append(*l, v)
	return nil
}

const holdUsage = "usage: custos hold place|release|list [flags]"

func runHold(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, holdUsage)
		return 2
	}
	sub := args[0]
	fs := flag.NewFlagSet("hold "+sub, flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", os.Getenv("CUSTOS_CONFIG"), "path to JSON policy config")

	var action func(*hold.Store) error
	switch sub {
	case "place":
		action = placeAction(fs, stdout)
	case "release":
		action = releaseAction(fs, stdout)
	case "list":
		action = listAction(fs, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "custos hold: unknown command %q\n%s\n", sub, holdUsage)
		return 2
	}

	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "custos hold %s: unexpected argument %q (quote values that contain spaces)\n", sub, fs.Arg(0))
		return 2
	}
	cfg, err := config.Load(*configPath)
	if err != nil {
		fmt.Fprintf(stderr, "custos hold %s: %v\n", sub, err)
		return 1
	}
	store, err := hold.New(cfg.Holds)
	if err != nil {
		fmt.Fprintf(stderr, "custos hold %s: %v\n", sub, err)
		return 1
	}
	if err := action(store); err != nil {
		fmt.Fprintf(stderr, "custos hold %s: %v\n", sub, err)
		return 1
	}
	return 0
}

func placeAction(fs *flag.FlagSet, stdout io.Writer) func(*hold.Store) error {
	var h hold.Hold
	fs.StringVar(&h.Source, "source", "", "name of the tool placing the hold (required)")
	fs.StringVar(&h.ID, "id", "", "hold id; an existing hold with this id is replaced (required)")
	fs.StringVar(&h.Action, "action", "", "ask or deny (required)")
	fs.StringVar(&h.Reason, "reason", "", "one line shown to the person and the agent (required)")
	ttl := fs.Duration("ttl", 0, "lifetime, for example 30m; at most holds.max_ttl (required)")
	fs.Var((*valueList)(&h.Match.Tool), "tool", "match this tool name (repeatable)")
	fs.Var((*valueList)(&h.Match.Command), "command", `match this shell command, for example "git push" (repeatable)`)
	fs.Var((*valueList)(&h.Match.Path), "path", "match this file, or anything inside this directory (repeatable)")
	fs.Var((*valueList)(&h.Match.Harness), "harness", "match this --format value (repeatable)")
	fs.Var((*valueList)(&h.Match.Session), "session", "match this session identifier (repeatable)")

	return func(store *hold.Store) error {
		for i, v := range h.Match.Harness {
			f, err := adapter.ParseFormat(v)
			if err != nil || strings.TrimSpace(v) == "" {
				return fmt.Errorf("--harness %q is not a supported format", v)
			}
			h.Match.Harness[i] = string(f)
		}
		cwd, err := os.Getwd()
		if err != nil {
			return err
		}
		for i, p := range h.Match.Path {
			if p == "" {
				return errors.New("--path must not be empty")
			}
			h.Match.Path[i] = preprocess.ResolvePath(cwd, p)
		}
		placed, err := store.Place(h, *ttl, time.Now())
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "placed %s (%s) until %s\n", placed.ID, placed.Action, placed.ExpiresAt.Format(time.RFC3339))
		return nil
	}
}

func releaseAction(fs *flag.FlagSet, stdout io.Writer) func(*hold.Store) error {
	id := fs.String("id", "", "hold id (required)")
	source := fs.String("source", "", "release only if the hold came from this source")
	return func(store *hold.Store) error {
		removed, err := store.Release(*id, *source, time.Now())
		if err != nil {
			return err
		}
		if removed {
			fmt.Fprintf(stdout, "released %s\n", *id)
		} else {
			fmt.Fprintf(stdout, "no such hold: %s\n", *id)
		}
		return nil
	}
}

func listAction(fs *flag.FlagSet, stdout, stderr io.Writer) func(*hold.Store) error {
	asJSON := fs.Bool("json", false, "output a JSON array of hold objects")
	return func(store *hold.Store) error {
		now := time.Now()
		var live []hold.Hold
		if store.Enabled() {
			store.Clean(now)
			var problems []error
			live, problems = store.Load(now)
			for _, p := range problems {
				fmt.Fprintf(stderr, "custos hold list: %v\n", p)
			}
		} else {
			fmt.Fprintf(stderr, "custos hold list: %v\n", hold.ErrDisabled)
		}

		if *asJSON {
			if live == nil {
				live = []hold.Hold{}
			}
			b, err := json.MarshalIndent(live, "", "  ")
			if err != nil {
				return err
			}
			_, err = stdout.Write(append(b, '\n'))
			return err
		}
		if len(live) == 0 {
			fmt.Fprintln(stdout, "no live holds")
			return nil
		}
		w := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "ID\tSOURCE\tACTION\tEXPIRES\tMATCH\tREASON")
		for _, h := range live {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", h.ID, h.Source, h.Action,
				h.ExpiresAt.Format(time.RFC3339), describeMatch(h.Match), h.Reason)
		}
		return w.Flush()
	}
}

func describeMatch(m hold.Match) string {
	var parts []string
	for _, f := range []struct {
		name   string
		values []string
	}{
		{"tool", m.Tool}, {"command", m.Command}, {"path", m.Path}, {"harness", m.Harness}, {"session", m.Session},
	} {
		if len(f.values) > 0 {
			parts = append(parts, f.name+"="+strings.Join(f.values, "|"))
		}
	}
	if len(parts) == 0 {
		return "every tool call"
	}
	return strings.Join(parts, " ")
}
