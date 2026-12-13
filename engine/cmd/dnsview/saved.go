package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"dnsview/checks"
	"dnsview/engine"
	"dnsview/store"
	"dnsview/watch"
)

// notFeatures are the subcommands that do not print a result, so --md does
// not apply to them.
var notFeatures = map[string]bool{
	"serve": true, "version": true, "--version": true, "system": true, "profiles": true,
	"domains": true, "history": true, "watch": true, "help": true, "-h": true, "--help": true,
}

// markdown runs a feature subcommand and prints its result as Markdown. It
// asks the subcommand for JSON, which is the same result the API returns,
// and renders that.
func markdown(args []string, stdin *os.File, stdout, stderr io.Writer) int {
	var rest []string
	for _, a := range args {
		switch a {
		case "--md":
		case "--json", "--csv", "--raw":
			return usageError(stderr, fmt.Errorf("--md cannot be combined with %s", a))
		default:
			rest = append(rest, a)
		}
	}
	var buf bytes.Buffer
	code := run(append(rest, "--json"), stdin, &buf, stderr)
	var res engine.Result
	if err := json.Unmarshal(buf.Bytes(), &res); err != nil || res.Feature == "" {
		stdout.Write(buf.Bytes())
		return code
	}
	stdout.Write(checks.Markdown(&res))
	return code
}

// savedProfiles returns the resolvers saved by the app, or the built-in
// ones when none were ever saved.
func savedProfiles(db *store.Store) []engine.Profile {
	if list, ok, err := db.Profiles(); err == nil && ok {
		return list
	}
	return engine.Builtins()
}

func parseID(s, what string) (int64, error) {
	id, err := strconv.ParseInt(s, 10, 64)
	if err != nil || id < 1 {
		return 0, fmt.Errorf("%q is not %s ID; IDs are the numbers in the first column of the list", s, what)
	}
	return id, nil
}

func when(t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	return t.Local().Format("2006-01-02 15:04:05")
}

// history lists, shows and clears the runs the app has saved. Runs made in
// the terminal are not saved.
func history(in []string, stdout, stderr io.Writer) int {
	a, err := parseArgs(in, map[string]string{"--feature": "feature", "--limit": "limit"}, "--json", "--md", "--yes")
	if err != nil {
		return usageError(stderr, err)
	}
	db, err := openStore()
	if err != nil {
		fmt.Fprintln(stderr, "dnsview:", err)
		return 1
	}
	defer db.Close()

	sub := ""
	if len(a.names) > 0 {
		sub = a.names[0]
	}
	switch sub {
	case "show":
		if len(a.names) != 2 {
			return usageError(stderr, errors.New("history show takes one run ID"))
		}
		id, err := parseID(a.names[1], "a run")
		if err != nil {
			return usageError(stderr, err)
		}
		res, err := db.HistoryResult(id)
		if errors.Is(err, store.ErrNotFound) {
			fmt.Fprintf(stderr, "dnsview: there is no saved run %d\n", id)
			return 1
		}
		if err != nil {
			fmt.Fprintln(stderr, "dnsview:", err)
			return 1
		}
		if a.bools["--json"] {
			printJSON(stdout, res)
		} else {
			stdout.Write(checks.Markdown(res))
		}
		return 0
	case "clear":
		if len(a.names) != 1 {
			return usageError(stderr, errors.New("history clear takes no arguments"))
		}
		if !a.bools["--yes"] {
			n, _ := db.HistoryCount()
			fmt.Fprintf(stderr, "dnsview: this would remove all %s from history and cannot be undone; add --yes to go ahead\n", plural(n, "saved run", "saved runs"))
			return 2
		}
		n, err := db.ClearHistory()
		if err != nil {
			fmt.Fprintln(stderr, "dnsview:", err)
			return 1
		}
		fmt.Fprintf(stdout, "Removed %s.\n", plural(n, "saved run", "saved runs"))
		return 0
	}

	// Anything else is text to search for.
	q := store.HistoryQuery{Text: strings.Join(a.names, " ")}
	if f := a.values["feature"]; len(f) > 0 {
		q.Feature = f[len(f)-1]
	}
	if l := a.values["limit"]; len(l) > 0 {
		n, err := strconv.Atoi(l[len(l)-1])
		if err != nil || n < 1 || n > 500 {
			return usageError(stderr, errors.New("--limit needs a number from 1 to 500"))
		}
		q.Limit = n
	}
	items, err := db.History(q)
	if err != nil {
		fmt.Fprintln(stderr, "dnsview:", err)
		return 1
	}
	if a.bools["--json"] {
		total, _ := db.HistoryCount()
		printJSON(stdout, map[string]any{"items": items, "total": total})
		return 0
	}
	if len(items) == 0 {
		if q.Text != "" || q.Feature != "" {
			fmt.Fprintln(stdout, "No saved runs match.")
		} else {
			fmt.Fprintln(stdout, "History is empty. Runs made in the app are saved; runs made in the terminal are not.")
		}
		return 0
	}
	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tWHEN\tFEATURE\tTARGET\tSUMMARY")
	for _, it := range items {
		fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\n", it.ID, when(it.Started), it.Feature, clean(it.Target, false), clean(it.Summary, false))
	}
	tw.Flush()
	return 0
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

func values(status string, vals []string) string {
	switch {
	case len(vals) > 0:
		return clean(strings.Join(vals, ", "), false)
	case status == "NXDOMAIN":
		return "(the name does not exist)"
	case status == "NODATA":
		return "(no records of this type)"
	}
	return "(not checked yet)"
}

func printChanges(w io.Writer, list []store.Change) {
	for _, c := range list {
		fmt.Fprintf(w, "%s  %s %s via %s\n    before: %s\n    after:  %s\n", when(c.At), clean(c.Name, false), c.Type, c.Source,
			values(c.BeforeStatus, c.Before), values(c.AfterStatus, c.After))
	}
}

// watchCmd manages the watch list. The interval checks run only inside the
// app; "watch check" asks once, now.
func watchCmd(in []string, stdout, stderr io.Writer, opts engine.Options) int {
	a, err := parseArgs(in, map[string]string{"-t": "type", "--type": "type", "-r": "resolver", "--resolver": "resolver"}, "--json")
	if err != nil {
		return usageError(stderr, err)
	}
	db, err := openStore()
	if err != nil {
		fmt.Fprintln(stderr, "dnsview:", err)
		return 1
	}
	defer db.Close()
	eng := engine.New(opts)
	runner := &watch.Runner{Store: db, Engine: eng, Profiles: func() []engine.Profile { return savedProfiles(db) },
		Expiry: func(ctx context.Context, domain string) checks.WatchState {
			return checks.ExpiryWatch(ctx, newExternal(eng.Log()), domain)
		}}
	fail := func(err error) int {
		if errors.Is(err, store.ErrNotFound) {
			err = errors.New("there is no watched name with that ID")
		}
		fmt.Fprintln(stderr, "dnsview:", err)
		return 1
	}
	last := func(key string) string {
		if v := a.values[key]; len(v) > 0 {
			return v[len(v)-1]
		}
		return ""
	}

	sub := "list"
	if len(a.names) > 0 {
		sub = a.names[0]
	}
	rest := a.names
	if len(rest) > 0 {
		rest = rest[1:]
	}
	switch sub {
	case "list":
		if len(rest) > 0 {
			return usageError(stderr, errors.New("watch list takes no arguments"))
		}
		list, err := db.Watches()
		if err != nil {
			return fail(err)
		}
		if a.bools["--json"] {
			changes, _ := db.Changes(0, 0)
			printJSON(stdout, map[string]any{"entries": list, "changes": changes})
			return 0
		}
		if len(list) == 0 {
			fmt.Fprintln(stdout, `The watch list is empty. Add a name with "dnsview watch add <name>".`)
			return 0
		}
		tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tNAME\tTYPE\tVIA\tLAST CHECKED\tLAST CHANGED\tANSWER")
		for _, w := range list {
			answer := values(w.Status, w.Values)
			switch {
			case w.Error != "":
				answer = "check failed: " + clean(w.Error, false)
			case w.Paused:
				answer += " (paused)"
			}
			fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\t%s\t%s\n", w.ID, clean(w.Name, false), w.Type, w.Source, when(w.LastChecked), when(w.LastChanged), answer)
		}
		tw.Flush()
		fmt.Fprintln(stdout, "\nNames are re-checked on their interval only while the dnsview app is open.")
		return 0
	case "add":
		if len(rest) != 1 {
			return usageError(stderr, errors.New("watch add takes one name or IP address"))
		}
		w, err := runner.Add(rest[0], last("type"), last("resolver"))
		if err != nil {
			return usageError(stderr, err)
		}
		fmt.Fprintf(stdout, "Watching %s %s via %s (ID %d).\n", clean(w.Name, false), w.Type, w.Source, w.ID)
		return 0
	case "remove":
		if len(rest) != 1 {
			return usageError(stderr, errors.New("watch remove takes one ID"))
		}
		id, err := parseID(rest[0], "a watch")
		if err != nil {
			return usageError(stderr, err)
		}
		if err := db.DeleteWatch(id); err != nil {
			return fail(err)
		}
		fmt.Fprintln(stdout, "Removed.")
		return 0
	case "check":
		var ids []int64
		for _, r := range rest {
			id, err := parseID(r, "a watch")
			if err != nil {
				return usageError(stderr, err)
			}
			ids = append(ids, id)
		}
		if len(ids) == 0 {
			list, err := db.Watches()
			if err != nil {
				return fail(err)
			}
			for _, w := range list {
				ids = append(ids, w.ID)
			}
		}
		var changes []store.Change
		var entries []store.Watch
		code := 0
		for _, id := range ids {
			w, ch, err := runner.Check(context.Background(), id)
			if err != nil {
				return fail(err)
			}
			entries = append(entries, w)
			if ch != nil {
				changes = append(changes, *ch)
			}
			if w.Error != "" {
				code = 1
			}
		}
		if a.bools["--json"] {
			if changes == nil {
				changes = []store.Change{}
			}
			printJSON(stdout, map[string]any{"entries": entries, "changes": changes})
			return code
		}
		for _, w := range entries {
			if w.Error != "" {
				fmt.Fprintf(stdout, "%s %s: check failed: %s\n", clean(w.Name, false), w.Type, clean(w.Error, false))
			} else {
				fmt.Fprintf(stdout, "%s %s: %s\n", clean(w.Name, false), w.Type, values(w.Status, w.Values))
			}
		}
		fmt.Fprintf(stdout, "\nChecked %s; %s.\n", plural(len(entries), "name", "names"), plural(len(changes), "change", "changes"))
		printChanges(stdout, changes)
		return code
	case "log":
		if len(rest) > 0 {
			return usageError(stderr, errors.New("watch log takes no arguments"))
		}
		changes, err := db.Changes(0, 0)
		if err != nil {
			return fail(err)
		}
		if a.bools["--json"] {
			printJSON(stdout, map[string]any{"changes": changes})
			return 0
		}
		if len(changes) == 0 {
			fmt.Fprintln(stdout, "No changes have been seen yet.")
			return 0
		}
		printChanges(stdout, changes)
		return 0
	}
	return usageError(stderr, fmt.Errorf("unknown watch command %q; use list, add, remove, check or log", sub))
}
