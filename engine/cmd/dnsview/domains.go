package main

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"dnsview/store"
)

func domains(in []string, stdout, stderr io.Writer) int {
	a, err := parseArgs(in, map[string]string{"--group": "group", "--tags": "tags", "--notes": "notes"}, "--json", "--favourite", "--unfavourite")
	if err != nil {
		return usageError(stderr, err)
	}
	cmd := "list"
	if len(a.names) > 0 {
		cmd = a.names[0]
	}
	fields := len(a.values) > 0 || a.bools["--favourite"] || a.bools["--unfavourite"]
	switch cmd {
	case "list":
		if len(a.names) > 1 || fields {
			return usageError(stderr, fmt.Errorf("use dnsview domains [--json]"))
		}
	case "add", "edit", "remove":
		if len(a.names) != 2 || (cmd == "remove" && fields) || (cmd == "edit" && !fields) {
			return usageError(stderr, fmt.Errorf("give one hostname and specify changes only for add or edit"))
		}
	default:
		return usageError(stderr, fmt.Errorf("choose list, add, edit or remove"))
	}
	if a.bools["--favourite"] && a.bools["--unfavourite"] {
		return usageError(stderr, fmt.Errorf("choose just one favourite setting"))
	}
	db, err := openStore()
	if err != nil {
		fmt.Fprintln(stderr, "dnsview:", err)
		return 1
	}
	defer db.Close()
	if cmd != "list" {
		c := store.DomainChange{Action: cmd, Name: a.names[1]}
		if a.bools["--favourite"] || a.bools["--unfavourite"] {
			fav := a.bools["--favourite"]
			c.Favourite = &fav
		}
		for key, values := range a.values {
			if len(values) != 1 {
				return usageError(stderr, fmt.Errorf("give --%s once", key))
			}
			switch key {
			case "group":
				c.Group = &values[0]
			case "tags":
				c.Tags = strings.Split(values[0], ",")
			case "notes":
				c.Notes = &values[0]
			}
		}
		if err := db.ChangeDomain(c); err != nil {
			if errors.Is(err, store.ErrInvalidDomain) {
				return usageError(stderr, err)
			}
			fmt.Fprintln(stderr, "dnsview:", err)
			return 1
		}
		if !a.bools["--json"] {
			fmt.Fprintln(stdout, "Saved domains updated.")
			return 0
		}
	}
	rows, err := db.Domains()
	if err != nil {
		fmt.Fprintln(stderr, "dnsview:", err)
		return 1
	}
	if a.bools["--json"] {
		printJSON(stdout, rows)
		return 0
	}
	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "FAV\tDOMAIN\tGROUP\tTAGS\tNOTES")
	for _, d := range rows {
		mark := ""
		if d.Favourite {
			mark = "*"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", mark, d.Name, d.Group, strings.Join(d.Tags, ", "), clean(strings.ReplaceAll(d.Notes, "\t", " "), false))
	}
	tw.Flush()
	return 0
}
