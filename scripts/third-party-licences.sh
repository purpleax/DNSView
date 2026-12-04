#!/bin/bash
# Prints the licence of every Go module that is compiled into the engine.
# It reads the copies Go already downloaded and fetches nothing.
set -euo pipefail
cd "$(dirname "$0")/../engine"

echo "dnsview includes the following third-party software."
echo
echo "The Go standard library is also compiled in; its licence is at"
echo "https://go.dev/LICENSE."

GOOS=darwin GOARCH=arm64 CGO_ENABLED=0 go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}} {{.Dir}}{{end}}{{end}}' ./cmd/dnsview | sort -u |
while read -r path version dir; do
	echo
	echo "================================================================"
	echo "$path $version"
	echo "================================================================"
	echo
	found=
	for name in LICENSE LICENSE.txt LICENSE.md LICENCE COPYING; do
		if [ -f "$dir/$name" ]; then cat "$dir/$name"; found=1; break; fi
	done
	[ -n "$found" ] || { echo "error: no licence file found for $path in $dir" >&2; exit 1; }
done
