// Package static holds the embedded single-page UI.
package static

import _ "embed"

// Index is the UI page. "__NONCE__" in it is replaced per response with the
// Content-Security-Policy nonce.
//
//go:embed index.html
var Index []byte

// World is the outline of the world's land for the regional propagation
// map, so no map tiles are ever fetched. It is made from Natural Earth's
// public-domain 1:110m land data by scripts/make-world-map.py.
//
//go:embed world.svg
var World []byte
