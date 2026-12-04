// Package static holds the embedded single-page UI.
package static

import _ "embed"

// Index is the UI page. "__NONCE__" in it is replaced per response with the
// Content-Security-Policy nonce.
//
//go:embed index.html
var Index []byte
