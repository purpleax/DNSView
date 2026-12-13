// Package static holds the embedded single-page UI.
package static

import (
	"bytes"
	"embed"
	"text/template"
)

//go:embed index.html styles.css js
var assets embed.FS

// Index is assembled once from trusted, embedded sources. The template lists
// the scripts in dependency order. They share one scope and one CSP nonce,
// with no asset requests, external dependencies or build step.
var Index = buildIndex()

func buildIndex() []byte {
	t := template.Must(template.New("index.html").Funcs(template.FuncMap{
		"asset": func(path string) (string, error) {
			data, err := assets.ReadFile(path)
			return string(data), err
		},
	}).ParseFS(assets, "index.html"))
	var page bytes.Buffer
	if err := t.Execute(&page, nil); err != nil {
		panic(err)
	}
	return page.Bytes()
}

// World is the outline of the world's land for the regional propagation
// map, so no map tiles are ever fetched. It is made from Natural Earth's
// public-domain 1:110m land data by scripts/make-world-map.py.
//
//go:embed world.svg
var World []byte
