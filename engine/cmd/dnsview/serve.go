package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"sync"
	"syscall"
	"time"

	"dnsview/api"
	"dnsview/engine"
	"dnsview/external"
	"dnsview/store"
)

// credentials are handed over by the Mac app on standard input at launch and
// held in memory only. They are never written to disk or logged.
type credentials struct {
	mu   sync.Mutex
	data external.Credentials
}

func (c *credentials) set(d external.Credentials) {
	c.mu.Lock()
	c.data = d
	c.mu.Unlock()
}

func (c *credentials) get() external.Credentials {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.data
}

// serve runs the local API. The Mac app sets DNSVIEW_PORT and DNSVIEW_TOKEN.
// Run by hand without them, it picks a free port and a fresh token and
// prints the address to open in a browser.
func serve(args []string, stdin *os.File, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		fmt.Fprintln(stderr, "dnsview: serve takes no arguments; it is configured by DNSVIEW_PORT and DNSVIEW_TOKEN")
		return 2
	}

	port := 0
	if p := os.Getenv("DNSVIEW_PORT"); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			fmt.Fprintf(stderr, "dnsview: DNSVIEW_PORT %q is not a valid port\n", p)
			return 2
		}
		port = n
	}
	token := os.Getenv("DNSVIEW_TOKEN")
	byHand := token == ""
	if byHand {
		b := make([]byte, 24)
		if _, err := rand.Read(b); err != nil {
			fmt.Fprintln(stderr, "dnsview: cannot generate a token:", err)
			return 1
		}
		token = hex.EncodeToString(b)
	} else if len(token) < 16 {
		fmt.Fprintln(stderr, "dnsview: DNSVIEW_TOKEN is too short; use at least 16 characters")
		return 2
	}

	ln, err := api.Listen(port)
	if err != nil {
		fmt.Fprintf(stderr, "dnsview: cannot listen on 127.0.0.1:%d: %v\n", port, err)
		return 1
	}
	port = ln.Addr().(*net.TCPAddr).Port

	// The Mac app writes the credentials and closes the pipe straight away.
	// Wait for that briefly, so the page knows from its first request
	// whether a provider key is set, but never hang on a pipe left open.
	creds := &credentials{}
	gotCreds := make(chan struct{})
	go func() {
		readCredentials(stdin, creds)
		close(gotCreds)
	}()
	select {
	case <-gotCreds:
	case <-time.After(2 * time.Second):
	}

	db, err := openStore()
	if err != nil {
		ln.Close()
		fmt.Fprintln(stderr, "dnsview:", err)
		return 1
	}
	defer db.Close()
	eng := engine.New(engine.Options{})
	if set, err := db.Settings(); err == nil {
		api.Configure(eng, set)
	}
	app := api.New(eng, db, token, port, version)
	app.SetCredentials(creds.get)
	// The watch list is re-checked for as long as the engine runs.
	watchCtx, stopWatch := context.WithCancel(context.Background())
	defer stopWatch()
	go app.RunWatch(watchCtx)

	srv := &http.Server{
		Handler:           app.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
	}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()

	if byHand {
		// The token goes in the URL fragment, which browsers never send to
		// any server; the page reads it from there.
		fmt.Fprintf(stderr, "dnsview is serving. Open:\n  http://127.0.0.1:%d/#token=%s\n", port, token)
	}
	// The app waits for this exact line before loading the UI.
	fmt.Fprintln(stdout, "ready")

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	orphaned := make(chan struct{})
	go watchParent(orphaned)

	select {
	case <-stop:
	case <-orphaned:
	case err := <-done:
		if !errors.Is(err, http.ErrServerClosed) {
			fmt.Fprintln(stderr, "dnsview: server stopped:", err)
			return 1
		}
		return 0
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	srv.Shutdown(ctx)
	srv.Close()
	return 0
}

// openStore opens the database of saved data: DNSVIEW_DB when set,
// otherwise the file in Application Support.
func openStore() (*store.Store, error) {
	path, err := store.DefaultPath()
	if err != nil {
		return nil, err
	}
	return store.Open(path)
}

// readCredentials reads one JSON object from standard input until the pipe
// is closed. A terminal is skipped so running serve by hand does not wait
// for typing. The object looks like
//
//	{"porkbun": {"api_key": "…", "secret_key": "…"}, "globalping": {"token": "…"}}
//
// and every part of it is optional.
func readCredentials(stdin *os.File, creds *credentials) {
	if d, ok := parseCredentials(stdin); ok {
		creds.set(d)
	}
}

func parseCredentials(stdin *os.File) (external.Credentials, bool) {
	var d external.Credentials
	if stdin == nil {
		return d, false
	}
	info, err := stdin.Stat()
	if err != nil || info.Mode()&os.ModeCharDevice != 0 {
		return d, false
	}
	b, err := io.ReadAll(io.LimitReader(stdin, 64<<10))
	if err != nil || len(b) == 0 {
		return d, false
	}
	if json.Unmarshal(b, &d) != nil {
		return external.Credentials{}, false
	}
	return d, true
}

// watchParent closes orphaned when the process that started the engine goes
// away, so the engine never outlives the app.
func watchParent(orphaned chan<- struct{}) {
	parent := os.Getppid()
	if parent <= 1 {
		return
	}
	for {
		time.Sleep(time.Second)
		if os.Getppid() != parent {
			close(orphaned)
			return
		}
	}
}
