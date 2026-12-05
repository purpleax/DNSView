package checks

import (
	"context"
	"net/url"
	"strings"
	"sync"

	"golang.org/x/net/html"

	"dnsview/engine"
	"dnsview/external"
)

// loginPaths are the addresses a sign-in page is commonly found at.
var loginPaths = []string{"/login", "/signin", "/sign-in", "/account/login", "/user/login", "/auth/login", "/wp-login.php"}

// loginWords mark a link as leading to a sign-in page, in its text or its
// address.
var (
	loginText = []string{"log in", "login", "sign in", "signin", "sign-in", "log on", "logon"}
	loginHref = []string{"/login", "/signin", "/sign-in", "/sign_in", "/log-in", "/sso", "/auth"}
)

// maxLoginPages bounds the sign-in pages requested in one run.
const maxLoginPages = 14

// loginProbe is one address tried as a sign-in page.
type loginProbe struct {
	URL string
	// From says how the address was come by.
	From string
	Hops []external.WebHop
}

// loginLinks reads the links of a page and returns those that lead to a
// sign-in page: on the domain itself in own, anywhere else in elsewhere
// (as hostnames). Nothing else of the page is kept.
func loginLinks(base *url.URL, domain, page string) (own []string, elsewhere []string) {
	z := html.NewTokenizer(strings.NewReader(page))
	href, text := "", ""
	inLink := false
	done := func() {
		low := strings.ToLower(strings.Join(strings.Fields(text), " "))
		u, err := base.Parse(strings.TrimSpace(href))
		inLink = false
		if err != nil || href == "" || (u.Scheme != "https" && u.Scheme != "http") {
			return
		}
		hit := false
		if len(low) <= 40 {
			for _, w := range loginText {
				hit = hit || low == w || strings.HasPrefix(low, w+" ") || strings.HasSuffix(low, " "+w)
			}
		}
		path := strings.ToLower(u.Path)
		for _, w := range loginHref {
			hit = hit || strings.HasPrefix(path, w) || strings.Contains(path, w+"/") || strings.HasSuffix(path, w)
		}
		if !hit {
			return
		}
		u.Fragment = ""
		if host := strings.ToLower(u.Hostname()); host == domain || strings.HasSuffix(host, "."+domain) {
			own = appendNew(own, u.String())
		} else {
			elsewhere = appendNew(elsewhere, host)
		}
	}
	for {
		switch z.Next() {
		case html.ErrorToken:
			return own, elsewhere
		case html.StartTagToken:
			t := z.Token()
			if t.Data != "a" {
				continue
			}
			if inLink {
				done()
			}
			href, text, inLink = "", "", true
			for _, a := range t.Attr {
				if a.Key == "href" {
					href = a.Val
				}
			}
		case html.TextToken:
			if inLink {
				text += " " + string(z.Text())
			}
		case html.EndTagToken:
			if t := z.Token(); t.Data == "a" && inLink {
				done()
			}
		}
	}
}

// findLogins looks for the domain's sign-in pages and requests each one,
// keeping only its status, headers and certificate. It reads the home page
// for a sign-in link, tries the usual paths and the sign-in subdomains that
// exist. One address that cannot exist is asked for first: the usual paths
// are tried only when the site says that one is not found, since a site
// that answers anything with a page or a refusal makes them meaningless.
// A refusal of that address is returned in refused.
func findLogins(ctx context.Context, ext *external.Client, domain string, signin []engine.Query) (probes []loginProbe, elsewhere []string, front string, refused *external.WebHop) {
	home, err := external.ParseWebURL("https://www." + domain + "/")
	if err != nil {
		return nil, nil, "", nil
	}
	hops := ext.FetchPage(ctx, home)
	last := hops[len(hops)-1]
	if !last.OK() {
		if home, err = external.ParseWebURL("https://" + domain + "/"); err != nil {
			return nil, nil, "", nil
		}
		hops = ext.FetchPage(ctx, home)
		last = hops[len(hops)-1]
	}
	type want struct{ url, from string }
	var wants []want
	add := func(u, from string) {
		for _, w := range wants {
			if w.url == u {
				return
			}
		}
		if len(wants) < maxLoginPages {
			wants = append(wants, want{u, from})
		}
	}
	if last.OK() {
		front = last.URL
		base, err := url.Parse(last.URL)
		if err == nil {
			var own []string
			own, elsewhere = loginLinks(base, domain, last.Text)
			for i, u := range own {
				if i < 4 {
					add(u, "a sign-in link on the home page")
				}
			}
		}
	}
	for _, q := range signin {
		if len(q.Answers) > 0 {
			add("https://"+bare(strings.SplitN(q.Question, " ", 2)[0])+"/", "a sign-in subdomain")
		}
	}
	if last.OK() {
		if base, err := url.Parse(last.URL); err == nil {
			// Any address answered with a page means the usual paths
			// prove nothing here.
			if none, err := external.ParseWebURL(base.Scheme + "://" + base.Host + "/dnsview-no-such-page"); err == nil {
				got := ext.Fetch(ctx, none)
				switch st := got[len(got)-1]; st.Status {
				case 404, 410:
					for _, p := range loginPaths {
						add(base.Scheme+"://"+base.Host+p, "a usual sign-in address")
					}
				case 401, 403, 429:
					refused = &st
				}
			}
		}
	}
	probes = make([]loginProbe, len(wants))
	var wg sync.WaitGroup
	for i, w := range wants {
		probes[i] = loginProbe{URL: w.url, From: w.from}
		u, err := external.ParseWebURL(w.url)
		if err != nil {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			probes[i].Hops = ext.Fetch(ctx, u)
		}()
	}
	wg.Wait()
	return probes, elsewhere, front, refused
}

// loginPages keeps the probes that reached a sign-in page: one that
// answered with a page, or refused the request, and was not simply sent
// back to the front page, whose address is front. Two addresses that end
// at the same page count once.
func loginPages(probes []loginProbe, front string) []loginProbe {
	var out []loginProbe
	ended := map[string]bool{}
	if f, err := url.Parse(front); err == nil && front != "" {
		ended[f.Host+strings.TrimSuffix(f.Path, "/")] = true
	}
	for _, p := range probes {
		if len(p.Hops) == 0 {
			continue
		}
		last := p.Hops[len(p.Hops)-1]
		if !last.OK() {
			continue
		}
		switch last.Status {
		case 200, 401, 403, 429:
		default:
			continue
		}
		asked, err1 := url.Parse(p.URL)
		end, err2 := url.Parse(last.URL)
		if err1 != nil || err2 != nil {
			continue
		}
		if len(p.Hops) > 1 && strings.Trim(end.Path, "/") == "" && strings.Trim(asked.Path, "/") != "" {
			continue
		}
		if key := end.Host + strings.TrimSuffix(end.Path, "/"); !ended[key] {
			ended[key] = true
			out = append(out, p)
		}
	}
	return out
}
