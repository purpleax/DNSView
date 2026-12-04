package external

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// GPLocation asks Globalping for a number of probes on one continent.
type GPLocation struct {
	// Continent is a two-letter code: AF, AS, EU, NA, OC or SA.
	Continent string `json:"continent"`
	Limit     int    `json:"limit"`
}

// GPRequest is one DNS measurement: every chosen probe asks its own
// resolver the same question.
type GPRequest struct {
	Name      string
	Type      string
	Locations []GPLocation
}

// Probes returns how many probes the request asks for. Globalping counts
// one test against the allowance for each.
func (r GPRequest) Probes() int {
	n := 0
	for _, l := range r.Locations {
		n += l.Limit
	}
	return n
}

// GPTypes are the record types a Globalping DNS measurement accepts.
var GPTypes = []string{"A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "SRV", "PTR", "HTTPS", "SVCB", "DS", "DNSKEY"}

// GPAnswer is one record a probe's resolver returned.
type GPAnswer struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	TTL   uint32 `json:"ttl"`
	Value string `json:"value"`
}

// GPResult is what one probe reported.
type GPResult struct {
	Continent string  `json:"continent"`
	Country   string  `json:"country"`
	City      string  `json:"city"`
	Network   string  `json:"network"`
	ASN       int     `json:"asn"`
	Latitude  float64 `json:"latitude"`
	Longitude float64 `json:"longitude"`
	// Status is "finished", "failed" or "offline"; "in-progress" when the
	// probe had not reported by the time dnsview stopped waiting.
	Status string `json:"status"`
	// Rcode is the response code by name, such as NOERROR or NXDOMAIN.
	Rcode string `json:"rcode"`
	// Resolver is the resolver the probe asked.
	Resolver string     `json:"resolver"`
	Answers  []GPAnswer `json:"answers"`
	TimeMS   float64    `json:"time_ms"`
	Raw      string     `json:"raw"`
}

// GPAllowance is what Globalping said is left of the hourly allowance.
type GPAllowance struct {
	Limit     int `json:"limit"`
	Remaining int `json:"remaining"`
	// ResetS is how many seconds until the allowance is full again.
	ResetS int `json:"reset_s"`
	// Known is false when the answer carried no allowance headers.
	Known bool `json:"known"`
}

// GPMeasurement is a finished, or abandoned, measurement.
type GPMeasurement struct {
	ID        string      `json:"id"`
	Results   []GPResult  `json:"results"`
	Allowance GPAllowance `json:"allowance"`
}

// ErrAllowance means Globalping refused a measurement because the hourly
// allowance, or the credit balance, is used up.
type ErrAllowance struct {
	// Message is Globalping's own explanation.
	Message string
	// Reset is when it is worth trying again.
	Reset time.Time
}

func (e *ErrAllowance) Error() string {
	return "Globalping's allowance is used up: " + e.Message
}

func allowance(h http.Header) GPAllowance {
	a := GPAllowance{}
	var err1, err2 error
	a.Limit, err1 = strconv.Atoi(h.Get("X-RateLimit-Limit"))
	a.Remaining, err2 = strconv.Atoi(h.Get("X-RateLimit-Remaining"))
	a.ResetS, _ = strconv.Atoi(h.Get("X-RateLimit-Reset"))
	a.Known = err1 == nil && err2 == nil
	return a
}

type gpError struct {
	Error struct {
		Type    string `json:"type"`
		Message string `json:"message"`
	} `json:"error"`
}

func (c *Client) gpHeader(token string) http.Header {
	h := http.Header{"Accept": {"application/json"}}
	if token != "" {
		h.Set("Authorization", "Bearer "+token)
	}
	return h
}

// gpFail turns a Globalping error answer into words.
func gpFail(err error) error {
	var se *StatusError
	if !errors.As(err, &se) {
		return err
	}
	var body gpError
	json.Unmarshal(se.Body, &body)
	msg := strings.TrimSpace(body.Error.Message)
	if se.Status == http.StatusTooManyRequests {
		wait := se.RetryAfter
		if wait == 0 {
			if a := allowance(se.Header); a.ResetS > 0 {
				wait = time.Duration(a.ResetS) * time.Second
			}
		}
		if wait == 0 || wait > time.Hour {
			// The allowance is counted by the hour.
			wait = time.Hour
		}
		if msg == "" {
			msg = "too many requests"
		}
		return &ErrAllowance{Message: msg, Reset: time.Now().Add(wait)}
	}
	if se.Status == http.StatusUnauthorized || se.Status == http.StatusForbidden {
		return fmt.Errorf("Globalping did not accept the token (HTTP %d)", se.Status)
	}
	if msg != "" {
		return fmt.Errorf("Globalping refused the measurement: %s", msg)
	}
	return err
}

type gpProbeResult struct {
	Probe struct {
		Continent string  `json:"continent"`
		Country   string  `json:"country"`
		City      string  `json:"city"`
		ASN       int     `json:"asn"`
		Network   string  `json:"network"`
		Latitude  float64 `json:"latitude"`
		Longitude float64 `json:"longitude"`
	} `json:"probe"`
	Result struct {
		Status         string     `json:"status"`
		StatusCodeName string     `json:"statusCodeName"`
		Resolver       string     `json:"resolver"`
		Answers        []GPAnswer `json:"answers"`
		Timings        struct {
			Total float64 `json:"total"`
		} `json:"timings"`
		RawOutput string `json:"rawOutput"`
	} `json:"result"`
}

// gpWait is how long a measurement is waited for and how often it is asked
// about. Globalping asks clients not to poll faster than twice a second.
var (
	gpWait = 30 * time.Second
	gpPoll = time.Second
)

// Globalping runs one DNS measurement and waits for its results. token may
// be empty; with one, Globalping's higher limits apply. The token is sent
// only to Globalping and only in the Authorization header.
func (c *Client) Globalping(ctx context.Context, req GPRequest, token string) (*GPMeasurement, error) {
	body, _ := json.Marshal(map[string]any{
		"type":               "dns",
		"target":             req.Name,
		"locations":          req.Locations,
		"measurementOptions": map[string]any{"query": map[string]string{"type": req.Type}},
	})
	base := strings.TrimSuffix(c.o.Globalping, "/")
	var created struct {
		ID string `json:"id"`
	}
	h, err := c.getJSON(ctx, call{method: "POST", url: base + "/v1/measurements", body: body, header: c.gpHeader(token), pinned: true,
		shown: fmt.Sprintf("POST /v1/measurements (%s %s from %d probes)", req.Name, req.Type, req.Probes())}, &created)
	if err != nil {
		return nil, gpFail(err)
	}
	if created.ID == "" {
		return nil, errors.New("Globalping accepted the measurement but gave no ID for it")
	}
	m := &GPMeasurement{ID: created.ID, Allowance: allowance(h)}

	deadline := time.Now().Add(gpWait)
	for {
		select {
		case <-ctx.Done():
			return nil, errors.New("the run was stopped before Globalping's probes reported")
		case <-time.After(gpPoll):
		}
		var got struct {
			Status  string          `json:"status"`
			Results []gpProbeResult `json:"results"`
		}
		_, err := c.getJSON(ctx, call{url: base + "/v1/measurements/" + url.PathEscape(created.ID), header: c.gpHeader(token), pinned: true, limit: 4 << 20}, &got)
		if err != nil {
			if time.Now().After(deadline) {
				return nil, gpFail(err)
			}
			continue
		}
		if got.Status != "in-progress" || time.Now().After(deadline) {
			for _, r := range got.Results {
				res := GPResult{
					Continent: r.Probe.Continent, Country: r.Probe.Country, City: r.Probe.City, Network: r.Probe.Network, ASN: r.Probe.ASN,
					Latitude: r.Probe.Latitude, Longitude: r.Probe.Longitude,
					Status: r.Result.Status, Rcode: r.Result.StatusCodeName, Resolver: r.Result.Resolver,
					Answers: r.Result.Answers, TimeMS: r.Result.Timings.Total, Raw: r.Result.RawOutput,
				}
				if res.Answers == nil {
					res.Answers = []GPAnswer{}
				}
				m.Results = append(m.Results, res)
			}
			return m, nil
		}
	}
}

// FastPollForTest shortens the wait between asking Globalping for results,
// until the returned function is called. Tests only.
func FastPollForTest() (restore func()) {
	old := gpPoll
	gpPoll = 5 * time.Millisecond
	return func() { gpPoll = old }
}
