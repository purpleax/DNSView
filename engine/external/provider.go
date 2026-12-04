package external

import (
	"context"
	"time"
)

// Zone is one domain held at a DNS provider.
type Zone struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	// Expires is nil when the provider did not say.
	Expires   *time.Time `json:"expires"`
	AutoRenew bool       `json:"auto_renew"`
	// APIAccess says whether the provider lets the API read this domain's
	// records. Some providers switch it on per domain.
	APIAccess bool `json:"api_access"`
}

// ProviderRecord is one DNS record as the provider holds it.
type ProviderRecord struct {
	ID string `json:"id"`
	// Name is the full name, such as www.example.com.
	Name    string `json:"name"`
	Type    string `json:"type"`
	Content string `json:"content"`
	TTL     uint32 `json:"ttl"`
	// Priority is set for MX and SRV records; -1 otherwise.
	Priority int    `json:"priority"`
	Notes    string `json:"notes,omitempty"`
}

// Provider reads zones and records from a DNS host. Every method is a read;
// the interface has no way to change anything, so a provider added later
// cannot write either.
type Provider interface {
	// Name is the provider's name as shown to the user.
	Name() string
	// Check confirms the credentials work.
	Check(ctx context.Context) error
	// Zones lists the domains in the account.
	Zones(ctx context.Context) ([]Zone, error)
	// Records lists the DNS records of one domain.
	Records(ctx context.Context, zone string) ([]ProviderRecord, error)
	// Nameservers lists the nameservers the provider has set at the registry
	// for one domain.
	Nameservers(ctx context.Context, zone string) ([]string, error)
}

// Credentials are the secrets the Mac app hands the engine on standard
// input at launch. They are held in memory only.
type Credentials struct {
	Porkbun struct {
		APIKey    string `json:"api_key"`
		SecretKey string `json:"secret_key"`
	} `json:"porkbun"`
	Globalping struct {
		Token string `json:"token"`
	} `json:"globalping"`
}

// HasProvider reports whether a provider key is set.
func (c Credentials) HasProvider() bool {
	return c.Porkbun.APIKey != "" && c.Porkbun.SecretKey != ""
}

// String keeps credentials out of anything that prints a value.
func (c Credentials) String() string { return "[credentials]" }

// GoString does the same for %#v.
func (c Credentials) GoString() string { return "[credentials]" }
