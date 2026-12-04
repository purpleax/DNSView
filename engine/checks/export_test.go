package checks

import "time"

// Hooks for the tests in package checks_test.

var (
	Percentile = percentile
	Median     = median
)

// PaceForTest shortens the pauses of bulk and benchmark runs and swaps the
// benchmark's domain list, until the returned function is called.
func PaceForTest(domains []string, gap, interval time.Duration) (restore func()) {
	d, g, i := benchDomains, benchGap, bulkInterval
	benchDomains, benchGap, bulkInterval = domains, gap, interval
	return func() { benchDomains, benchGap, bulkInterval = d, g, i }
}

// NormValue is the record-value comparison form.
var NormValue = normValue
