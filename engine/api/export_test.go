package api

import "time"

// SetRegionalPacing shortens the regional re-check interval and age limit
// for tests.
func (s *Server) SetRegionalPacing(every, maxAge time.Duration) {
	s.regionalEvery, s.regionalMaxAge = every, maxAge
}
