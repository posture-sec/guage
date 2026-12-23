package model

// Rank exposes the unexported rank to the external test package.
func (s Severity) Rank() int { return s.rank() }
