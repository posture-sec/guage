package policy

import (
	"testing"
	"time"
)

// Date.Valid is a question about shape, so its boundary is the value with no
// shape at all: the empty string is not a day, and neither is a day that only
// exists in the next month.
func testDateValidBoundary(t *testing.T) {
	t.Parallel()
	if Date("").Valid() {
		t.Error(`Date("").Valid() = true, want false`)
	}
	for _, tc := range []struct {
		date Date
		want bool
	}{
		{"2026-12-31", true},
		{"2028-02-29", true},
		{"2027-02-29", false},
		{" 2026-12-31", false},
	} {
		if got := tc.date.Valid(); got != tc.want {
			t.Errorf("Date(%q).Valid() = %v, want %v", tc.date, got, tc.want)
		}
	}
}

// The named day is inclusive, so the last instant of it is the boundary that
// still reads as not expired; the first instant of the next day is the one that
// reads as expired.
func testDateExpiredBoundary(t *testing.T) {
	t.Parallel()
	expiry := Date("2026-11-04")
	lastInstant := time.Date(2026, 11, 4, 23, 59, 59, 999_999_999, time.UTC)
	if expiry.Expired(lastInstant) {
		t.Error("the last nanosecond of the expiry day must not be expired")
	}
	if !expiry.Expired(lastInstant.Add(time.Nanosecond)) {
		t.Error("the first instant after the expiry day must be expired")
	}
	if !expiry.Expired(time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)) {
		t.Error("a date years after the expiry must be expired")
	}
	if expiry.Expired(time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)) {
		t.Error("a date before the expiry must not be expired")
	}
}

// ExpectedPassphrase maps the two network names to their published passphrases
// and returns anything else unchanged. Its boundary is the empty value, which
// must stay empty: inventing a passphrase for no network would let an unset
// field pass for a configured one.
func testExpectedPassphraseBoundary(t *testing.T) {
	t.Parallel()
	if got := ExpectedPassphrase(""); got != "" {
		t.Errorf(`ExpectedPassphrase("") = %q, want ""`, got)
	}
	for _, tc := range []struct{ network, want string }{
		{"mainnet", "Public Global Stellar Network ; September 2015"},
		{"testnet", "Test SDF Network ; September 2015"},
		{"Mainnet", "Mainnet"},
		{"Standalone Network ; February 2017", "Standalone Network ; February 2017"},
	} {
		if got := ExpectedPassphrase(tc.network); got != tc.want {
			t.Errorf("ExpectedPassphrase(%q) = %q, want %q", tc.network, got, tc.want)
		}
	}
}
