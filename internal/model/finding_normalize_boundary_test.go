package model

import "testing"

// Pins normalize at its boundary: input with nothing printable in it normalizes
// to the empty string, and ordinary input collapses whitespace only.
func testNormalizeBoundary(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name string
		in   string
		want string
	}{
		{"empty string", "", ""},
		{"only spaces", "   ", ""},
		{"only mixed whitespace", " \t\r\n ", ""},
		{"only format characters", "\u200b\ufeff\u2060", ""},
		{"format characters between spaces", " \u200b \ufeff ", ""},
		{"single word is unchanged", "alpha", "alpha"},
		{"runs of whitespace collapse to one space", "  alpha \t\n beta  ", "alpha beta"},
		{"format characters are dropped inside a word", "al\u200bpha", "alpha"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := normalize(tt.in); got != tt.want {
				t.Fatalf("normalize(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

// normalize is idempotent: a normalized string is already in its normal form,
// so hashing it twice cannot change a fingerprint.
func testNormalizeIdempotentAtTheBoundary(t *testing.T) {
	t.Parallel()
	for _, in := range []string{"", "   ", "\u200b", "alpha  beta", " \u200balpha\u2060 "} {
		once := normalize(in)
		if twice := normalize(once); twice != once {
			t.Fatalf("normalize(normalize(%q)) = %q, want %q", in, twice, once)
		}
	}
}
