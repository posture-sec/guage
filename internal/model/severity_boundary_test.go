package model

import (
	"encoding/json"
	"strings"
	"testing"
)

// out is the first value above the defined range; below is the first one under it.
const (
	out   = Severity(3)
	below = Severity(-1)
)

func TestSeverityStringBoundary(t *testing.T) {
	t.Parallel()

	for _, s := range []Severity{below, out, Severity(99)} {
		// An undefined value reads "unknown", never "" and never a defined name.
		if got := s.String(); got != "unknown" {
			t.Errorf("Severity(%d).String() = %q, want %q", int(s), got, "unknown")
		}
	}
	for _, tt := range []struct {
		s    Severity
		want string
	}{
		{SevInfo, "info"},
		{SevWarn, "warn"},
		{SevHigh, "high"},
	} {
		if got := tt.s.String(); got != tt.want {
			t.Errorf("Severity(%d).String() = %q, want %q", int(tt.s), got, tt.want)
		}
	}
}

func TestSeverityMarshalJSONBoundary(t *testing.T) {
	t.Parallel()

	for _, s := range []Severity{below, out} {
		data, err := s.MarshalJSON()
		if err == nil {
			t.Fatalf("Severity(%d).MarshalJSON() = %s, want an error", int(s), data)
		}
		if data != nil {
			t.Errorf("Severity(%d).MarshalJSON() returned %s with an error", int(s), data)
		}
	}
	for _, tt := range []struct {
		s    Severity
		want string
	}{
		{SevInfo, `"info"`},
		{SevWarn, `"warn"`},
		{SevHigh, `"high"`},
	} {
		data, err := tt.s.MarshalJSON()
		if err != nil || string(data) != tt.want {
			t.Errorf("Severity(%d).MarshalJSON() = %s, %v; want %s", int(tt.s), data, err, tt.want)
		}
	}
}

func TestSeverityRankBoundary(t *testing.T) {
	t.Parallel()

	// The zero value is the lowest defined severity, so it ranks 0; an
	// undefined value ranks -1, below every defined one.
	var zero Severity
	if got := zero.rank(); got != 0 {
		t.Errorf("zero Severity rank = %d, want 0", got)
	}
	for _, s := range []Severity{below, out, Severity(99)} {
		if got := s.rank(); got != -1 {
			t.Errorf("Severity(%d).rank() = %d, want -1", int(s), got)
		}
	}
	for _, tt := range []struct {
		s    Severity
		want int
	}{
		{SevInfo, 0},
		{SevWarn, 1},
		{SevHigh, 2},
	} {
		if got := tt.s.rank(); got != tt.want {
			t.Errorf("Severity(%d).rank() = %d, want %d", int(tt.s), got, tt.want)
		}
	}
}

func TestSeverityUnmarshalJSONBoundary(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name  string
		input string
		want  string // substring of the error; empty means the call must succeed
	}{
		{"empty input", ``, "unexpected end of JSON input"},
		{"empty name", `""`, `unknown severity ""`},
		{"null", `null`, `unknown severity ""`},
		{"number", `2`, "cannot unmarshal number"},
		{"upper case", `"HIGH"`, `unknown severity "HIGH"`},
		{"padded", `" warn"`, `unknown severity " warn"`},
		{"unknown name", `"unknown"`, `unknown severity "unknown"`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			s := SevHigh
			err := s.UnmarshalJSON([]byte(tt.input))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("UnmarshalJSON(%s) error = %v, want one containing %q", tt.input, err, tt.want)
			}
			if s != SevHigh {
				t.Errorf("a rejected input changed the value to %d", int(s))
			}
		})
	}

	for _, tt := range []struct {
		input string
		want  Severity
	}{
		{`"info"`, SevInfo},
		{`"warn"`, SevWarn},
		{`"high"`, SevHigh},
	} {
		s := Severity(-7)
		if err := s.UnmarshalJSON([]byte(tt.input)); err != nil || s != tt.want {
			t.Errorf("UnmarshalJSON(%s) = %d, %v; want %d", tt.input, int(s), err, int(tt.want))
		}
	}

	// A name written by MarshalJSON must read back as the same severity.
	for _, want := range []Severity{SevInfo, SevWarn, SevHigh} {
		data, err := json.Marshal(want)
		if err != nil {
			t.Fatal(err)
		}
		var got Severity
		if err := json.Unmarshal(data, &got); err != nil || got != want {
			t.Errorf("round trip of %d = %d, %v", int(want), int(got), err)
		}
	}
}
