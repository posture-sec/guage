package model_test

import (
	"testing"

	"github.com/posture-sec/guage/internal/model"
)

// Pins Severity.Valid at the edges of the defined range: one step outside it on
// either side is invalid, and every defined value is valid.
func testSeverityValidBoundary(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name     string
		severity model.Severity
		want     bool
	}{
		{"one below the first defined value", model.SevInfo - 1, false},
		{"one above the last defined value", model.SevHigh + 1, false},
		{"zero value is info", model.Severity(0), true},
		{"warn is a representative defined value", model.SevWarn, true},
		{"last defined value", model.SevHigh, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := tt.severity.Valid(); got != tt.want {
				t.Fatalf("Severity(%d).Valid() = %v, want %v", int(tt.severity), got, tt.want)
			}
		})
	}
}

// If a severity is ever added after SevHigh, Valid must grow with it. Walking
// from the first defined value until Valid turns false finds the end of the
// range, and that end must be where String stops naming values.
func testSeverityValidRangeEndsWhereStringStopsNaming(t *testing.T) {
	t.Parallel()
	for s := model.SevInfo; s < model.SevHigh+5; s++ {
		if got, named := s.Valid(), s.String() != "unknown"; got != named {
			t.Fatalf("Severity(%d): Valid() = %v but String() = %q", int(s), got, s.String())
		}
	}
}
