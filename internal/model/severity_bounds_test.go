package model_test

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"github.com/posture-sec/guage/internal/model"
)

func TestSeverityBounds(t *testing.T) {
	t.Parallel()

	t.Run("valid", func(t *testing.T) {
		t.Parallel()
		for _, tt := range []struct {
			severity model.Severity
			want     bool
		}{
			{model.SevInfo, true},
			{model.SevWarn, true},
			{model.SevHigh, true},
			{model.Severity(-1), false},
			{model.Severity(3), false},
			{model.Severity(9), false},
		} {
			if got := tt.severity.Valid(); got != tt.want {
				t.Errorf("Severity(%d).Valid() = %v, want %v", int(tt.severity), got, tt.want)
			}
		}
	})

	for _, invalid := range []model.Severity{-1, 3} {
		severity := invalid
		t.Run("marshal rejects "+strconv.Itoa(int(severity)), func(t *testing.T) {
			t.Parallel()
			data, err := json.Marshal(severity)
			if err == nil {
				t.Fatalf("Severity(%d) marshalled as %s", int(severity), data)
			}
			if !strings.Contains(err.Error(), strconv.Itoa(int(severity))) {
				t.Fatalf("marshal error %q does not name %d", err, int(severity))
			}
			if strings.Contains(err.Error(), "unknown") {
				t.Fatalf("marshal error %q used the document name", err)
			}
			if len(data) != 0 {
				t.Fatalf("marshal returned document %s with an error", data)
			}
		})
	}

	t.Run("marshal boundary", func(t *testing.T) {
		t.Parallel()
		for _, s := range []model.Severity{-1, 3} {
			if data, err := s.MarshalJSON(); err == nil || data != nil {
				t.Errorf("Severity(%d).MarshalJSON() = %s, %v; want an error and no bytes", int(s), data, err)
			}
		}
		for _, tt := range []struct {
			s    model.Severity
			want string
		}{{model.SevInfo, `"info"`}, {model.SevWarn, `"warn"`}, {model.SevHigh, `"high"`}} {
			if data, err := tt.s.MarshalJSON(); err != nil || string(data) != tt.want {
				t.Errorf("Severity(%d).MarshalJSON() = %s, %v; want %s", int(tt.s), data, err, tt.want)
			}
		}
	})

	t.Run("rank boundary", func(t *testing.T) {
		t.Parallel()
		// The zero value is the lowest defined severity, so it ranks 0; an
		// undefined value ranks -1, below every defined one.
		var zero model.Severity
		if got := zero.Rank(); got != 0 {
			t.Errorf("zero Severity rank = %d, want 0", got)
		}
		for _, s := range []model.Severity{-1, 3, 99} {
			if got := s.Rank(); got != -1 {
				t.Errorf("Severity(%d).Rank() = %d, want -1", int(s), got)
			}
		}
		for _, tt := range []struct {
			s    model.Severity
			want int
		}{{model.SevInfo, 0}, {model.SevWarn, 1}, {model.SevHigh, 2}} {
			if got := tt.s.Rank(); got != tt.want {
				t.Errorf("Severity(%d).Rank() = %d, want %d", int(tt.s), got, tt.want)
			}
		}
	})

	t.Run("unmarshal boundary", func(t *testing.T) {
		t.Parallel()
		for _, tt := range []struct{ name, input, want string }{
			{"empty input", ``, "unexpected end of JSON input"},
			{"empty name", `""`, `unknown severity ""`},
			{"null", `null`, `unknown severity ""`},
			{"number", `2`, "cannot unmarshal number"},
			{"upper case", `"HIGH"`, `unknown severity "HIGH"`},
			{"padded", `" warn"`, `unknown severity " warn"`},
			{"document name", `"unknown"`, `unknown severity "unknown"`},
		} {
			s := model.SevHigh
			err := s.UnmarshalJSON([]byte(tt.input))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("%s: UnmarshalJSON(%s) error = %v, want one containing %q", tt.name, tt.input, err, tt.want)
			}
			if s != model.SevHigh {
				t.Errorf("%s: a rejected input changed the value to %d", tt.name, int(s))
			}
		}
		for _, tt := range []struct {
			input string
			want  model.Severity
		}{{`"info"`, model.SevInfo}, {`"warn"`, model.SevWarn}, {`"high"`, model.SevHigh}} {
			s := model.Severity(-7)
			if err := s.UnmarshalJSON([]byte(tt.input)); err != nil || s != tt.want {
				t.Errorf("UnmarshalJSON(%s) = %d, %v; want %d", tt.input, int(s), err, int(tt.want))
			}
		}
		for _, want := range []model.Severity{model.SevInfo, model.SevWarn, model.SevHigh} {
			data, err := json.Marshal(want)
			if err != nil {
				t.Fatal(err)
			}
			var got model.Severity
			if err := json.Unmarshal(data, &got); err != nil || got != want {
				t.Errorf("round trip of %d = %d, %v", int(want), int(got), err)
			}
		}
	})

	t.Run("finding marshals only a valid severity", func(t *testing.T) {
		t.Parallel()
		if _, err := json.Marshal(model.Finding{RuleID: "test", Severity: model.Severity(3)}); err == nil {
			t.Fatal("a finding with Severity(3) marshalled")
		}
		if _, err := json.Marshal(model.Finding{RuleID: "test", Severity: model.SevHigh}); err != nil {
			t.Fatalf("a finding with a valid severity failed: %v", err)
		}
	})

	t.Run("invalid sorts below every valid severity", func(t *testing.T) {
		t.Parallel()
		findings := []model.Finding{
			model.NewFinding("above-high", model.Severity(3), "acct", "m", "e"),
			model.NewFinding("below-info", model.Severity(-1), "acct", "m", "e"),
			model.NewFinding("info", model.SevInfo, "acct", "m", "e"),
			model.NewFinding("warn", model.SevWarn, "acct", "m", "e"),
			model.NewFinding("high", model.SevHigh, "acct", "m", "e"),
		}
		model.SortFindings(findings)
		want := []string{"high", "warn", "info", "above-high", "below-info"}
		for i, ruleID := range want {
			if findings[i].RuleID != ruleID {
				t.Fatalf("position %d = %s, want %s", i, findings[i].RuleID, ruleID)
			}
		}
	})
	t.Run("TestSeverityValidBoundary", testSeverityValidBoundary)
	t.Run("TestSeverityValidRangeEndsWhereStringStopsNaming", testSeverityValidRangeEndsWhereStringStopsNaming)
}
