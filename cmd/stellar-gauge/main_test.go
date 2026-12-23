package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/posture-sec/guage/internal/model"
	"github.com/posture-sec/guage/internal/run"
)

func testParseFailOnBoundary(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		value  string
		want   model.Severity
		wantOK bool
	}{
		{name: "unknown falls back to info and fails", value: "bogus", want: model.SevInfo, wantOK: false},
		{name: "empty is unknown", value: "", want: model.SevInfo, wantOK: false},
		{name: "case sensitive", value: "HIGH", want: model.SevInfo, wantOK: false},
		{name: "high", value: "high", want: model.SevHigh, wantOK: true},
		{name: "warn", value: "warn", want: model.SevWarn, wantOK: true},
		{name: "info", value: "info", want: model.SevInfo, wantOK: true},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, ok := parseFailOn(tc.value)
			if got != tc.want || ok != tc.wantOK {
				t.Fatalf("parseFailOn(%q) = (%q, %v), want (%q, %v)", tc.value, got, ok, tc.want, tc.wantOK)
			}
		})
	}
}

func testParseConcurrencyBoundary(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		value  string
		want   int
		wantOK bool
	}{
		{name: "zero is out of range", value: "0", want: 0, wantOK: false},
		{name: "negative is out of range", value: "-1", want: 0, wantOK: false},
		{name: "above cap", value: "33", want: 0, wantOK: false},
		{name: "not a number", value: "abc", want: 0, wantOK: false},
		{name: "empty", value: "", want: 0, wantOK: false},
		{name: "minimum", value: "1", want: 1, wantOK: true},
		{name: "representative", value: "8", want: 8, wantOK: true},
		{name: "maximum", value: "32", want: 32, wantOK: true},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, ok := parseConcurrency(tc.value)
			if got != tc.want || ok != tc.wantOK {
				t.Fatalf("parseConcurrency(%q) = (%d, %v), want (%d, %v)", tc.value, got, ok, tc.want, tc.wantOK)
			}
		})
	}
}

func testValidFormatBoundary(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name  string
		value string
		want  bool
	}{
		{name: "empty", value: "", want: false},
		{name: "wrong case", value: "JSON", want: false},
		{name: "unknown", value: "yaml", want: false},
		{name: "padded", value: " text", want: false},
		{name: "text", value: "text", want: true},
		{name: "json", value: "json", want: true},
		{name: "markdown", value: "markdown", want: true},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := validFormat(tc.value); got != tc.want {
				t.Fatalf("validFormat(%q) = %v, want %v", tc.value, got, tc.want)
			}
		})
	}
}

func testReportErrorBoundary(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name       string
		err        error
		wantCode   int
		wantOutput string
	}{
		{name: "nil error is a source failure", err: nil, wantCode: int(model.ExitSource), wantOutput: "stellar-gauge: <nil>\n"},
		{name: "usage error", err: fmt.Errorf("%w: no policy", run.ErrUsage), wantCode: int(model.ExitUsage), wantOutput: "stellar-gauge: " + run.ErrUsage.Error() + ": no policy\n"},
		{name: "wrapped usage error", err: fmt.Errorf("outer: %w: bad flag", run.ErrUsage), wantCode: int(model.ExitUsage), wantOutput: "stellar-gauge: outer: " + run.ErrUsage.Error() + ": bad flag\n"},
		{name: "other error is a source failure", err: errors.New("horizon unreachable"), wantCode: int(model.ExitSource), wantOutput: "stellar-gauge: horizon unreachable\n"},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var stderr bytes.Buffer
			got := reportError(&stderr, tc.err)
			if got != tc.wantCode {
				t.Fatalf("reportError(%v) = %d, want %d", tc.err, got, tc.wantCode)
			}
			if stderr.String() != tc.wantOutput {
				t.Fatalf("reportError(%v) wrote %q, want %q", tc.err, stderr.String(), tc.wantOutput)
			}
		})
	}
}

func testStringListStringBoundaryAndRepresentative(t *testing.T) {
	cases := []struct {
		name  string
		input stringList
		want  string
	}{
		{name: "empty", input: nil, want: ""},
		{name: "multiple values", input: stringList{"one", "two"}, want: "one,two"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.input.String(); got != tc.want {
				t.Fatalf("String() = %q, want %q", got, tc.want)
			}
		})
	}
}

func testStringListSetBoundaryAndRepresentative(t *testing.T) {
	cases := []struct {
		name  string
		input string
		want  string
	}{
		{name: "empty", input: "", want: ""},
		{name: "representative", input: "endpoint", want: "endpoint"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var got stringList
			if err := got.Set(tc.input); err != nil {
				t.Fatalf("Set(%q) error = %v, want nil", tc.input, err)
			}
			if len(got) != 1 || got[0] != tc.want {
				t.Fatalf("Set(%q) produced %#v, want [%q]", tc.input, got, tc.want)
			}
		})
	}
}

func testStringListLenBoundaryAndRepresentative(t *testing.T) {
	cases := []struct {
		name  string
		input stringList
		want  int
	}{
		{name: "empty", input: nil, want: 0},
		{name: "multiple values", input: stringList{"one", "two"}, want: 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.input.Len(); got != tc.want {
				t.Fatalf("Len() = %d, want %d", got, tc.want)
			}
		})
	}
}

func testNewFlagSetBoundaryAndRepresentative(t *testing.T) {
	var boundaryOutput bytes.Buffer
	if got := newFlagSet("", &boundaryOutput, ""); got == nil {
		t.Fatal("newFlagSet with empty inputs returned nil")
	}

	var stderr bytes.Buffer
	fs := newFlagSet("gauge", &stderr, "usage: gauge [options]")
	fs.String("config", "gauge.toml", "policy file")
	fs.Usage()
	if !strings.HasPrefix(stderr.String(), "usage: gauge [options]\n") {
		t.Fatalf("Usage() output = %q, want usage line first", stderr.String())
	}
	if !strings.Contains(stderr.String(), "-config") {
		t.Fatalf("Usage() output = %q, want registered flag", stderr.String())
	}
}

func TestRunCLIBoundary(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := runCLI(nil, &stdout, &stderr, deps{})
	if code != int(model.ExitUsage) {
		t.Fatalf("runCLI(nil) = %d, want %d", code, model.ExitUsage)
	}
	if stdout.Len() != 0 {
		t.Fatalf("runCLI(nil) wrote stdout %q, want empty", stdout.String())
	}
	if !strings.Contains(stderr.String(), "usage: stellar-gauge") {
		t.Fatalf("runCLI(nil) stderr = %q, want usage text", stderr.String())
	}
}

func TestRunCLIRepresentative(t *testing.T) {
	t.Run("stringList.String", testStringListStringBoundaryAndRepresentative)
	t.Run("stringList.Set", testStringListSetBoundaryAndRepresentative)
	t.Run("stringList.Len", testStringListLenBoundaryAndRepresentative)
	t.Run("newFlagSet", testNewFlagSetBoundaryAndRepresentative)

	cases := []struct {
		name       string
		args       []string
		wantCode   int
		wantStdout string
		wantStderr string
	}{
		{
			name:       "version",
			args:       []string{"version"},
			wantCode:   int(model.ExitPass),
			wantStdout: "stellar-gauge " + version + "\n",
		},
		{
			name:       "help",
			args:       []string{"help"},
			wantCode:   int(model.ExitPass),
			wantStdout: usageText,
		},
		{
			name:       "unknown command",
			args:       []string{"bogus"},
			wantCode:   int(model.ExitUsage),
			wantStderr: "stellar-gauge: unknown command \"bogus\"\n",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := runCLI(tc.args, &stdout, &stderr, deps{})
			if code != tc.wantCode {
				t.Fatalf("runCLI(%v) = %d, want %d", tc.args, code, tc.wantCode)
			}
			if tc.wantStdout != "" && stdout.String() != tc.wantStdout {
				t.Fatalf("runCLI(%v) stdout = %q, want %q", tc.args, stdout.String(), tc.wantStdout)
			}
			if tc.wantStdout == "" && stdout.Len() != 0 {
				t.Fatalf("runCLI(%v) stdout = %q, want empty", tc.args, stdout.String())
			}
			if tc.wantStderr != "" && !strings.Contains(stderr.String(), tc.wantStderr) {
				t.Fatalf("runCLI(%v) stderr = %q, want it to contain %q", tc.args, stderr.String(), tc.wantStderr)
			}
			if tc.wantStderr == "" && stderr.Len() != 0 {
				t.Fatalf("runCLI(%v) stderr = %q, want empty", tc.args, stderr.String())
			}
		})
	}
}

const usageText = `usage: stellar-gauge <command> [options]

commands:
  check     audit accounts named on the command line, with no policy file
  audit     audit the accounts declared in a policy file
  snapshot  record current account state to a baseline file
  diff      compare current account state against a saved baseline
  version   print the version

run "stellar-gauge check -h", "stellar-gauge audit -h", "stellar-gauge snapshot -h" or "stellar-gauge diff -h" for the options.
`

type failWriteWriter struct{}

func (failWriteWriter) Write([]byte) (int, error) {
	return 0, errors.New("write failed")
}

func TestUsageBoundary(t *testing.T) {
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("usage with a failing writer panicked: %v", r)
		}
	}()
	usage(failWriteWriter{})
}

func TestUsageRepresentative(t *testing.T) {
	var buf bytes.Buffer
	usage(&buf)
	if buf.String() != usageText {
		t.Fatalf("usage() = %q, want %q", buf.String(), usageText)
	}
}

func TestRenderBoundaryAndRepresentative(t *testing.T) {
	t.Parallel()

	t.Run("passing report", func(t *testing.T) {
		t.Parallel()
		var stdout, stderr bytes.Buffer
		result := model.Report{ToolVersion: version, ExitCode: model.ExitPass}
		if got := render(&stdout, &stderr, result, "text"); got != int(model.ExitPass) {
			t.Fatalf("render(empty report) = %d, want %d", got, model.ExitPass)
		}
		if !strings.Contains(stdout.String(), "exit code: 0") {
			t.Errorf("render output = %q, want exit code 0", stdout.String())
		}
		if stderr.Len() != 0 {
			t.Errorf("render stderr = %q, want empty", stderr.String())
		}
	})

	t.Run("finding report", func(t *testing.T) {
		t.Parallel()
		var stdout, stderr bytes.Buffer
		finding := model.NewFinding("acct-missing", model.SevHigh, accountMissing, "account missing", "")
		result := model.Report{
			ToolVersion: version,
			Accounts: []model.AccountReport{{
				Snapshot: model.AccountSnapshot{ID: accountMissing},
				Findings: []model.Finding{finding},
			}},
			ExitCode: model.ExitFindings,
		}
		if got := render(&stdout, &stderr, result, "json"); got != int(model.ExitFindings) {
			t.Fatalf("render(finding report) = %d, want %d", got, model.ExitFindings)
		}
		if !strings.Contains(stdout.String(), `"exit_code": 1`) ||
			!strings.Contains(stdout.String(), `"rule_id": "acct-missing"`) {
			t.Errorf("render JSON = %q, want finding and exit code 1", stdout.String())
		}
		if stderr.Len() != 0 {
			t.Errorf("render stderr = %q, want empty", stderr.String())
		}
	})
}

func TestUsageErrorBoundaryAndRepresentative(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name       string
		message    string
		wantOutput string
	}{
		{name: "empty message", wantOutput: "stellar-gauge: \n"},
		{name: "representative message", message: "--network is required", wantOutput: "stellar-gauge: --network is required\n"},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var stderr bytes.Buffer
			if got := usageError(&stderr, tc.message); got != int(model.ExitUsage) {
				t.Fatalf("usageError(%q) = %d, want %d", tc.message, got, model.ExitUsage)
			}
			if stderr.String() != tc.wantOutput {
				t.Errorf("usageError(%q) wrote %q, want %q", tc.message, stderr.String(), tc.wantOutput)
			}
		})
	}
}

func TestMainBoundaryAndRepresentative(t *testing.T) {
	if os.Getenv("GAUGE_TEST_MAIN_HELPER") == "1" {
		os.Args = []string{"stellar-gauge"}
		if arg := os.Getenv("GAUGE_TEST_MAIN_ARG"); arg != "" {
			os.Args = append(os.Args, arg)
		}
		main()
		return
	}

	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("locating test binary: %v", err)
	}
	cases := []struct {
		name       string
		arg        string
		wantCode   int
		wantStdout string
		wantStderr string
	}{
		{name: "boundary/no arguments", arg: "", wantCode: int(model.ExitUsage), wantStderr: "usage: stellar-gauge"},
		{name: "representative/version", arg: "version", wantCode: int(model.ExitPass), wantStdout: "stellar-gauge " + version + "\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command(exe, "-test.run=^TestMainBoundaryAndRepresentative$")
			cmd.Env = append(os.Environ(), "GAUGE_TEST_MAIN_HELPER=1", "GAUGE_TEST_MAIN_ARG="+tc.arg)
			var stdout, stderr bytes.Buffer
			cmd.Stdout = &stdout
			cmd.Stderr = &stderr
			err := cmd.Run()
			code := 0
			if exc, ok := err.(*exec.ExitError); ok {
				code = exc.ExitCode()
			} else if err != nil {
				t.Fatalf("running main helper: %v", err)
			}
			if code != tc.wantCode {
				t.Fatalf("main exit = %d, want %d (stdout %q, stderr %q)", code, tc.wantCode, stdout.String(), stderr.String())
			}
			if strings.Contains(stdout.String()+stderr.String(), "panic:") {
				t.Fatalf("main panicked: stdout %q, stderr %q", stdout.String(), stderr.String())
			}
			if tc.wantStdout != "" && stdout.String() != tc.wantStdout {
				t.Fatalf("main stdout = %q, want %q", stdout.String(), tc.wantStdout)
			}
			if tc.wantStdout == "" && stdout.Len() != 0 {
				t.Fatalf("main stdout = %q, want empty", stdout.String())
			}
			if tc.wantStderr != "" && !strings.Contains(stderr.String(), tc.wantStderr) {
				t.Fatalf("main stderr = %q, want it to contain %q", stderr.String(), tc.wantStderr)
			}
		})
	}
}
