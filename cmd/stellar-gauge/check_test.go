package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/posture-sec/guage/internal/model"
	"github.com/posture-sec/guage/internal/source"
)

// testCheckCommandBoundary pins the flag help boundary checkCommand answers
// before validating required flags. It returns a pass exit code and writes the
// check usage line to stderr with nothing on stdout.
func testCheckCommandBoundary(t *testing.T) {
	t.Parallel()
	var stdout, stderr bytes.Buffer
	code := checkCommand([]string{"-h"}, &stdout, &stderr, deps{})
	if code != int(model.ExitPass) {
		t.Fatalf("checkCommand(-h) = %d, want %d (stderr %q)", code, model.ExitPass, stderr.String())
	}
	if stdout.Len() != 0 {
		t.Errorf("checkCommand(-h) stdout = %q, want empty", stdout.String())
	}
	if !strings.Contains(stderr.String(), "usage: stellar-gauge check") {
		t.Errorf("checkCommand(-h) stderr = %q, want the check usage line", stderr.String())
	}
}

// testCheckCommandRepresentative pins a complete check run against the
// in-process source, so flag validation, orchestration and rendering stay wired
// together and a regression fails without a live endpoint.
func testCheckCommandRepresentative(t *testing.T) {
	t.Parallel()
	d := offlineDeps(nil)
	d.newSource = func(string) (source.Source, error) { return completedSource{}, nil }

	var stdout, stderr bytes.Buffer
	code := checkCommand([]string{
		"--network", testNetwork,
		"--endpoint", "https://horizon.example",
		accountOne,
	}, &stdout, &stderr, d)
	if code != int(model.ExitPass) {
		t.Fatalf("checkCommand(representative) = %d, want %d (stderr %q)", code, model.ExitPass, stderr.String())
	}
	for _, want := range []string{
		"Gauge " + version,
		"network: " + testPassphrase,
		"ledger: 1",
		"account " + accountOne,
		"exit code: 0",
	} {
		if !strings.Contains(stdout.String(), want) {
			t.Errorf("checkCommand stdout does not contain %q:\n%s", want, stdout.String())
		}
	}
	if stderr.Len() != 0 {
		t.Errorf("checkCommand stderr = %q, want empty", stderr.String())
	}
}

// testValidateAccountArgsBoundary pins the empty input boundary: no accounts is
// not an error at this layer, so the command's required-accounts check owns the
// refusal.
func testValidateAccountArgsBoundary(t *testing.T) {
	t.Parallel()
	if err := validateAccountArgs(nil); err != nil {
		t.Errorf("validateAccountArgs(nil) = %v, want nil", err)
	}
	if err := validateAccountArgs([]string{}); err != nil {
		t.Errorf("validateAccountArgs([]) = %v, want nil", err)
	}
}

// testValidateAccountArgsRepresentative pins a valid G address and every
// rejected shape, including that no error repeats the supplied value, which may
// be a secret seed.
func testValidateAccountArgsRepresentative(t *testing.T) {
	t.Parallel()
	if err := validateAccountArgs([]string{accountOne}); err != nil {
		t.Fatalf("validateAccountArgs(%s) = %v, want nil", accountOne, err)
	}
	if err := validateAccountArgs([]string{accountOne, accountMissing}); err != nil {
		t.Fatalf("validateAccountArgs(two accounts) = %v, want nil", err)
	}

	seed := testStrkey(secretSeedVersion, 32)
	muxed := testStrkey(muxedAccountVersion, 40)
	contractBytes := append([]byte{contractVersion << 3}, bytes.Repeat([]byte{0x7f}, 32)...)
	cases := []struct {
		name    string
		value   string
		wantMsg string
	}{
		{name: "secret seed", value: seed, wantMsg: "rotate that key"},
		{name: "muxed account", value: muxed, wantMsg: "muxed account addresses are not supported"},
		{name: "contract", value: checksummed(contractBytes), wantMsg: "contract addresses are not supported"},
		{name: "malformed", value: "not-an-account", wantMsg: "not a valid Stellar account address"},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := validateAccountArgs([]string{tc.value})
			if err == nil {
				t.Fatalf("validateAccountArgs(%s) = nil, want an error", tc.value)
			}
			if !strings.Contains(err.Error(), tc.wantMsg) {
				t.Errorf("validateAccountArgs(%s) = %q, want it to contain %q", tc.value, err, tc.wantMsg)
			}
			if strings.Contains(err.Error(), tc.value) {
				t.Errorf("validateAccountArgs error %q echoed the rejected value", err)
			}
		})
	}
}
