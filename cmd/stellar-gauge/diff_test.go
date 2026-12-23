package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/posture-sec/guage/internal/model"
	"github.com/posture-sec/guage/internal/source"
)

// testDiffCommandBoundary pins the flag help boundary diffCommand answers
// before it requires --baseline. It returns a pass exit code and writes the
// diff usage line to stderr with nothing on stdout.
func testDiffCommandBoundary(t *testing.T) {
	t.Parallel()
	var stdout, stderr bytes.Buffer
	code := diffCommand([]string{"-h"}, &stdout, &stderr, deps{})
	if code != int(model.ExitPass) {
		t.Fatalf("diffCommand(-h) = %d, want %d (stderr %q)", code, model.ExitPass, stderr.String())
	}
	if stdout.Len() != 0 {
		t.Errorf("diffCommand(-h) stdout = %q, want empty", stdout.String())
	}
	if !strings.Contains(stderr.String(), "usage: stellar-gauge diff") {
		t.Errorf("diffCommand(-h) stderr = %q, want the diff usage line", stderr.String())
	}
}

// testDiffCommandRepresentative pins a policy-backed diff against a matching
// baseline read through the command itself, including the saved JSON decode and
// the no-drift output.
func testDiffCommandRepresentative(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	configPath := writePolicy(t, policyFor("https://horizon.example"))
	baseline := model.Baseline{
		Version:     1,
		Banner:      model.BaselineBanner,
		ToolVersion: version,
		Network:     testPassphrase,
		Ledger:      1,
		Accounts: []model.AccountSnapshot{
			{
				ID:       accountOne,
				Network:  testPassphrase,
				Ledger:   1,
				Sequence: "1",
				Thresholds: model.Thresholds{
					Low: 2, Medium: 2, High: 2,
				},
				Signers: []model.Signer{
					{Key: accountOne, Type: model.SignerEd25519, Weight: 1},
					{Key: "GBQHXYDEJD6NEIUQ5NYDBVNTRCACJXMLO32JUQHBGO524NMVYOMIN5CP", Type: model.SignerEd25519, Weight: 1},
				},
			},
		},
	}
	data, err := json.MarshalIndent(baseline, "", "  ")
	if err != nil {
		t.Fatalf("marshalling baseline: %v", err)
	}
	baselinePath := filepath.Join(dir, "baseline.json")
	if err := os.WriteFile(baselinePath, data, 0o600); err != nil {
		t.Fatalf("writing baseline: %v", err)
	}

	d := offlineDeps(nil)
	d.newSource = func(string) (source.Source, error) { return completedSource{}, nil }

	var stdout, stderr bytes.Buffer
	code := diffCommand([]string{"--config", configPath, "--baseline", baselinePath}, &stdout, &stderr, d)
	if code != int(model.ExitPass) {
		t.Fatalf("diffCommand(representative) = %d, want %d (stderr %q)", code, model.ExitPass, stderr.String())
	}
	for _, want := range []string{
		"Gauge " + version + " (baseline diff)",
		"network: " + testPassphrase,
		"baseline ledger: 1 | current ledger: 1",
		"all accounts match baseline (no drift detected)",
	} {
		if !strings.Contains(stdout.String(), want) {
			t.Errorf("diffCommand stdout does not contain %q:\n%s", want, stdout.String())
		}
	}
	if stderr.Len() != 0 {
		t.Errorf("diffCommand stderr = %q, want empty", stderr.String())
	}
}
