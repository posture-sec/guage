package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/posture-sec/guage/internal/model"
	"github.com/posture-sec/guage/internal/source"
)

// testAuditCommandBoundary pins the flag help boundary auditCommand answers
// before any policy or network work. The command returns a pass exit code and
// writes the audit usage line to stderr with nothing on stdout.
func testAuditCommandBoundary(t *testing.T) {
	t.Parallel()
	var stdout, stderr bytes.Buffer
	code := auditCommand([]string{"-h"}, &stdout, &stderr, deps{})
	if code != int(model.ExitPass) {
		t.Fatalf("auditCommand(-h) = %d, want %d (stderr %q)", code, model.ExitPass, stderr.String())
	}
	if stdout.Len() != 0 {
		t.Errorf("auditCommand(-h) stdout = %q, want empty", stdout.String())
	}
	if !strings.Contains(stderr.String(), "usage: stellar-gauge audit") {
		t.Errorf("auditCommand(-h) stderr = %q, want the audit usage line", stderr.String())
	}
}

// testAuditCommandRepresentative pins a policy-backed audit against the
// in-process source, so a regression in flag handling, policy loading or report
// rendering fails here without a real endpoint.
func testAuditCommandRepresentative(t *testing.T) {
	t.Parallel()
	path := writePolicy(t, policyFor("https://horizon.example"))
	d := offlineDeps(nil)
	d.newSource = func(string) (source.Source, error) { return completedSource{}, nil }

	var stdout, stderr bytes.Buffer
	code := auditCommand([]string{"--config", path}, &stdout, &stderr, d)
	if code != int(model.ExitPass) {
		t.Fatalf("auditCommand(--config) = %d, want %d (stderr %q)", code, model.ExitPass, stderr.String())
	}
	for _, want := range []string{
		"Gauge " + version,
		"network: " + testPassphrase,
		"ledger: 1",
		"account " + accountOne,
		"exit code: 0",
	} {
		if !strings.Contains(stdout.String(), want) {
			t.Errorf("auditCommand stdout does not contain %q:\n%s", want, stdout.String())
		}
	}
	if stderr.Len() != 0 {
		t.Errorf("auditCommand stderr = %q, want empty", stderr.String())
	}
}
