package main

import (
	"bytes"
	"context"
	"encoding/base32"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/posture-sec/guage/internal/report"
	"github.com/posture-sec/guage/internal/sep1"
)

const (
	testNetwork     = "testnet"
	accountOne      = "GBK4NFJ7SVMUNPBIYBC4WNMCTKI6Z66MYYWZQSSLQNOSUSTMKVUKE7M3"
	accountMissing  = "GDSX2WUFUT7KCMTUNG3IUQWIUQSC4XNKQ5NTGEZRKLTMLCSJTCUVBEVG"
	testPassphrase  = "Test SDF Network ; September 2015"
	mainnetPassphr  = "Public Global Stellar Network ; September 2015"
	fixtureRoot     = "../../testdata/horizon/root-testnet.json"
	fixtureAccount  = "../../testdata/horizon/1-default.json"
	fixtureClawback = "../../testdata/horizon/8-clawback-undeclared.json"
	fixtureNotFound = "../../testdata/horizon/10-not-found.json"
)

type endpoint struct {
	root          []byte
	balance       []byte
	accountStatus int
	always500     bool
	oversize      bool
}

// startEndpoint serves a Horizon root and one account from the committed
// fixtures, so the CLI is exercised end to end without the real network.
func startEndpoint(t *testing.T, e endpoint) *httptest.Server {
	t.Helper()
	if e.root == nil {
		e.root = readFixture(t, fixtureRoot)
	}
	if e.balance == nil && !e.oversize {
		e.balance = readFixture(t, fixtureAccount)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if e.always500 {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"title":"internal"}`))
			return
		}
		if r.URL.Path == "/" {
			if e.oversize {
				w.Header().Set("Content-Type", "application/hal+json; charset=utf-8")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(bytes.Repeat([]byte(" "), 1<<20+1))
				return
			}
			w.Header().Set("Content-Type", "application/hal+json; charset=utf-8")
			_, _ = w.Write(e.root)
			return
		}
		status := e.accountStatus
		if status == 0 {
			status = http.StatusOK
		}
		w.Header().Set("Content-Type", "application/hal+json; charset=utf-8")
		w.WriteHeader(status)
		if e.balance != nil {
			_, _ = w.Write(e.balance)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	body, err := os.ReadFile(name)
	if err != nil {
		t.Fatalf("reading fixture %s: %v", name, err)
	}
	return body
}

func execCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	return execCLIWith(t, offlineDeps(nil), args...)
}

func execCLIWith(t *testing.T, d deps, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := runCLI(args, &stdout, &stderr, d)
	return code, stdout.String(), stderr.String()
}

// offlineIdentity is the stellar.toml fetcher the CLI tests use. It never touches
// a socket: internal/sep1 puts a real guarded client against a real HTTP stack,
// and these tests prove only that a run asks about the observed domain and prints
// what it was told. The default answer is an unreachable document, because "this
// test fetched nothing" is not a pass.
type offlineIdentity struct {
	results map[string]sep1.Result

	mu    sync.Mutex
	calls []string
}

func (o *offlineIdentity) Fetch(ctx context.Context, domain string) sep1.Result {
	o.mu.Lock()
	o.calls = append(o.calls, domain)
	o.mu.Unlock()
	if result, ok := o.results[domain]; ok {
		return result
	}
	return sep1.Result{HomeDomain: domain, FailedAt: sep1.StepTransport, Detail: "the CLI test holds no document"}
}

func (o *offlineIdentity) fetched() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]string(nil), o.calls...)
}

func offlineDeps(identity *offlineIdentity) deps {
	if identity == nil {
		identity = &offlineIdentity{}
	}
	return deps{newIdentity: func() (sep1.Fetcher, error) { return identity, nil }}
}

func TestDispatch(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name       string
		args       []string
		wantCode   int
		wantStdout string
		wantStderr string
	}{
		{name: "no arguments", wantCode: 2, wantStderr: "usage: stellar-gauge"},
		{name: "unknown command", args: []string{"bogus"}, wantCode: 2, wantStderr: `unknown command "bogus"`},
		{name: "version", args: []string{"version"}, wantCode: 0, wantStdout: "stellar-gauge " + version},
		{name: "help", args: []string{"help"}, wantCode: 0, wantStdout: "usage: stellar-gauge"},
		{name: "check help", args: []string{"check", "-h"}, wantCode: 0},
		{name: "audit help", args: []string{"audit", "-h"}, wantCode: 0},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			code, stdout, stderr := execCLI(t, tc.args...)
			if code != tc.wantCode {
				t.Fatalf("exit code = %d, want %d (stderr %q)", code, tc.wantCode, stderr)
			}
			if !strings.Contains(stdout, tc.wantStdout) {
				t.Errorf("stdout %q does not contain %q", stdout, tc.wantStdout)
			}
			if !strings.Contains(stderr, tc.wantStderr) {
				t.Errorf("stderr %q does not contain %q", stderr, tc.wantStderr)
			}
		})
	}
	t.Run("parseFailOn boundary", testParseFailOnBoundary)
	t.Run("parseConcurrency boundary", testParseConcurrencyBoundary)
	t.Run("validFormat boundary", testValidFormatBoundary)
	t.Run("reportError boundary", testReportErrorBoundary)
	t.Run("auditCommand boundary", testAuditCommandBoundary)
	t.Run("auditCommand representative", testAuditCommandRepresentative)
	t.Run("checkCommand boundary", testCheckCommandBoundary)
	t.Run("checkCommand representative", testCheckCommandRepresentative)
	t.Run("validateAccountArgs boundary", testValidateAccountArgsBoundary)
	t.Run("validateAccountArgs representative", testValidateAccountArgsRepresentative)
	t.Run("diffCommand boundary", testDiffCommandBoundary)
	t.Run("diffCommand representative", testDiffCommandRepresentative)
}

func TestCheckRejectsBadArguments(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		args    []string
		wantMsg string
	}{
		{
			name:    "no network",
			args:    []string{"check", "--endpoint", "https://example.invalid", accountOne},
			wantMsg: "--network is required",
		},
		{
			name:    "no endpoint",
			args:    []string{"check", "--network", testNetwork, accountOne},
			wantMsg: "--endpoint is required",
		},
		{
			// Two to five endpoints are a comparison since task 5.1; a sixth is
			// refused before any of them is dialled.
			name: "six endpoints",
			args: []string{"check", "--network", testNetwork,
				"--endpoint", "https://a.invalid", "--endpoint", "https://b.invalid",
				"--endpoint", "https://c.invalid", "--endpoint", "https://d.invalid",
				"--endpoint", "https://e.invalid", "--endpoint", "https://f.invalid", accountOne},
			wantMsg: "at most 5 endpoints",
		},
		{
			name:    "an endpoint passed twice",
			args:    []string{"check", "--network", testNetwork, "--endpoint", "https://a.invalid", "--endpoint", "https://a.invalid", accountOne},
			wantMsg: "listed twice",
		},
		{
			name:    "no accounts",
			args:    []string{"check", "--network", testNetwork, "--endpoint", "https://example.invalid"},
			wantMsg: "at least one G account address is required",
		},
		{
			name:    "bad fail-on",
			args:    []string{"check", "--network", testNetwork, "--endpoint", "https://example.invalid", "--fail-on", "critical", accountOne},
			wantMsg: "--fail-on must be high, warn or info",
		},
		{
			name:    "bad format",
			args:    []string{"check", "--network", testNetwork, "--endpoint", "https://example.invalid", "--format", "yaml", accountOne},
			wantMsg: "--format must be text, json or markdown",
		},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			code, _, stderr := execCLI(t, tc.args...)
			if code != 2 {
				t.Fatalf("exit code = %d, want 2 (stderr %q)", code, stderr)
			}
			if !strings.Contains(stderr, tc.wantMsg) {
				t.Errorf("stderr %q does not contain %q", stderr, tc.wantMsg)
			}
		})
	}
}

func TestCheckRejectsNonAccountValuesWithoutEchoingThem(t *testing.T) {
	t.Parallel()
	seed := testStrkey(secretSeedVersion, 32)
	muxed := testStrkey(muxedAccountVersion, 40)
	contractBytes := append([]byte{contractVersion << 3}, bytes.Repeat([]byte{0x7f}, 32)...)
	contract := checksummed(contractBytes)

	cases := []struct {
		name    string
		value   string
		wantMsg string
	}{
		{name: "secret seed", value: seed, wantMsg: "rotate that key"},
		{name: "muxed account", value: muxed, wantMsg: "muxed account addresses are not supported"},
		{name: "contract", value: contract, wantMsg: "contract addresses are not supported"},
		{name: "not a strkey", value: "not-an-account", wantMsg: "not a valid Stellar account address"},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			code, stdout, stderr := execCLI(t, "check", "--network", testNetwork, "--endpoint", "https://example.invalid", tc.value)
			if code != 2 {
				t.Fatalf("exit code = %d, want 2", code)
			}
			if !strings.Contains(stderr, tc.wantMsg) {
				t.Errorf("stderr %q does not contain %q", stderr, tc.wantMsg)
			}
			if strings.Contains(stderr, tc.value) || strings.Contains(stdout, tc.value) {
				t.Errorf("the rejected value %q reached the output", tc.value)
			}
		})
	}
}

// strkey version bytes, from SEP-23.
const (
	secretSeedVersion   = 18
	muxedAccountVersion = 12
	contractVersion     = 2
)

// testStrkey builds a valid strkey at test time so no seed-shaped literal is
// ever committed to the repository.
func testStrkey(version byte, size int) string {
	raw := make([]byte, 1, size+3)
	raw[0] = version << 3
	for i := 0; i < size; i++ {
		raw = append(raw, byte(i+1))
	}
	return checksummed(raw)
}

func checksummed(raw []byte) string {
	var crc uint16
	for _, b := range raw {
		crc ^= uint16(b) << 8
		for i := 0; i < 8; i++ {
			if crc&0x8000 != 0 {
				crc = crc<<1 ^ 0x1021
			} else {
				crc <<= 1
			}
		}
	}
	raw = append(raw, byte(crc), byte(crc>>8))
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)
}

func TestCheckAuditsAnAccount(t *testing.T) {
	t.Parallel()
	srv := startEndpoint(t, endpoint{})
	code, stdout, stderr := execCLI(t, "check",
		"--network", testNetwork,
		"--endpoint", srv.URL,
		accountOne,
	)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr %q)", code, stderr)
	}
	for _, want := range []string{
		"Gauge " + version,
		"network: " + testPassphrase,
		"ledger: 5466897",
		"account " + accountOne,
		"exit code: 0",
		"limits: Gauge reads public ledger state only",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout does not contain %q:\n%s", want, stdout)
		}
	}
}

func TestCheckWritesJSON(t *testing.T) {
	t.Parallel()
	srv := startEndpoint(t, endpoint{})
	code, stdout, stderr := execCLI(t, "check",
		"--network", testNetwork,
		"--endpoint", srv.URL,
		"--format", "json",
		accountOne,
	)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr %q)", code, stderr)
	}
	var payload struct {
		ToolVersion string `json:"tool_version"`
		Network     string `json:"network"`
		Ledger      int64  `json:"ledger"`
		ExitCode    int    `json:"exit_code"`
		Accounts    []struct {
			Snapshot struct {
				ID string `json:"id"`
			} `json:"snapshot"`
		} `json:"accounts"`
	}
	if err := json.Unmarshal([]byte(stdout), &payload); err != nil {
		t.Fatalf("stdout is not JSON: %v\n%s", err, stdout)
	}
	if payload.ToolVersion != version || payload.Network != testPassphrase || payload.ExitCode != 0 {
		t.Errorf("unexpected JSON header: %+v", payload)
	}
	if len(payload.Accounts) != 1 || payload.Accounts[0].Snapshot.ID != accountOne {
		t.Errorf("unexpected JSON accounts: %+v", payload.Accounts)
	}
}

func TestCheckFailsClosed(t *testing.T) {
	t.Parallel()
	down := startEndpoint(t, endpoint{})
	down.Close()

	cases := []struct {
		name     string
		server   endpoint
		serves   bool
		endpoint string
		network  string
		accounts []string
		wantCode int
	}{
		{name: "endpoint refused", endpoint: down.URL, network: testNetwork, accounts: []string{accountOne}, wantCode: 3},
		{name: "server error", server: endpoint{always500: true}, serves: true, network: testNetwork, accounts: []string{accountOne}, wantCode: 3},
		{name: "oversize response", server: endpoint{oversize: true}, serves: true, network: testNetwork, accounts: []string{accountOne}, wantCode: 3},
		{name: "malformed root", server: endpoint{root: []byte(`{"network_passphrase":`)}, serves: true, network: testNetwork, accounts: []string{accountOne}, wantCode: 3},
		{name: "malformed account", server: endpoint{balance: []byte(`{"id":`)}, serves: true, network: testNetwork, accounts: []string{accountOne}, wantCode: 3},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			endpointURL := tc.endpoint
			if tc.serves {
				endpointURL = startEndpoint(t, tc.server).URL
			}
			args := append([]string{"check", "--network", tc.network, "--endpoint", endpointURL}, tc.accounts...)
			code, stdout, stderr := execCLI(t, args...)
			if code != tc.wantCode {
				t.Fatalf("exit code = %d, want %d (stderr %q)", code, tc.wantCode, stderr)
			}
			if stdout != "" {
				t.Errorf("a failed run wrote a report to stdout: %q", stdout)
			}
			if !strings.Contains(stderr, "stellar-gauge: ") {
				t.Errorf("stderr %q does not name the tool", stderr)
			}
		})
	}
}

func TestCheckReportsAMissingAccountAsAFinding(t *testing.T) {
	t.Parallel()
	srv := startEndpoint(t, endpoint{
		accountStatus: http.StatusNotFound,
		balance:       readFixture(t, fixtureNotFound),
	})
	code, stdout, stderr := execCLI(t, "check",
		"--network", testNetwork,
		"--endpoint", srv.URL,
		accountMissing,
	)
	if code != 1 {
		t.Fatalf("exit code = %d, want 1 (stderr %q)", code, stderr)
	}
	if stderr != "" {
		t.Errorf("a reported finding wrote to stderr: %q", stderr)
	}
	for _, want := range []string{
		"account " + accountMissing,
		"not found on this endpoint (never created, or merged)",
		"[high] acct-missing",
		"exit code: 1",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout does not contain %q:\n%s", want, stdout)
		}
	}
}

func TestCheckWritesAMissingAccountAsJSON(t *testing.T) {
	t.Parallel()
	srv := startEndpoint(t, endpoint{
		accountStatus: http.StatusNotFound,
		balance:       readFixture(t, fixtureNotFound),
	})
	code, stdout, stderr := execCLI(t, "check",
		"--network", testNetwork,
		"--endpoint", srv.URL,
		"--format", "json",
		accountMissing,
	)
	if code != 1 {
		t.Fatalf("exit code = %d, want 1 (stderr %q)", code, stderr)
	}
	var payload struct {
		ExitCode int `json:"exit_code"`
		Accounts []struct {
			Missing  bool `json:"missing"`
			Snapshot struct {
				ID string `json:"id"`
			} `json:"snapshot"`
			Findings []struct {
				RuleID string `json:"rule_id"`
			} `json:"findings"`
		} `json:"accounts"`
	}
	if err := json.Unmarshal([]byte(stdout), &payload); err != nil {
		t.Fatalf("stdout is not JSON: %v\n%s", err, stdout)
	}
	if payload.ExitCode != 1 || len(payload.Accounts) != 1 {
		t.Fatalf("unexpected JSON header: %+v", payload)
	}
	account := payload.Accounts[0]
	if !account.Missing || account.Snapshot.ID != accountMissing {
		t.Errorf("missing account marked wrong: %+v", account)
	}
	if len(account.Findings) != 1 || account.Findings[0].RuleID != "acct-missing" {
		t.Errorf("unexpected findings: %+v", account.Findings)
	}
}

func writePolicy(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "gauge.toml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("writing the policy: %v", err)
	}
	return path
}

func policyFor(endpointURL string) string {
	return policyForAccount(endpointURL, accountOne)
}

func policyForAccount(endpointURL, id string) string {
	return `version = 1
network = "testnet"
endpoints = ["` + endpointURL + `"]

[[account]]
id = "` + id + `"
name = "audited"
role = "other"
`
}

func TestAuditRunsFromAPolicyFile(t *testing.T) {
	t.Parallel()
	srv := startEndpoint(t, endpoint{})
	path := writePolicy(t, policyFor(srv.URL))
	code, stdout, stderr := execCLI(t, "audit", "--config", path)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr %q)", code, stderr)
	}
	if !strings.Contains(stdout, "account "+accountOne) {
		t.Errorf("stdout does not mention the audited account:\n%s", stdout)
	}
}

// PRD FR-06's Done-when, in the CLI: one account, one chain shape, two declared
// roles. The served fixture is Appendix B scenario 1, a default account whose
// single key reaches a high threshold of 0, which `other` reports at INFO and
// `treasury` at HIGH. The fingerprint is the same in both runs, because the
// finding is the same fact and only its weight moved.
func TestAuditRoleChangesSeverityNotFingerprint(t *testing.T) {
	t.Parallel()
	srv := startEndpoint(t, endpoint{})
	var fingerprints []string
	for _, tc := range []struct {
		role     string
		wantCode int
		wantSev  string
	}{
		{"other", 0, "info"},
		{"treasury", 1, "high"},
	} {
		body := strings.Replace(policyFor(srv.URL), `role = "other"`, `role = "`+tc.role+`"`, 1)
		code, stdout, stderr := execCLI(t, "audit", "--config", writePolicy(t, body), "--format", "json")
		if code != tc.wantCode {
			t.Fatalf("role %s: exit = %d, want %d (stderr %q)", tc.role, code, tc.wantCode, stderr)
		}
		var payload struct {
			Accounts []struct {
				Findings []struct {
					RuleID      string `json:"rule_id"`
					Severity    string `json:"severity"`
					Fingerprint string `json:"fingerprint"`
				} `json:"findings"`
			} `json:"accounts"`
		}
		if err := json.Unmarshal([]byte(stdout), &payload); err != nil {
			t.Fatalf("role %s: stdout is not JSON: %v\n%s", tc.role, err, stdout)
		}
		if len(payload.Accounts) != 1 || len(payload.Accounts[0].Findings) != 1 {
			t.Fatalf("role %s: want exactly one finding, got %+v", tc.role, payload.Accounts)
		}
		finding := payload.Accounts[0].Findings[0]
		if finding.RuleID != "sig-single-key-high" || finding.Severity != tc.wantSev {
			t.Errorf("role %s: finding = %s/%s, want sig-single-key-high/%s", tc.role, finding.RuleID, finding.Severity, tc.wantSev)
		}
		fingerprints = append(fingerprints, finding.Fingerprint)
	}
	if fingerprints[0] != fingerprints[1] {
		t.Errorf("a role moved the fingerprint, so an accepted risk would not stay recognized: %s vs %s", fingerprints[0], fingerprints[1])
	}
}

func TestAuditReportsUndeclaredClawback(t *testing.T) {
	t.Parallel()
	srv := startEndpoint(t, endpoint{balance: readFixture(t, fixtureClawback)})
	path := writePolicy(t, policyForAccount(srv.URL, accountMissing))
	code, stdout, stderr := execCLI(t, "audit", "--config", path, "--fail-on", "warn")
	if code != 1 {
		t.Fatalf("exit code = %d, want 1 (stderr %q)", code, stderr)
	}
	if !strings.Contains(stdout, "[warn] flag-undeclared-clawback") {
		t.Errorf("stdout does not carry the clawback warning:\n%s", stdout)
	}
}

func TestAuditReportsDeclaredFlagDrift(t *testing.T) {
	t.Parallel()
	srv := startEndpoint(t, endpoint{balance: readFixture(t, fixtureClawback)})
	body := policyForAccount(srv.URL, accountMissing) + "expected_flags = { auth_required = false, clawback = true }\n"
	path := writePolicy(t, body)
	code, stdout, stderr := execCLI(t, "audit", "--config", path, "--fail-on", "warn")
	if code != 1 {
		t.Fatalf("exit code = %d, want 1 (stderr %q)", code, stderr)
	}
	for _, want := range []string{
		"[warn] flag-drift",
		"auth_required declared false, observed true",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout does not contain %q:\n%s", want, stdout)
		}
	}
	if strings.Contains(stdout, "flag-undeclared-clawback") {
		t.Errorf("a declared clawback expectation still raised the undeclared warning:\n%s", stdout)
	}
}

func TestIdentityFindingsReachBothCommandsAndFormats(t *testing.T) {
	t.Parallel()
	// The clawback fixture is the only committed account that publishes a home
	// domain, so it carries the identity warning alongside the flag one.
	srv := startEndpoint(t, endpoint{balance: readFixture(t, fixtureClawback)})
	cases := []struct {
		name   string
		format string
		audit  bool
	}{
		{"check text", "text", false},
		{"check json", "json", false},
		{"audit text", "text", true},
		{"audit json", "json", true},
		{"check markdown", "markdown", false},
		{"audit markdown", "markdown", true},
	}
	for _, tt := range cases {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			fetches := &offlineIdentity{}
			var args []string
			if tt.audit {
				args = []string{"audit", "--config", writePolicy(t, policyForAccount(srv.URL, accountMissing)),
					"--format", tt.format, "--fail-on", "warn"}
			} else {
				args = []string{"check", "--network", testNetwork, "--endpoint", srv.URL,
					"--format", tt.format, "--fail-on", "warn", accountMissing}
			}
			code, stdout, stderr := execCLIWith(t, offlineDeps(fetches), args...)
			if code != 1 {
				t.Fatalf("exit code = %d, want 1 (stderr %q)", code, stderr)
			}
			if !strings.Contains(stdout, "id-toml-unreachable") {
				t.Errorf("stdout does not carry the identity warning:\n%s", stdout)
			}
			if !strings.Contains(stdout, "komunitin.org") {
				t.Errorf("stdout does not name the domain it could not read:\n%s", stdout)
			}
			if strings.Contains(stdout, "exit code: 0") {
				t.Errorf("stdout reports a pass despite the finding")
			}
			if got := fetches.fetched(); len(got) != 1 || got[0] != "komunitin.org" {
				t.Errorf("identity fetches = %v, want exactly the observed home domain", got)
			}
		})
	}
}

func TestIdentityStaysSilentWithoutAHomeDomain(t *testing.T) {
	t.Parallel()
	srv := startEndpoint(t, endpoint{})
	fetches := &offlineIdentity{}
	code, stdout, stderr := execCLIWith(t, offlineDeps(fetches),
		"check", "--network", testNetwork, "--endpoint", srv.URL, "--fail-on", "warn", accountOne)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr %q)\n%s", code, stderr, stdout)
	}
	if got := fetches.fetched(); len(got) != 0 {
		t.Fatalf("identity fetches = %v, want none for an account that publishes no home domain", got)
	}
}

func TestAuditFailsClosed(t *testing.T) {
	t.Parallel()
	srv := startEndpoint(t, endpoint{})
	seed := testStrkey(secretSeedVersion, 32)
	cases := []struct {
		name     string
		body     string
		wantCode int
		wantMsg  string
		never    string
	}{
		{
			name:     "unknown key",
			body:     policyFor(srv.URL) + "\nsurprise = true\n",
			wantCode: 2,
			wantMsg:  "does not define",
		},
		{
			name:     "three unknown keys in one run",
			body:     policyFor(srv.URL) + "\nzendpoints = []\nexpectedflags = {}\nowners = []\n",
			wantCode: 2,
			wantMsg:  "does not define (account.expectedflags, account.owners, account.zendpoints)",
		},
		{
			name:     "secret seed",
			body:     policyFor(srv.URL) + "\n[[accept]]\nrule = \"flag-drift\"\naccount = \"" + seed + "\"\nreason = \"x\"\n",
			wantCode: 2,
			wantMsg:  "seed",
			never:    seed,
		},
		{
			name:     "six endpoints",
			body:     strings.Replace(policyFor(srv.URL), "endpoints = [\"", "endpoints = [\"https://a.invalid\", \"https://b.invalid\", \"https://c.invalid\", \"https://d.invalid\", \"https://e.invalid\", \"", 1),
			wantCode: 2,
			wantMsg:  "at most 5 endpoints",
		},
		{
			name:     "an accepted disagreement",
			body:     policyFor(srv.URL) + "\n[[accept]]\nrule = \"src-disagreement\"\naccount = \"" + accountOne + "\"\nreason = \"lagging replica\"\n",
			wantCode: 2,
			wantMsg:  "may be accepted",
		},
		{
			name:     "no accounts",
			body:     "version = 1\nnetwork = \"testnet\"\nendpoints = [\"" + srv.URL + "\"]\n",
			wantCode: 2,
			wantMsg:  "no accounts",
		},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			path := writePolicy(t, tc.body)
			code, stdout, stderr := execCLI(t, "audit", "--config", path)
			if code != tc.wantCode {
				t.Fatalf("exit code = %d, want %d (stderr %q)", code, tc.wantCode, stderr)
			}
			if !strings.Contains(stderr, tc.wantMsg) {
				t.Errorf("stderr %q does not contain %q", stderr, tc.wantMsg)
			}
			if tc.never != "" && (strings.Contains(stderr, tc.never) || strings.Contains(stdout, tc.never)) {
				t.Errorf("the rejected value reached the output")
			}
		})
	}
}

func TestAuditRejectsAPositionalArgument(t *testing.T) {
	t.Parallel()
	code, _, stderr := execCLI(t, "audit", accountOne)
	if code != 2 || !strings.Contains(stderr, "no positional arguments") {
		t.Fatalf("exit code = %d, stderr %q", code, stderr)
	}
}

// TestMarkdownFormatIsAccepted replaces the test that pinned the refusal while
// task 5.3 was open: the flag now passes validation on both commands, so the run
// goes on to the next check (here, the missing policy file) instead of stopping
// at the format.
func TestMarkdownFormatIsAccepted(t *testing.T) {
	t.Parallel()
	missing := filepath.Join(t.TempDir(), "absent.toml")
	code, _, stderr := execCLI(t, "audit", "--config", missing, "--format", "markdown")
	if code != 2 || strings.Contains(stderr, "--format") || strings.Contains(stderr, "not implemented") {
		t.Fatalf("exit code = %d, stderr %q", code, stderr)
	}
}

// TestMarkdownReportKeepsTheExitCodeAndTheFooter drives the whole CLI to the
// markdown renderer and checks that the format changes the bytes and nothing
// else: the exit code still comes from the findings, and the page ends with the
// limits footer.
func TestMarkdownReportKeepsTheExitCodeAndTheFooter(t *testing.T) {
	t.Parallel()
	srv := startEndpoint(t, endpoint{balance: readFixture(t, fixtureClawback)})
	fetches := &offlineIdentity{}
	code, stdout, stderr := execCLIWith(t, offlineDeps(fetches),
		"check", "--network", testNetwork, "--endpoint", srv.URL,
		"--format", "markdown", "--fail-on", "warn", accountMissing)
	if code != 1 {
		t.Fatalf("exit code = %d, want 1 (stderr %q)", code, stderr)
	}
	if !strings.HasPrefix(stdout, "# Gauge posture report\n") {
		t.Errorf("stdout is not a markdown report:\n%s", stdout)
	}
	if !strings.Contains(stdout, "- exit code: 1\n") {
		t.Errorf("markdown report does not record exit code 1:\n%s", stdout)
	}
	if !strings.HasSuffix(stdout, report.Limits+"\n") {
		t.Errorf("markdown report does not end with the limits footer:\n%s", stdout)
	}
}

func TestAuditReportsAMissingConfig(t *testing.T) {
	t.Parallel()
	missing := filepath.Join(t.TempDir(), "absent.toml")
	code, _, stderr := execCLI(t, "audit", "--config", missing)
	if code != 2 {
		t.Fatalf("exit code = %d, want 2 (stderr %q)", code, stderr)
	}
}

func TestCheckPassphraseIsNotHardcodedToTheEndpoint(t *testing.T) {
	t.Parallel()
	// A mainnet root must not satisfy a testnet request. The account body is
	// malformed on purpose: if the run read it, the run would fail with exit 3
	// instead of reporting the mismatch.
	root := []byte(`{"network_passphrase":"` + mainnetPassphr + `","history_latest_ledger":1}`)
	srv := startEndpoint(t, endpoint{root: root, balance: []byte(`{"id":`)})
	code, stdout, stderr := execCLI(t, "check", "--network", testNetwork, "--endpoint", srv.URL, accountOne)
	if code != 1 {
		t.Fatalf("exit code = %d, want 1 (stderr %q)", code, stderr)
	}
	for _, want := range []string{
		"[high] acct-network-mismatch",
		"no state read: the endpoint is on a different network",
		"expected " + testPassphrase,
		"endpoint reports " + mainnetPassphr,
		"exit code: 1",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout does not contain %q:\n%s", want, stdout)
		}
	}
}

func TestFailOnInfo(t *testing.T) {
	t.Parallel()

	t.Run("check fails on info finding", func(t *testing.T) {
		t.Parallel()
		srv := startEndpoint(t, endpoint{})
		code, stdout, stderr := execCLI(t,
			"check", "--network", testNetwork, "--endpoint", srv.URL, "--fail-on", "info", accountOne)
		if code != 1 {
			t.Fatalf("exit code = %d, want 1 (stderr %q)", code, stderr)
		}
		if !strings.Contains(stdout, "[info] sig-single-key-high") || !strings.Contains(stdout, "exit code: 1") {
			t.Errorf("unexpected stdout:\n%s", stdout)
		}
	})

	t.Run("audit fails on info finding and passes when accepted", func(t *testing.T) {
		t.Parallel()
		srv := startEndpoint(t, endpoint{})
		cfg := policyForAccount(srv.URL, accountOne)
		path := writePolicy(t, cfg)
		code, stdout, stderr := execCLI(t, "audit", "--config", path, "--fail-on", "info")
		if code != 1 {
			t.Fatalf("exit code = %d, want 1 (stderr %q)", code, stderr)
		}
		if !strings.Contains(stdout, "[info] sig-single-key-high") {
			t.Errorf("unexpected stdout:\n%s", stdout)
		}

		acceptedCfg := cfg + "\n[[accept]]\nrule = \"sig-single-key-high\"\naccount = \"" + accountOne + "\"\nreason = \"single signer intended on test account\"\n"
		acceptedPath := writePolicy(t, acceptedCfg)
		code, stdout, stderr = execCLI(t, "audit", "--config", acceptedPath, "--fail-on", "info")
		if code != 0 {
			t.Fatalf("exit code = %d, want 0 (stderr %q)\n%s", code, stderr, stdout)
		}
	})

	t.Run("audit rejects invalid fail-on", func(t *testing.T) {
		t.Parallel()
		code, _, stderr := execCLI(t, "audit", "--fail-on", "critical")
		if code != 2 {
			t.Fatalf("exit code = %d, want 2 (stderr %q)", code, stderr)
		}
		if !strings.Contains(stderr, "--fail-on must be high, warn or info") {
			t.Errorf("stderr = %q, want fail-on usage error", stderr)
		}
	})
}
