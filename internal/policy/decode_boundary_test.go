package policy

import (
	"errors"
	"strings"
	"testing"
)

// Load's boundary is an empty reader: there is nothing to decode, and a policy
// that declares nothing must be refused rather than read as an empty success.
// The size limit is the other edge, one byte either side of MaxConfigBytes.
func testLoadBoundary(t *testing.T) {
	t.Parallel()

	cfg, err := Load(strings.NewReader(""))
	if cfg != nil || err == nil {
		t.Fatalf("empty input: got config %v, error %v; want no config and an error", cfg != nil, err)
	}

	atLimit := strings.Repeat("#", MaxConfigBytes)
	if _, err := Load(strings.NewReader(atLimit)); errors.Is(err, ErrTooLarge) {
		t.Errorf("input of exactly MaxConfigBytes was refused as too large: %v", err)
	}
	cfg, err = Load(strings.NewReader(atLimit + "#"))
	if cfg != nil || !errors.Is(err, ErrTooLarge) {
		t.Errorf("input one byte over MaxConfigBytes: got config %v, error %v; want ErrTooLarge", cfg != nil, err)
	}
}

// A representative policy loads, and the same text with one key replaced by an
// unknown one does not.
func testLoadRepresentativeInput(t *testing.T) {
	t.Parallel()

	cfg, err := Load(strings.NewReader(validPolicy()))
	if err != nil || cfg == nil {
		t.Fatalf("valid policy: got config %v, error %v", cfg != nil, err)
	}
	if cfg.Network != "testnet" || len(cfg.Accounts) != 1 || cfg.Accounts[0].Name != "treasury" {
		t.Errorf("valid policy decoded to network %q with %d accounts", cfg.Network, len(cfg.Accounts))
	}

	cfg, err = Load(strings.NewReader(strings.Replace(validPolicy(), `name = "treasury"`, `nmae = "treasury"`, 1)))
	if cfg != nil || !errors.Is(err, ErrUnknownKey) {
		t.Errorf("misspelt key: got config %v, error %v; want ErrUnknownKey", cfg != nil, err)
	}
}
