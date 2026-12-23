package model

import (
	"errors"
	"testing"
)

// Pins AccountFacts.Validate at its boundary. A nil block is nothing to refuse;
// a block whose identity member contradicts itself is refused with the same
// sentinel the identity check returns; and Validate reads, never writes.
func testAccountFactsValidateBoundary(t *testing.T) {
	t.Parallel()

	passphrase := "Test SDF Network ; September 2015"
	matches, misses := true, false

	for _, tt := range []struct {
		name  string
		facts *AccountFacts
		want  error
	}{
		{"nil receiver is nothing to refuse", nil, nil},
		{"zero value has no identity to contradict", &AccountFacts{}, nil},
		{"verdict without a passphrase is refused", &AccountFacts{Identity: &IdentityFacts{NetworkMatches: &matches}}, ErrIdentityNetworkPair},
		{"false verdict without a passphrase is refused", &AccountFacts{Identity: &IdentityFacts{NetworkMatches: &misses}}, ErrIdentityNetworkPair},
		{"passphrase with a verdict is consistent", &AccountFacts{Identity: &IdentityFacts{NetworkPassphrase: &passphrase, NetworkMatches: &matches}}, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := tt.facts.Validate()
			if !errors.Is(err, tt.want) || (tt.want == nil && err != nil) {
				t.Fatalf("Validate() = %v, want %v", err, tt.want)
			}
		})
	}
}

func testAccountFactsValidateDoesNotModifyTheBlock(t *testing.T) {
	t.Parallel()
	matches := true
	facts := &AccountFacts{Identity: &IdentityFacts{NetworkMatches: &matches}}
	_ = facts.Validate()
	if facts.Identity == nil || facts.Identity.NetworkMatches != &matches || facts.Identity.NetworkPassphrase != nil || !matches {
		t.Fatalf("Validate changed the block: %+v", facts.Identity)
	}
}
