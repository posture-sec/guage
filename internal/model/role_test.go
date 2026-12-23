package model_test

import (
	"testing"

	"github.com/posture-sec/guage/internal/model"
)

func checkRoleIsValidBoundary(t *testing.T) {
	t.Helper()
	t.Parallel()
	for _, tt := range []struct {
		name string
		role model.Role
		want bool
	}{
		{"empty role", model.Role(""), false},
		{"unknown role", model.Role("admin"), false},
		{"issuer", model.RoleIssuer, true},
		{"treasury", model.RoleTreasury, true},
		{"distribution", model.RoleDistribution, true},
		{"merchant", model.RoleMerchant, true},
		{"other", model.RoleOther, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := tt.role.IsValid(); got != tt.want {
				t.Fatalf("Role(%q).IsValid() = %v, want %v", tt.role, got, tt.want)
			}
		})
	}
}
