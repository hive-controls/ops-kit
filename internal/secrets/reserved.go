package secrets

import (
	"context"
	"fmt"
)

// ReservedResolver accepts schema-valid future secret schemes (keychain:, credman:, file:)
// and reports them cleanly as reserved/unimplemented rather than failing validation.
type ReservedResolver struct{}

// NewReservedResolver constructs a ReservedResolver.
func NewReservedResolver() *ReservedResolver { return &ReservedResolver{} }

func (r *ReservedResolver) Scheme() string { return "reserved" }

func (r *ReservedResolver) Check(_ context.Context, name, ref string) CheckResult {
	return CheckResult{
		Name:   name,
		Ref:    ref,
		State:  StateReserved,
		Reason: "reference form reserved; not yet implemented in Phase 1",
		Hint:   fmt.Sprintf("use env.%s or bws:<uuid> for Phase 1 runtime resolution", name),
	}
}

func (r *ReservedResolver) Resolve(_ context.Context, _ string) (string, error) {
	return "", fmt.Errorf("secret reference scheme reserved; not yet implemented")
}
