package secrets

import (
	"context"
	"fmt"
	"os"
	"strings"
)

// EnvResolver resolves `env.NAME` references from process environment variables.
type EnvResolver struct {
	LookupEnv func(string) (string, bool)
}

// NewEnvResolver returns an EnvResolver using lookup (defaults to os.LookupEnv).
func NewEnvResolver(lookup func(string) (string, bool)) *EnvResolver {
	if lookup == nil {
		lookup = os.LookupEnv
	}
	return &EnvResolver{LookupEnv: lookup}
}

func (e *EnvResolver) Scheme() string { return "env" }

func (e *EnvResolver) Check(_ context.Context, name, ref string) CheckResult {
	envName, ok := strings.CutPrefix(ref, "env.")
	if !ok || envName == "" {
		return CheckResult{
			Name:   name,
			Ref:    ref,
			State:  StateUnmet,
			Reason: "malformed env reference",
			Hint:   fmt.Sprintf("opskit equip secret %s env.%s", name, name),
		}
	}
	val, exists := e.LookupEnv(envName)
	if !exists || val == "" {
		return CheckResult{
			Name:   name,
			Ref:    ref,
			State:  StateUnmet,
			Reason: fmt.Sprintf("environment variable %s is not set", envName),
			Hint:   fmt.Sprintf("export %s=... or switch to bws:<uuid>", envName),
		}
	}
	return CheckResult{
		Name:  name,
		Ref:   ref,
		State: StateMet,
	}
}

func (e *EnvResolver) Resolve(_ context.Context, ref string) (string, error) {
	envName, ok := strings.CutPrefix(ref, "env.")
	if !ok || envName == "" {
		return "", fmt.Errorf("malformed env reference")
	}
	val, exists := e.LookupEnv(envName)
	if !exists || val == "" {
		return "", fmt.Errorf("environment variable %s is not set", envName)
	}
	return val, nil
}
