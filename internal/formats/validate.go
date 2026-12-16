package formats

import (
	"encoding/json"
	"fmt"
	"sync"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"gopkg.in/yaml.v3"

	"github.com/hive-controls/ops-kit/internal/denylist"
	"github.com/hive-controls/ops-kit/schema"
)

const (
	opskitSchemaLocation       = "https://raw.githubusercontent.com/hive-controls/ops-kit/main/schema/opskit.schema.json"
	equipSchemaLocation        = "https://raw.githubusercontent.com/hive-controls/ops-kit/main/schema/equip.schema.json"
	kitLockSchemaLocation      = "https://raw.githubusercontent.com/hive-controls/ops-kit/main/schema/kit-lock.schema.json"
	profileSchemaLocation      = "https://raw.githubusercontent.com/hive-controls/ops-kit/main/schema/profile.schema.json"
	providersSchemaLocation    = "https://raw.githubusercontent.com/hive-controls/ops-kit/main/schema/providers.schema.json"
	adoptPlanSchemaLocation    = "https://raw.githubusercontent.com/hive-controls/ops-kit/main/schema/adopt-plan.schema.json"
	cliEnvelopeSchemaLocation  = "https://raw.githubusercontent.com/hive-controls/ops-kit/main/schema/cli-envelope.schema.json"
	adoptRulesSchemaLocation   = "https://raw.githubusercontent.com/hive-controls/ops-kit/main/schema/adopt-rules.schema.json"
	fleetSchemaLocation        = "https://raw.githubusercontent.com/hive-controls/ops-kit/main/schema/fleet.schema.json"
	repoOverrideSchemaLocation = "https://raw.githubusercontent.com/hive-controls/ops-kit/main/schema/repo-override.schema.json"
)

type compiledSchema struct {
	location string
	bytes    []byte

	once   sync.Once
	schema *jsonschema.Schema
	err    error
}

func (c *compiledSchema) compile() (*jsonschema.Schema, error) {
	c.once.Do(func() {
		var doc any
		if err := json.Unmarshal(c.bytes, &doc); err != nil {
			c.err = fmt.Errorf("decode embedded schema %s: %w", c.location, err)
			return
		}
		compiler := jsonschema.NewCompiler()
		if err := compiler.AddResource(c.location, doc); err != nil {
			c.err = fmt.Errorf("add embedded schema %s: %w", c.location, err)
			return
		}
		c.schema, c.err = compiler.Compile(c.location)
	})
	if c.err != nil {
		return nil, fmt.Errorf("compile embedded schema %s: %w", c.location, c.err)
	}
	return c.schema, nil
}

var (
	opskitSchema       = &compiledSchema{location: opskitSchemaLocation, bytes: schema.OpskitBytes}
	equipSchema        = &compiledSchema{location: equipSchemaLocation, bytes: schema.EquipBytes}
	kitLockSchema      = &compiledSchema{location: kitLockSchemaLocation, bytes: schema.KitLockBytes}
	profileSchema      = &compiledSchema{location: profileSchemaLocation, bytes: schema.ProfileBytes}
	providersSchema    = &compiledSchema{location: providersSchemaLocation, bytes: schema.ProvidersBytes}
	adoptPlanSchema    = &compiledSchema{location: adoptPlanSchemaLocation, bytes: schema.AdoptPlanBytes}
	cliEnvelopeSchema  = &compiledSchema{location: cliEnvelopeSchemaLocation, bytes: schema.CLIEnvelopeBytes}
	adoptRulesSchema   = &compiledSchema{location: adoptRulesSchemaLocation, bytes: schema.AdoptRulesBytes}
	fleetSchema        = &compiledSchema{location: fleetSchemaLocation, bytes: schema.FleetBytes}
	repoOverrideSchema = &compiledSchema{location: repoOverrideSchemaLocation, bytes: schema.RepoOverrideBytes}
)

func validateJSON(compiled *compiledSchema, data []byte, what string) error {
	s, err := compiled.compile()
	if err != nil {
		return err
	}
	var decoded any
	if err := json.Unmarshal(data, &decoded); err != nil {
		return fmt.Errorf("decode %s JSON: %w", what, err)
	}
	if err := s.Validate(decoded); err != nil {
		return fmt.Errorf("validate %s: %w", what, err)
	}
	return nil
}

// ValidateOpskitJSON validates JSON bytes against opskit.schema.json.
func ValidateOpskitJSON(data []byte) error {
	return validateJSON(opskitSchema, data, "opskit")
}

// ValidateEquipJSON validates JSON bytes against equip.schema.json.
func ValidateEquipJSON(data []byte) error {
	return validateJSON(equipSchema, data, "equip")
}

// ValidateKitLockJSON validates JSON bytes against kit-lock.schema.json.
func ValidateKitLockJSON(data []byte) error {
	return validateJSON(kitLockSchema, data, "kit-lock")
}

// ValidateProfileJSON validates JSON bytes against profile.schema.json.
func ValidateProfileJSON(data []byte) error {
	return validateJSON(profileSchema, data, "profile")
}

// ValidateProvidersJSON validates JSON bytes against providers.schema.json.
func ValidateProvidersJSON(data []byte) error {
	return validateJSON(providersSchema, data, "providers")
}

// ValidateAdoptPlanJSON validates JSON bytes against adopt-plan.schema.json.
func ValidateAdoptPlanJSON(data []byte) error {
	return validateJSON(adoptPlanSchema, data, "adopt-plan")
}

// ValidateCLIEnvelopeJSON validates JSON bytes against cli-envelope.schema.json,
// the shape of every `opskit ... --json` stdout document.
func ValidateCLIEnvelopeJSON(data []byte) error {
	return validateJSON(cliEnvelopeSchema, data, "cli-envelope")
}

// ValidateAdoptRulesJSON validates JSON bytes against adopt-rules.schema.json.
func ValidateAdoptRulesJSON(data []byte) error {
	return validateJSON(adoptRulesSchema, data, "adopt-rules")
}

// ValidateFleetJSON validates JSON bytes against fleet.schema.json.
func ValidateFleetJSON(data []byte) error {
	return validateJSON(fleetSchema, data, "fleet")
}

// ValidateRepoOverrideJSON validates JSON bytes against repo-override.schema.json.
func ValidateRepoOverrideJSON(data []byte) error {
	return validateJSON(repoOverrideSchema, data, "repo-override")
}

func normalizeYAMLValue(v any) (any, error) {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			n, err := normalizeYAMLValue(val)
			if err != nil {
				return nil, err
			}
			out[k] = n
		}
		return out, nil
	case map[any]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			ks, ok := k.(string)
			if !ok {
				return nil, fmt.Errorf("non-string YAML map key %T", k)
			}
			n, err := normalizeYAMLValue(val)
			if err != nil {
				return nil, err
			}
			out[ks] = n
		}
		return out, nil
	case []any:
		out := make([]any, len(x))
		for i, val := range x {
			n, err := normalizeYAMLValue(val)
			if err != nil {
				return nil, err
			}
			out[i] = n
		}
		return out, nil
	default:
		return v, nil
	}
}

func loadValidatedYAML[T any](data []byte, compiled *compiledSchema, what string) (T, error) {
	var zero T
	var raw any
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return zero, fmt.Errorf("decode %s YAML: %w", what, err)
	}
	normalized, err := normalizeYAMLValue(raw)
	if err != nil {
		return zero, fmt.Errorf("normalize %s YAML: %w", what, err)
	}
	s, err := compiled.compile()
	if err != nil {
		return zero, err
	}
	if err := s.Validate(normalized); err != nil {
		return zero, fmt.Errorf("validate %s: %w", what, err)
	}
	var cfg T
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return zero, fmt.Errorf("unmarshal %s: %w", what, err)
	}
	return cfg, nil
}

// LoadOpskitYAML parses and schema-validates .opskit.yaml bytes.
func LoadOpskitYAML(data []byte) (OpskitConfig, error) {
	cfg, err := loadValidatedYAML[OpskitConfig](data, opskitSchema, "opskit")
	if err != nil {
		return OpskitConfig{}, err
	}
	if err := validateOpskitConfig(cfg); err != nil {
		return OpskitConfig{}, fmt.Errorf("validate opskit: %w", err)
	}
	return cfg, nil
}

func validateOpskitConfig(cfg OpskitConfig) error {
	if cfg.Policy != nil && len(cfg.Policy.DenylistIgnore) > 0 {
		if cfg.PublicRepo {
			return fmt.Errorf("policy.denylist_ignore is not allowed when public_repo is true")
		}
		for i, pat := range cfg.Policy.DenylistIgnore {
			if _, err := denylist.ValidateIgnorePattern(pat); err != nil {
				return fmt.Errorf("policy.denylist_ignore[%d]: %w", i, err)
			}
		}
	}
	return nil
}

// LoadEquipYAML parses and schema-validates equip.yaml bytes.
func LoadEquipYAML(data []byte) (EquipConfig, error) {
	return loadValidatedYAML[EquipConfig](data, equipSchema, "equip")
}

// LoadProfileYAML parses and schema-validates profile.yaml bytes.
func LoadProfileYAML(data []byte) (ProfileConfig, error) {
	return loadValidatedYAML[ProfileConfig](data, profileSchema, "profile")
}

// LoadProvidersYAML parses and schema-validates providers.yaml bytes.
func LoadProvidersYAML(data []byte) (ProvidersConfig, error) {
	return loadValidatedYAML[ProvidersConfig](data, providersSchema, "providers")
}

// LoadAdoptRulesYAML parses and schema-validates overlay adopt-rules/*.yaml bytes.
func LoadAdoptRulesYAML(data []byte) (AdoptRulesManifest, error) {
	return loadValidatedYAML[AdoptRulesManifest](data, adoptRulesSchema, "adopt-rules")
}

// LoadFleetYAML parses and schema-validates overlay fleet.yaml bytes.
func LoadFleetYAML(data []byte) (FleetConfig, error) {
	return loadValidatedYAML[FleetConfig](data, fleetSchema, "fleet")
}

// LoadRepoOverrideYAML parses and schema-validates overlay repos/<slug>/repo.yaml bytes.
func LoadRepoOverrideYAML(data []byte) (RepoOverrideConfig, error) {
	return loadValidatedYAML[RepoOverrideConfig](data, repoOverrideSchema, "repo-override")
}

// LoadKitLockJSON parses and schema-validates kit.lock JSON bytes.
func LoadKitLockJSON(data []byte) (KitLock, error) {
	if err := ValidateKitLockJSON(data); err != nil {
		return KitLock{}, err
	}
	var lock KitLock
	if err := json.Unmarshal(data, &lock); err != nil {
		return KitLock{}, fmt.Errorf("unmarshal kit-lock: %w", err)
	}
	if lock.Entries == nil {
		lock.Entries = map[string]KitLockEntry{}
	}
	return lock, nil
}
