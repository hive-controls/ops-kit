// Package schema embeds the ops-kit JSON Schemas so internal/formats can validate
// configuration and ledger documents without external filesystem dependencies.
package schema

import _ "embed"

//go:embed opskit.schema.json
var OpskitBytes []byte

//go:embed equip.schema.json
var EquipBytes []byte

//go:embed kit-lock.schema.json
var KitLockBytes []byte

//go:embed profile.schema.json
var ProfileBytes []byte

//go:embed providers.schema.json
var ProvidersBytes []byte

//go:embed cli-envelope.schema.json
var CLIEnvelopeBytes []byte

//go:embed adopt-plan.schema.json
var AdoptPlanBytes []byte

//go:embed adopt-rules.schema.json
var AdoptRulesBytes []byte

//go:embed fleet.schema.json
var FleetBytes []byte

//go:embed repo-override.schema.json
var RepoOverrideBytes []byte
