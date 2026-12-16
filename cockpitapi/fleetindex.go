package cockpitapi

// The fleet index is served by GET RouteFleetIndex as a single JSON document
// of type FleetIndex. The same types are also parsed from operator YAML
// configuration by the kit, which is why they carry yaml tags; the yaml tags
// are not part of the wire contract.

// FleetIndex captures the full user-supplied and telemetry-enriched fleet roster.
type FleetIndex struct {
	Version       int               `json:"version,omitempty" yaml:"version,omitempty"`
	GeneratedAt   string            `json:"generated_at,omitempty" yaml:"generated_at,omitempty"`
	Summary       string            `json:"summary,omitempty" yaml:"summary,omitempty"`
	Machines      []FleetMachine    `json:"machines,omitempty" yaml:"machines,omitempty"`
	LocalModels   []FleetModelGroup `json:"local_models,omitempty" yaml:"local_models,omitempty"`
	CloudCapacity []FleetCloudSlot  `json:"cloud_capacity,omitempty" yaml:"cloud_capacity,omitempty"`
	Providers     []FleetProvider   `json:"providers,omitempty" yaml:"providers,omitempty"`
	ReachForFirst []FleetTip        `json:"reach_for_first,omitempty" yaml:"reach_for_first,omitempty"`
	Conventions   []string          `json:"conventions,omitempty" yaml:"conventions,omitempty"`
	Channels      []FleetChannel    `json:"channels,omitempty" yaml:"channels,omitempty"`
}

// FleetMachine describes one host or compute node in the user's fleet.
type FleetMachine struct {
	Name          string   `json:"name" yaml:"name"`
	Role          string   `json:"role,omitempty" yaml:"role,omitempty"`
	Status        string   `json:"status,omitempty" yaml:"status,omitempty"`
	Hardware      string   `json:"hardware,omitempty" yaml:"hardware,omitempty"`
	GPUs          []string `json:"gpus,omitempty" yaml:"gpus,omitempty"`
	Access        string   `json:"access,omitempty" yaml:"access,omitempty"`
	Guard         string   `json:"guard,omitempty" yaml:"guard,omitempty"`
	LastTelemetry string   `json:"last_telemetry,omitempty" yaml:"last_telemetry,omitempty"`
	Notes         string   `json:"notes,omitempty" yaml:"notes,omitempty"`
}

// FleetModelGroup aggregates models served on a single host/device endpoint.
type FleetModelGroup struct {
	Host     string           `json:"host" yaml:"host"`
	Device   string           `json:"device,omitempty" yaml:"device,omitempty"`
	Loaded   int              `json:"loaded,omitempty" yaml:"loaded,omitempty"`
	Total    int              `json:"total,omitempty" yaml:"total,omitempty"`
	Endpoint string           `json:"endpoint,omitempty" yaml:"endpoint,omitempty"`
	Models   []FleetModelSpec `json:"models,omitempty" yaml:"models,omitempty"`
}

// FleetModelSpec describes a single local model lane and resource profile.
type FleetModelSpec struct {
	Lane    string `json:"lane,omitempty" yaml:"lane,omitempty"`
	Name    string `json:"name" yaml:"name"`
	Profile string `json:"profile,omitempty" yaml:"profile,omitempty"`
	Slots   string `json:"slots,omitempty" yaml:"slots,omitempty"`
	Context string `json:"context,omitempty" yaml:"context,omitempty"`
	VRAM    string `json:"vram,omitempty" yaml:"vram,omitempty"`
	Loaded  bool   `json:"loaded,omitempty" yaml:"loaded,omitempty"`
}

// FleetCloudSlot describes a cloud API lane or quota budget.
type FleetCloudSlot struct {
	Provider string `json:"provider" yaml:"provider"`
	Lane     string `json:"lane,omitempty" yaml:"lane,omitempty"`
	Model    string `json:"model,omitempty" yaml:"model,omitempty"`
	Limit    string `json:"limit,omitempty" yaml:"limit,omitempty"`
}

// FleetProvider describes an external or internal model/tool provider.
type FleetProvider struct {
	Name   string   `json:"name" yaml:"name"`
	Kind   string   `json:"kind,omitempty" yaml:"kind,omitempty"`
	Models []string `json:"models,omitempty" yaml:"models,omitempty"`
	Notes  string   `json:"notes,omitempty" yaml:"notes,omitempty"`
}

// FleetTip encodes a concise "reach-for-first" heuristic.
type FleetTip struct {
	Need string `json:"need" yaml:"need"`
	Use  string `json:"use" yaml:"use"`
}

// FleetChannel describes an operational communication or deployment channel.
type FleetChannel struct {
	Name    string `json:"name" yaml:"name"`
	Kind    string `json:"kind,omitempty" yaml:"kind,omitempty"`
	Address string `json:"address,omitempty" yaml:"address,omitempty"`
	Notes   string `json:"notes,omitempty" yaml:"notes,omitempty"`
}
