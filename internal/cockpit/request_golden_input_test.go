package cockpit_test

import "github.com/hive-controls/ops-kit/cockpitapi"

func relayClaimGoldenInput() cockpitapi.RelayClaimRequest {
	return cockpitapi.RelayClaimRequest{
		MachineID:      "mac.studio_01",
		Label:          "Studio",
		RelayStartedAt: "2026-01-02T03:04:05Z",
		Repos:          []string{"ops-kit", "other"},
		Runtimes:       []string{"codex", "t3"},
	}
}

func relayClaimGoldenEmptyInput() cockpitapi.RelayClaimRequest {
	return cockpitapi.RelayClaimRequest{
		MachineID:      "m",
		Label:          "opskit-host",
		RelayStartedAt: "2026-01-02T03:04:05Z",
		Repos:          []string{},
		Runtimes:       []string{},
	}
}
