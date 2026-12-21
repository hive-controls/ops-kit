package main

import (
	"testing"

	"github.com/hive-controls/ops-kit/internal/approvals"
)

// The environment `opskit daemon run` gives itself, which every session it launches inherits, carries the session
// mark (ADR-0008 O4): a request made in a session the daemon started records it; it never stops an offer.
func TestDaemonEnvironmentMarksItsSessions(t *testing.T) {
	for _, c := range []struct{ data, cfg string }{{"", ""}, {"/d", "/c"}} {
		env := daemonEnvironment(c.data, c.cfg)
		got := map[string]string{}
		for _, kv := range env {
			got[kv[0]] = kv[1]
		}
		if got[approvals.DaemonSessionEnv] != "1" {
			t.Fatalf("daemonEnvironment(%q, %q) = %v: no session mark", c.data, c.cfg, env)
		}
		if c.data != "" && (got["OPSKIT_DATA_DIR"] != c.data || got["OPSKIT_CONFIG_DIR"] != c.cfg) {
			t.Fatalf("the folders: %v", env)
		}
		if c.data == "" && len(env) != 1 {
			t.Fatalf("an empty flag became a variable: %v", env)
		}
	}
}
