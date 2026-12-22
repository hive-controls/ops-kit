package cockpit_test

import "time"

// testAnalysisTimeout is the policy floor's analysis-budget time limit (hookrt.Options.AnalysisTimeout) of every decision this
// package's tests make: they test decisions, not time, so a call is read the same on a fast machine, a slow one and
// under the race detector. No test run lasts an hour (go test stops a binary after 10 minutes unless told otherwise).
// TestDecisionTestsLiftTheAnalysisTime (internal/policy) holds every test to it.
const testAnalysisTimeout = time.Hour
