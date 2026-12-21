package policy

// DecideWithoutCwdTrackingForTest is Decide judging every command only in the text's own reading, without following
// the folders a cd leads to (cwd.go): the property test in cwd_property_test.go (package policy_test) checks that
// following them never loses a finding.
func DecideWithoutCwdTrackingForTest(req Request) Decision {
	req.noCwdTracking = true
	return Decide(req)
}
