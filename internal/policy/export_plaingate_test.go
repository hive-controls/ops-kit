package policy

// PlainPhoneRulesForTest lets plaintext_phonerules_test.go (package policy_test, which may import
// internal/approvals) check the gate tests' list of phone rules against the real one.
var PlainPhoneRulesForTest = plainPhoneRules
