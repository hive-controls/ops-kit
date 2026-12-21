package policy

import "time"

// LiftAddedDeadlineForTest sets the added phase's deadline to d and returns what restores it. TestRecordedNet compares
// decisions, not time: with the deadline lifted, a text near it is read the same on a fast machine, a slow one and
// under the race detector. The deadline's own refusal is tested by TestDeadlineRefusalHasItsOwnReason.
func LiftAddedDeadlineForTest(d time.Duration) (restore func()) {
	was := addedTimeout
	addedTimeout = d
	return func() { addedTimeout = was }
}
