package policy

import "time"

// Throwaway (not for merging): the added phase's deadline lifted for the whole test binary, so that a refusal left is
// the count's, not the clock's.
func init() { addedTimeout = time.Hour }
