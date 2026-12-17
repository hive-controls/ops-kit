package store_test

import (
	"fmt"
	"path/filepath"
	"sync"
	"testing"

	"github.com/hive-controls/ops-kit/internal/store"
)

// Two agent sessions that start at the same moment on a new machine each open the same new databases. Every one of
// them must get its store: the switch to WAL and the first schema wait for each other instead of failing.
func TestANewDatabaseOpensForEverySessionThatStartsAtOnce(t *testing.T) {
	open := map[string]func(string) error{
		"memory.db": func(p string) error {
			s, err := store.OpenMemoryStore(p)
			if err == nil {
				err = s.Close()
			}
			return err
		},
		"messages.db": func(p string) error {
			s, err := store.OpenMessageStore(p)
			if err == nil {
				err = s.Close()
			}
			return err
		},
	}
	const rounds, sessions = 15, 6
	for name, f := range open {
		t.Run(name, func(t *testing.T) {
			for round := range rounds {
				path := filepath.Join(t.TempDir(), fmt.Sprintf("%d-%s", round, name))
				start := make(chan struct{})
				errs := make([]error, sessions)
				var wg sync.WaitGroup
				for i := range sessions {
					wg.Add(1)
					go func() {
						defer wg.Done()
						<-start
						errs[i] = f(path)
					}()
				}
				close(start)
				wg.Wait()
				for i, err := range errs {
					if err != nil {
						t.Fatalf("round %d, session %d: %v", round, i, err)
					}
				}
			}
		})
	}
}
