package daemon

import (
	"context"
	"net/http"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/hive-controls/ops-kit/internal/cockpit"
)

// Every test here exercises the side-by-side admin fallback. Delete this file
// with internal/cockpit/streamfallback.go at production cutover.

func TestStreamFallsBackToTheAdminTokenOnlyWhenTheMachineTierIsRefused(t *testing.T) {
	for _, code := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		t.Run(http.StatusText(code), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(context.Background())
				rig := newStreamRig(t, rigOpts{machine: testMachineTok, admin: testAdminTok}, func(rig *streamRig, r *http.Request) (*http.Response, error) {
					if r.Header.Get("Authorization") == "Bearer "+testAdminTok {
						return sse(ctx, "event: relay\ndata: {}\n\n"), nil
					}
					return status(code), nil
				})
				done := rig.runLoop(ctx)
				synctest.Wait()
				if drained(rig.d.wakeCh) != 1 {
					t.Fatal("the stream did not connect through the admin fallback")
				}
				auths, _ := rig.requests()
				want := []string{"Bearer " + testMachineTok, "Bearer " + testAdminTok}
				if strings.Join(auths, "|") != strings.Join(want, "|") {
					t.Fatalf("Authorization sequence = %q, want machine then admin", auths)
				}
				for _, a := range auths {
					if strings.Contains(a, testMachineTok) && strings.Contains(a, testAdminTok) {
						t.Fatalf("one request carried both credentials: %q", a)
					}
				}
				if st, ok := rig.state(); !ok || st.Credential != cockpit.StreamCredentialAdmin || st.Outcome != cockpit.StreamConnected {
					t.Fatalf("state = %+v, %v; want connected on admin", st, ok)
				}
				cancel()
				<-done
				rig.assertNoSecrets()
			})
		})
	}
}

func TestStreamRetriesTheAdminFallbackNotTheMachineTokenOnReconnect(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		var admin atomic.Int32
		rig := newStreamRig(t, rigOpts{machine: testMachineTok, admin: testAdminTok}, func(rig *streamRig, r *http.Request) (*http.Response, error) {
			if r.Header.Get("Authorization") == "Bearer "+testAdminTok {
				if admin.Add(1) == 1 {
					return sseThenEOF("event: ping\ndata: {}\n\n"), nil
				}
				return sse(ctx, "event: ping\ndata: {}\n\n"), nil
			}
			return status(http.StatusUnauthorized), nil
		})
		done := rig.runLoop(ctx)
		time.Sleep(5 * time.Second)
		synctest.Wait()
		cancel()
		<-done
		auths, _ := rig.requests()
		want := "Bearer " + testMachineTok + "|Bearer " + testAdminTok + "|Bearer " + testAdminTok
		if got := strings.Join(auths, "|"); got != want {
			t.Fatalf("Authorization sequence = %q; after a refusal the daemon must stay on the fallback, not re-send the refused machine token", auths)
		}
	})
}

func TestStreamAdminOnlyMachineUsesTheSideBySideFallback(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		rig := newStreamRig(t, rigOpts{admin: testAdminTok}, func(rig *streamRig, r *http.Request) (*http.Response, error) {
			return sse(ctx, "event: relay\ndata: {}\n\n"), nil
		})
		done := rig.runLoop(ctx)
		synctest.Wait()
		if drained(rig.d.wakeCh) != 1 {
			t.Fatal("a machine with only an admin token no longer streams in the side-by-side period")
		}
		cancel()
		<-done
		if auths, _ := rig.requests(); len(auths) != 1 || auths[0] != "Bearer "+testAdminTok {
			t.Fatalf("Authorization = %q, want the admin token only", auths)
		}
		if st, _ := rig.state(); st.Credential != cockpit.StreamCredentialAdmin {
			t.Fatalf("recorded credential = %q, want admin", st.Credential)
		}
	})
}

func TestStreamRefusedOnEveryCredentialEndsStreamingForTheRun(t *testing.T) {
	for _, code := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		t.Run(http.StatusText(code), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				rig := newStreamRig(t, rigOpts{machine: testMachineTok, admin: testAdminTok}, func(rig *streamRig, r *http.Request) (*http.Response, error) {
					return status(code), nil
				})
				rig.loopReturns(t)
				auths, _ := rig.requests()
				if got := strings.Join(auths, "|"); got != "Bearer "+testMachineTok+"|Bearer "+testAdminTok {
					t.Fatalf("Authorization sequence = %q, want the machine token once, then the admin token once", auths)
				}
				if st, ok := rig.state(); !ok || st.Outcome != cockpit.StreamRefusedAuth || st.Credential != cockpit.StreamCredentialAdmin {
					t.Fatalf("state = %+v, %v; want refused_auth on the admin credential", st, ok)
				}
				rig.assertNoSecrets()
			})
		})
	}
}

func TestStreamNamesTheFallbackInTheLogAndWarnsWhenAConfiguredMachineTokenDoesNotResolve(t *testing.T) {
	t.Run("machine token refused", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			rig := newStreamRig(t, rigOpts{machine: testMachineTok, admin: testAdminTok}, func(rig *streamRig, r *http.Request) (*http.Response, error) {
				if r.Header.Get("Authorization") == "Bearer "+testAdminTok {
					return sse(ctx, ": hb\n"), nil
				}
				return status(http.StatusUnauthorized), nil
			})
			done := rig.runLoop(ctx)
			synctest.Wait()
			cancel()
			<-done
			log := rig.log()
			if n := strings.Count(log, "using the admin credential (side-by-side fallback)"); n != 1 {
				t.Fatalf("the switch to admin was logged %d times, want once:\n%s", n, log)
			}
			if strings.Contains(log, "does not resolve") {
				t.Fatalf("a machine token that resolved was reported as unresolved:\n%s", log)
			}
			rig.assertNoSecrets()
		})
	})
	t.Run("configured machine token does not resolve", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			missing := filepath.Join(t.TempDir(), "no-such-token-file")
			rig := newStreamRig(t, rigOpts{admin: testAdminTok, mutate: func(c *cockpit.Config) { c.IngestTokenRef = "file:" + missing }},
				func(rig *streamRig, r *http.Request) (*http.Response, error) {
					return sse(ctx, ": hb\n"), nil
				})
			done := rig.runLoop(ctx)
			synctest.Wait()
			cancel()
			<-done
			log := rig.log()
			if n := strings.Count(log, "cockpit.ingest_token_ref is configured but does not resolve"); n != 1 {
				t.Fatalf("the unresolved machine reference was warned %d times, want once:\n%s", n, log)
			}
			if !strings.Contains(log, "using the admin credential") {
				t.Fatalf("the use of the admin credential was not logged:\n%s", log)
			}
			rig.assertNoSecrets(missing)
		})
	})
	t.Run("no machine token configured is not a warning", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			rig := newStreamRig(t, rigOpts{admin: testAdminTok}, func(rig *streamRig, r *http.Request) (*http.Response, error) {
				return sse(ctx, ": hb\n"), nil
			})
			done := rig.runLoop(ctx)
			synctest.Wait()
			cancel()
			<-done
			log := rig.log()
			if strings.Contains(log, "does not resolve") || !strings.Contains(log, "using the admin credential") {
				t.Fatalf("log = %q; want the info line only", log)
			}
		})
	})
	t.Run("machine token only logs nothing about admin", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			rig := newStreamRig(t, rigOpts{machine: testMachineTok, admin: testAdminTok}, func(rig *streamRig, r *http.Request) (*http.Response, error) {
				return sse(ctx, ": hb\n"), nil
			})
			done := rig.runLoop(ctx)
			synctest.Wait()
			cancel()
			<-done
			if strings.Contains(strings.ToLower(rig.log()), "admin") {
				t.Fatalf("log mentions the admin credential on a healthy machine stream:\n%s", rig.log())
			}
		})
	})
}

func TestStreamRecordsTheCredentialBeingTriedEvenIfItNeverConnects(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		var calls atomic.Int32
		rig := newStreamRig(t, rigOpts{admin: testAdminTok}, func(rig *streamRig, r *http.Request) (*http.Response, error) {
			calls.Add(1)
			return status(http.StatusServiceUnavailable), nil
		})
		done := rig.runLoop(ctx)
		time.Sleep(3 * time.Second)
		synctest.Wait()
		cancel()
		<-done
		st, ok := rig.state()
		if !ok || st.Credential != cockpit.StreamCredentialAdmin || st.Outcome != cockpit.StreamUnreachable {
			t.Fatalf("state = %+v, %v; want an unreachable stream that names the admin credential it was trying", st, ok)
		}
		if calls.Load() < 2 {
			t.Fatalf("calls = %d, want the loop to keep retrying", calls.Load())
		}
	})
}
