package approvals

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	pk "github.com/hive-controls/ops-kit/internal/approvals/passkeytest"
	"github.com/hive-controls/ops-kit/internal/atomicfile"
)

// The credential writer keeps what it does not know: other top-level keys, other keys of an entry, and entries it
// cannot read. Revoking marks; it never removes an entry.
func TestCredentialWritesKeepUnknownKeysAndEntries(t *testing.T) {
	dataDir := t.TempDir()
	k1, k2 := pk.New(cockpitapi.ApprovalAlgES256), pk.New(cockpitapi.ApprovalAlgEdDSA)
	c1 := credentialFor(k1, "one")
	e1, _ := json.Marshal(c1)
	var m map[string]any
	_ = json.Unmarshal(e1, &m)
	m["x_entry_later"] = "kept"
	e1, _ = json.Marshal(m)
	writeTrustFile(t, dataDir, `{"version":1,"x_top":[1,2],"credentials":[`+string(e1)+`,{"id":7}]}`)
	cur, err := LoadTrust(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := PinCredential(dataDir, credentialFor(k2, "two"), cur.SHA256, vNow); err != nil {
		t.Fatal(err)
	}
	revoked, err := Revoke(dataDir, "", true, vNow.Add(time.Minute))
	if err != nil || len(revoked) != 2 {
		t.Fatalf("revoke --all: %v %v", revoked, err)
	}
	tr, err := LoadTrust(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := tr.Raw["x_top"]; !ok || len(tr.Credentials) != 3 || tr.ActiveCredentials() != 1 {
		// The entry {"id":7} is not one this opskit reads; S1's count still sees it as active, and it approves nothing.
		t.Fatalf("after revoke --all: %d entries, %d active, raw %v", len(tr.Credentials), tr.ActiveCredentials(), tr.Raw)
	}
	compact := func(b []byte) string {
		var out bytes.Buffer
		_ = json.Compact(&out, b)
		return out.String()
	}
	if !strings.Contains(compact(tr.Credentials[0]), `"x_entry_later":"kept"`) || compact(tr.Credentials[1]) != `{"id":7}` {
		t.Fatalf("entries: %s", tr.Credentials)
	}
	entries := tr.CredentialEntries()
	if entries[1].Err == nil || !entries[0].Credential.Revoked() || !entries[2].Credential.Revoked() {
		t.Fatalf("entries: %+v", entries)
	}
}

func TestRevokeSelectors(t *testing.T) {
	dataDir := t.TempDir()
	k := pk.New(cockpitapi.ApprovalAlgES256)
	pinned(t, dataDir, credentialFor(k, "phone"))
	if _, err := Revoke(dataDir, "00000000", false, vNow); !errors.Is(err, ErrNoCredential) {
		t.Fatalf("unknown short id: %v", err)
	}
	if got, err := Revoke(dataDir, pk.B64(k.ID), false, vNow); err != nil || len(got) != 1 {
		t.Fatalf("by full id: %v %v", got, err)
	}
}

// A trust file that changed since it was read is not overwritten.
func TestPinCredentialCompareAndSwap(t *testing.T) {
	dataDir := t.TempDir()
	writeTrustFile(t, dataDir, `{"version":1}`)
	old, _ := LoadTrust(dataDir)
	writeTrustFile(t, dataDir, `{"version":1,"enabled":true}`)
	k := pk.New(cockpitapi.ApprovalAlgEdDSA)
	if _, err := PinCredential(dataDir, credentialFor(k, "phone"), old.SHA256, vNow); !errors.Is(err, atomicfile.ErrConcurrentModification) {
		t.Fatalf("stale read: %v", err)
	}
	if string(trustBytes(t, dataDir)) != `{"version":1,"enabled":true}` {
		t.Fatal("overwritten")
	}
}

// The writer itself refuses a credential id that is already pinned, revoked or not, and changes nothing.
func TestPinCredentialRefusesADuplicate(t *testing.T) {
	dataDir := t.TempDir()
	k := pk.New(cockpitapi.ApprovalAlgES256)
	tr := pinned(t, dataDir, credentialFor(k, "one"))
	before := trustBytes(t, dataDir)
	if _, err := PinCredential(dataDir, credentialFor(k, "again"), tr.SHA256, vNow); err == nil || !strings.Contains(err.Error(), "nothing was pinned") {
		t.Fatalf("duplicate: %v", err)
	}
	if !bytes.Equal(before, trustBytes(t, dataDir)) {
		t.Fatal("the trust file changed")
	}
}
