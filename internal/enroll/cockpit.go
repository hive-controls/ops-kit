package enroll

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"

	"github.com/hive-controls/ops-kit/internal/atomicfile"
	"github.com/hive-controls/ops-kit/internal/formats"
)

// CockpitLink is what `opskit cockpit connect` writes into profile.yaml: the
// server's address and this machine's id on it, and references (never values)
// to the machine token and, optionally, the read token.
type CockpitLink struct {
	URL             string // cockpit_url
	MachineID       string // cockpit.machine_id
	MachineTokenRef string // cockpit.ingest_token_ref
	ReadTokenRef    string // cockpit.read_token_ref; empty leaves the key as it is
}

// KeyChange is one key a Cockpit edit sets or removes. To is empty when the key
// is removed. The values are addresses, ids and secret references, never secret
// values, so they may be printed.
type KeyChange struct {
	Key  string
	From string
	To   string
}

// cockpitSplitURLKeys are the per-service address keys under cockpit:. Each one
// takes precedence over cockpit_url, so connect removes them (they would keep
// the machine pointed at the old server) and disconnect removes them too.
var cockpitSplitURLKeys = []string{"api_url", "ingest_url", "stream_url"}

// PatchCockpitLink edits the Cockpit keys of profile.yaml bytes src and returns
// the new bytes and the keys it changed. link nil removes the keys connect owns
// (disconnect). Every comment and every key it does not own is kept; CRLF line
// endings stay CRLF. An empty or comment-only src gets `version: 1`. When nothing
// changes it returns src itself and no changes. The result is validated against
// profile.schema.json.
func PatchCockpitLink(src []byte, link *CockpitLink) ([]byte, []KeyChange, error) {
	crlf := bytes.Contains(src, []byte("\r\n"))
	work := atomicfile.NormalizeLF(src)
	var cur formats.ProfileConfig
	if hasYAMLContent(work) {
		cfg, err := formats.LoadProfileYAML(work)
		if err != nil {
			return nil, nil, err
		}
		cur = cfg
	} else if link != nil {
		if len(work) > 0 && !bytes.HasSuffix(work, []byte("\n")) {
			work = append(work, '\n')
		}
		work = append(work, []byte("version: 1\n")...)
	}
	var cc formats.CockpitConfig
	if cur.Cockpit != nil {
		cc = *cur.Cockpit
	}

	var changes []KeyChange
	topSet := map[string]any{}
	var topRemove []string
	blockSet := map[string]any{}
	var blockRemove []string
	set := func(key, from, to string) {
		if from == to {
			return
		}
		if to == "" {
			changes = append(changes, KeyChange{Key: key, From: from})
		} else {
			changes = append(changes, KeyChange{Key: key, From: from, To: to})
		}
		short, inBlock := strings.CutPrefix(key, "cockpit.")
		switch {
		case !inBlock && to == "":
			topRemove = append(topRemove, key)
		case !inBlock:
			topSet[key] = to
		case to == "":
			blockRemove = append(blockRemove, short)
		default:
			blockSet[short] = to
		}
	}

	var want CockpitLink
	if link != nil {
		want = *link
		if want.ReadTokenRef == "" {
			want.ReadTokenRef = cc.ReadTokenRef
		}
	}
	set("cockpit_url", strings.TrimSpace(cur.CockpitURL), want.URL)
	split := map[string]string{"api_url": cc.APIURL, "ingest_url": cc.IngestURL, "stream_url": cc.StreamURL}
	for _, k := range cockpitSplitURLKeys {
		set("cockpit."+k, strings.TrimSpace(split[k]), "")
	}
	set("cockpit.machine_id", strings.TrimSpace(cc.MachineID), want.MachineID)
	set("cockpit.ingest_token_ref", strings.TrimSpace(cc.IngestTokenRef), want.MachineTokenRef)
	set("cockpit.read_token_ref", strings.TrimSpace(cc.ReadTokenRef), want.ReadTokenRef)

	if len(changes) == 0 {
		return src, nil, nil
	}

	out := work
	var err error
	if len(topSet) > 0 || len(topRemove) > 0 {
		if out, err = formats.PatchYAML(out, nil, topSet, topRemove); err != nil {
			return nil, nil, err
		}
	}
	if len(blockSet) > 0 || len(blockRemove) > 0 {
		if out, err = formats.PatchYAML(out, []string{"cockpit"}, blockSet, blockRemove); err != nil {
			return nil, nil, err
		}
	}
	after, err := formats.LoadProfileYAML(out)
	if err != nil {
		return nil, nil, err
	}
	// A cockpit: block left with no key at all is removed with its last key.
	if after.Cockpit != nil && reflect.DeepEqual(*after.Cockpit, formats.CockpitConfig{}) {
		if out, err = formats.PatchYAML(out, nil, nil, []string{"cockpit"}); err != nil {
			return nil, nil, err
		}
		if _, err = formats.LoadProfileYAML(out); err != nil {
			return nil, nil, err
		}
	}
	if crlf {
		out = bytes.ReplaceAll(out, []byte("\n"), []byte("\r\n"))
	}
	return out, changes, nil
}

// hasYAMLContent reports whether b holds anything but blank lines and comments.
func hasYAMLContent(b []byte) bool {
	for _, line := range strings.Split(string(b), "\n") {
		t := strings.TrimSpace(line)
		if t != "" && !strings.HasPrefix(t, "#") {
			return true
		}
	}
	return false
}

// SetCockpitLink applies PatchCockpitLink to the machine's profile.yaml (link nil
// disconnects) and writes the result with the compare-and-swap write and a
// backup of the old file, unless dryRun is set or nothing changes. A missing
// profile.yaml is created (0600) by connect; disconnect leaves it missing.
func (s *ProfileService) SetCockpitLink(link *CockpitLink, dryRun bool) (string, []KeyChange, error) {
	profilePath, err := s.resolver.ProfilePath()
	if err != nil {
		return "", nil, fmt.Errorf("cockpit profile: %w", err)
	}
	snap, err := atomicfile.ReadSnapshot(profilePath)
	if err != nil {
		return profilePath, nil, fmt.Errorf("cockpit profile: %w", err)
	}
	if !snap.Exists && link == nil {
		return profilePath, nil, nil
	}
	patched, changes, err := PatchCockpitLink(snap.Bytes, link)
	if err != nil {
		return profilePath, nil, fmt.Errorf("cockpit profile %s: %w", profilePath, err)
	}
	if dryRun || len(changes) == 0 {
		return profilePath, changes, nil
	}
	if !snap.Exists {
		if err := os.MkdirAll(filepath.Dir(profilePath), 0o700); err != nil {
			return profilePath, nil, fmt.Errorf("cockpit profile: %w", err)
		}
		err = atomicfile.WriteAtomic(profilePath, patched, 0o600, atomicfile.WriteOptions{CheckCAS: true, ExpectedSHA256: snap.SHA256})
	} else {
		err = s.writePatchedProfile(profilePath, snap, patched)
	}
	if err != nil {
		return profilePath, nil, fmt.Errorf("cockpit profile %s: %w", profilePath, err)
	}
	return profilePath, changes, nil
}
