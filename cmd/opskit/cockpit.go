package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode"

	"gopkg.in/yaml.v3"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/cockpit"
	"github.com/hive-controls/ops-kit/internal/doctor"
	"github.com/hive-controls/ops-kit/internal/enroll"
	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/paths"
	"github.com/hive-controls/ops-kit/internal/redact"
)

// cockpitConnectTimeout bounds all the server checks of one `cockpit connect`.
const cockpitConnectTimeout = 15 * time.Second

// tokenRefForms names the secret reference forms profile.schema.json accepts for
// a Cockpit token, for the message that refuses anything else.
const tokenRefForms = "env.NAME, file:PATH#KEY, keychain:NAME (macOS), credman:NAME (Windows) or bws:ID"

const daemonRestartNote = "The daemon reads profile.yaml only when it starts: run `opskit daemon restart` (or `opskit daemon run` in a terminal) so it uses this."

func printCockpitUsage(w io.Writer) {
	fmt.Fprintln(w, `usage: opskit cockpit <subcommand> [flags]

Points this machine at a Cockpit server. Writes only profile.yaml, and only
secret references: a token value is never taken, printed or written.

Subcommands:
  connect     Set the server address, this machine's id and the token references
                --url URL                 the server's address (https; http only for a loopback address)
                --machine-id ID           the id the machine token was issued for
                --machine-token-ref REF   reference to this machine's token
                --read-token-ref REF      reference to the read token (optional; unset leaves it as it is)
                --allow-http              accept plain http to a non-loopback address
                --no-check                write without contacting the server (offline set-up)
                --dry-run                 show the change and write nothing
  status      Show where this machine points and how far the connection works.
              It always exits 0, whatever the state: `+"`opskit doctor --ci`"+` is the gate
  disconnect  Remove the keys connect sets (--dry-run shows the change)

A reference is one of `+tokenRefForms+`.
After a change, restart the daemon: opskit daemon restart`)
}

func runCockpit(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printCockpitUsage(stderr)
		return 2
	}
	stdout = terminalSafe(stdout)
	stderr = terminalSafe(stderr)
	resolver := paths.Default()
	switch args[0] {
	case "connect":
		return runCockpitConnect(args[1:], resolver, stdout, stderr)
	case "status":
		return runCockpitStatus(args[1:], resolver, stdout, stderr)
	case "disconnect":
		return runCockpitDisconnect(args[1:], resolver, stdout, stderr)
	case "help", "-h", "--help":
		printCockpitUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "opskit cockpit: unknown subcommand %q\n", args[0])
		printCockpitUsage(stderr)
		return 2
	}
}

func runCockpitConnect(args []string, resolver paths.Resolver, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("cockpit connect", flag.ContinueOnError)
	fs.SetOutput(stderr)
	urlFlag := fs.String("url", "", "the Cockpit server's address")
	machineID := fs.String("machine-id", "", "the machine id the machine token was issued for")
	machineRef := fs.String("machine-token-ref", "", "secret reference to this machine's token")
	readRef := fs.String("read-token-ref", "", "secret reference to the read token (optional)")
	allowHTTP := fs.Bool("allow-http", false, "accept plain http to a non-loopback address")
	noCheck := fs.Bool("no-check", false, "write without contacting the server")
	dryRun := fs.Bool("dry-run", false, "show the change and write nothing")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintln(stderr, "opskit cockpit connect: unexpected argument (not repeated here, in case it is a token)")
		return 2
	}
	if name, _, found := flagLikeValue(fs, "url", "machine-id", "machine-token-ref", "read-token-ref"); found {
		fmt.Fprintf(stderr, "opskit cockpit connect: --%s needs a value\n", name)
		return 2
	}
	if strings.TrimSpace(*urlFlag) == "" || strings.TrimSpace(*machineID) == "" || strings.TrimSpace(*machineRef) == "" {
		fmt.Fprintln(stderr, "usage: opskit cockpit connect --url URL --machine-id ID --machine-token-ref REF [--read-token-ref REF] [--allow-http] [--no-check] [--dry-run]")
		return 2
	}
	link, err := cockpitLinkFromFlags(*urlFlag, *machineID, *machineRef, *readRef, *allowHTTP)
	if err != nil {
		fmt.Fprintf(stderr, "opskit cockpit connect: %v\n", err)
		return 2
	}
	warnCockpitEnvOverrides(stderr)
	warnEquipTokenRefs(stderr, resolver, link)

	svc := enroll.NewProfileService(resolver)
	if *noCheck {
		fmt.Fprintln(stdout, "checks skipped (--no-check): the server, the token references and the machine id were not tested; run `opskit cockpit status` once the server is reachable")
	} else {
		ctx, cancel := context.WithTimeout(context.Background(), cockpitConnectTimeout)
		defer cancel()
		if err := checkCockpitLink(ctx, resolver, link, stdout); err != nil {
			fmt.Fprintf(stderr, "opskit cockpit connect: %v\n", err)
			fmt.Fprintln(stderr, "profile.yaml was not changed")
			return 1
		}
	}

	created := false
	if p, perr := resolver.ProfilePath(); perr == nil {
		_, statErr := os.Lstat(p)
		created = os.IsNotExist(statErr)
	}
	path, changes, err := svc.SetCockpitLink(&link, *dryRun)
	if err != nil {
		fmt.Fprintf(stderr, "opskit cockpit connect: %v\n", err)
		return 1
	}
	if len(changes) == 0 {
		fmt.Fprintf(stdout, "%s already points at %s as machine %s; nothing changed\n", path, link.URL, link.MachineID)
		return 0
	}
	printKeyChanges(stdout, path, changes, *dryRun, created)
	if *dryRun {
		return 0
	}
	printTokenRefNotes(stdout, link)
	fmt.Fprintln(stdout, daemonRestartNote)
	return 0
}

// cockpitLinkFromFlags checks what connect can check without the network: the
// address, the machine id and the form of each token reference. A value that is
// not a reference is refused without being repeated, since it may be a token.
func cockpitLinkFromFlags(rawURL, machineID, machineRef, readRef string, allowHTTP bool) (enroll.CockpitLink, error) {
	base, err := cockpitBaseURL(rawURL, allowHTTP)
	if err != nil {
		return enroll.CockpitLink{}, err
	}
	id := strings.TrimSpace(machineID)
	if err := cockpit.ValidMachineID(id); err != nil {
		return enroll.CockpitLink{}, err
	}
	link := enroll.CockpitLink{URL: base, MachineID: id, MachineTokenRef: strings.TrimSpace(machineRef), ReadTokenRef: strings.TrimSpace(readRef)}
	if !validTokenRef(link.MachineTokenRef) {
		return enroll.CockpitLink{}, refusedRef("--machine-token-ref")
	}
	if link.ReadTokenRef != "" && !validTokenRef(link.ReadTokenRef) {
		return enroll.CockpitLink{}, refusedRef("--read-token-ref")
	}
	// The profile schema bounds a machine id more tightly than the server; a
	// trial patch says so before any server is contacted.
	if _, _, err := enroll.PatchCockpitLink(nil, &link); err != nil {
		return enroll.CockpitLink{}, fmt.Errorf("profile.yaml would not accept these values: %w", err)
	}
	return link, nil
}

func refusedRef(flagName string) error {
	return fmt.Errorf("%s is not a secret reference (the value is not repeated here in case it is a token). "+
		"Give a reference to where the token is kept: %s. A token value is never written to profile.yaml", flagName, tokenRefForms)
}

// validTokenRef reports whether ref is a secret reference profile.schema.json
// accepts for a Cockpit token: the schema is the one definition of the forms.
func validTokenRef(ref string) bool {
	if ref == "" {
		return false
	}
	doc, err := yaml.Marshal(formats.ProfileConfig{Version: 1, Cockpit: &formats.CockpitConfig{IngestTokenRef: ref}})
	if err != nil {
		return false
	}
	_, err = formats.LoadProfileYAML(doc)
	return err == nil
}

// cockpitBaseURL parses the server's address. https is accepted; plain http
// only for a loopback address or with allowHTTP, because the tokens travel as
// bearer headers and plain http shows them to anyone on the network path.
func cockpitBaseURL(raw string, allowHTTP bool) (string, error) {
	raw = strings.TrimSpace(raw)
	// The raw text is checked, not only the parsed form: url.Parse drops an
	// empty query ("?") or fragment ("#"), and the text is what gets written.
	if strings.ContainsAny(raw, "?#") {
		return "", fmt.Errorf("--url must not carry a query or a fragment (no ? or #)")
	}
	if strings.IndexFunc(raw, unicode.IsSpace) >= 0 {
		return "", fmt.Errorf("--url must not contain spaces")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Hostname() == "" {
		return "", fmt.Errorf("--url must be an address such as https://cockpit.example")
	}
	if u.User != nil {
		return "", fmt.Errorf("--url must not carry a user name or a password")
	}
	if strings.HasSuffix(u.Host, ":") {
		return "", fmt.Errorf("--url has a ':' with no port after it")
	}
	if p := u.Port(); p != "" {
		if n, perr := strconv.Atoi(p); perr != nil || n < 1 || n > 65535 {
			return "", fmt.Errorf("--url has port %s: a port is a number from 1 to 65535", p)
		}
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
	case "http":
		if !cockpit.IsLoopbackURL(raw) && !allowHTTP {
			return "", fmt.Errorf("--url uses plain http to a host that is not this machine: the tokens would cross the network unencrypted. " +
				"Use https, or add --allow-http if you accept that (for example on a private network you trust)")
		}
	default:
		return "", fmt.Errorf("--url must start with https:// (or http:// for a loopback address)")
	}
	return strings.TrimRight(raw, "/"), nil
}

// checkCockpitLink makes the checks connect can make before it writes: the
// references resolve, the server answers with a contract this kit supports,
// and the machine token is accepted for the machine id. It prints one line per
// check and returns the first refusal. Nothing is written, here or on the server.
func checkCockpitLink(ctx context.Context, resolver paths.Resolver, link enroll.CockpitLink, stdout io.Writer) error {
	client, err := probeClient(resolver, link)
	if err != nil {
		return err
	}
	reg := client.Config().SecretRegistry
	refs := []struct{ flag, ref string }{{"--machine-token-ref", link.MachineTokenRef}, {"--read-token-ref", link.ReadTokenRef}}
	for _, r := range refs {
		if r.ref == "" {
			continue
		}
		val, rerr := reg.Resolve(ctx, r.ref)
		switch {
		case rerr != nil:
			return fmt.Errorf("%s %s does not resolve here: %s", r.flag, r.ref, redact.DLP(rerr.Error()))
		case strings.TrimSpace(val) == "":
			return fmt.Errorf("%s %s resolves to an empty value", r.flag, r.ref)
		}
		fmt.Fprintf(stdout, "ok    %s %s resolves (the value is not shown)\n", r.flag, r.ref)
	}

	meta, err := client.GetMeta(ctx)
	noMeta := errors.Is(err, cockpit.ErrLegacyServer)
	switch {
	case noMeta:
		fmt.Fprintf(stdout, "warn  %s answers 404 to the contract handshake (an older server); features that need one stay off\n", link.URL)
	case cockpit.RefusalOf(err).Status != 0:
		return fmt.Errorf("the server at %s refused the token sent with its handshake (HTTP %d): that is the read token, or the machine token when no read token is set. "+
			"Check the reference, or issue a new token on the server", link.URL, cockpit.RefusalOf(err).Status)
	case err != nil:
		return fmt.Errorf("the server at %s did not answer usefully: %s. Check the address, or use --no-check to set up offline", link.URL, cockpitProbeError(err))
	default:
		hs := cockpit.EvaluateMeta(meta, time.Now())
		if hs.Status != cockpit.HandshakeCompatible {
			return fmt.Errorf("the server speaks contract %s and this opskit speaks %s: the first number must match. Upgrade the server or opskit",
				meta.ContractVersion, cockpitapi.ContractVersion)
		}
		fmt.Fprintf(stdout, "ok    %s answers: contract %s, this opskit %s (mode %s)\n", link.URL, meta.ContractVersion, cockpitapi.ContractVersion, meta.Mode)
	}

	check, err := client.CheckMachineToken(ctx)
	stored := storedProbeNote(check.Stored, link.MachineID)
	if err != nil {
		return fmt.Errorf("the machine token could not be tested: %s%s", cockpitProbeError(err), stored)
	}
	const bound = "the token is bound to this machine"
	switch check.Outcome {
	case cockpit.TokenAccepted:
		fmt.Fprintf(stdout, "ok    the server accepts the machine token for machine %s and refuses it for another id: %s\n", link.MachineID, bound)
	case cockpit.TokenAcceptedStored:
		fmt.Fprintf(stdout, "ok    the server accepts the machine token for machine %s and refuses it for another id: %s%s\n", link.MachineID, bound, stored)
	case cockpit.TokenNotChecked:
		if noMeta {
			return fmt.Errorf("nothing at %s answers as a Cockpit: both the contract handshake and the machine route answered 404. "+
				"Check the address (it is the server's root, with no path), or use --no-check to set up offline", link.URL)
		}
		fmt.Fprintln(stdout, "warn  the server has no machine route (404), so the machine token was not tested")
	case cockpit.TokenUnbound:
		return fmt.Errorf("the server did not refuse the machine token for machine %s, nor for another machine id, so this check cannot show that the token is bound to this machine. "+
			"Either the token is not bound to one machine (an admin token, or a token issued without a machine id): issue a machine token for %s on the Cockpit server and give its reference; "+
			"or this server checks a request in an order this check cannot read: then use --no-check%s", link.MachineID, link.MachineID, stored)
	default:
		return fmt.Errorf("%s", machineTokenRefusal(check.Refusal, client.Config()))
	}
	return nil
}

// storedProbeNote reports the probe records a server stored because it accepted
// the probe document, which the contract says it must refuse
// (cockpit.CheckMachineToken). It is empty when none was stored.
func storedProbeNote(stored []string, ownID string) string {
	var b strings.Builder
	for _, id := range stored {
		if id == ownID {
			fmt.Fprintf(&b, ". The server accepted the check's invalid document for machine %s and stored a record with only one repo named %s; the daemon's first push replaces it", id, cockpit.ProbeRepoSlug)
		} else {
			fmt.Fprintf(&b, ". The server accepted the check's invalid document for machine %s and stored a record with only one repo named %s (no path, no secret); remove that machine on the server", id, cockpit.ProbeRepoSlug)
		}
	}
	return b.String()
}

// machineTokenRefusal is the refusal of the machine token as one sentence:
// cockpit.CredentialHint says what the status means and what to do.
func machineTokenRefusal(r cockpit.CredentialRefusal, cfg cockpit.Config) string {
	if r.Status == 0 {
		return r.Hint(cfg)
	}
	return fmt.Sprintf("the server refused the machine token for machine %q (HTTP %d): %s", cfg.MachineID, r.Status, r.Hint(cfg))
}

// probeClient builds a Cockpit client for the values connect would write, as
// the profile would hold them after the write (a read token reference already
// there, or one in equip.yaml, is used as it will be). Environment overrides are
// left out so the check tests these values, and no handshake cache gates it.
func probeClient(resolver paths.Resolver, link enroll.CockpitLink) (*cockpit.Client, error) {
	profilePath, err := resolver.ProfilePath()
	if err != nil {
		return nil, err
	}
	snap, err := enroll.ReadCockpitProfile(profilePath)
	if err != nil {
		return nil, err
	}
	patched, _, err := enroll.PatchCockpitLink(snap.Bytes, &link)
	if err != nil {
		return nil, fmt.Errorf("profile %s: %w", profilePath, err)
	}
	prof, err := formats.LoadProfileYAML(patched)
	if err != nil {
		return nil, fmt.Errorf("profile %s: %w", profilePath, err)
	}
	noOverrides := func(string) (string, bool) { return "", false }
	_, cfg, err := cockpit.LoadClient(cockpit.LoadOptions{Resolver: resolver, Profile: &prof, EnvLookup: noOverrides})
	if err != nil {
		return nil, err
	}
	cfg.DataDir = ""
	cfg.Timeout = cockpitConnectTimeout
	return cockpit.NewClient(cfg), nil
}

// cockpitProbeError is an error of a check as one safe line.
func cockpitProbeError(err error) string {
	if ra, busy := cockpit.IsBusy(err); busy {
		return cockpit.BusyText(ra)
	}
	return redact.Terminal(redact.DLP(err.Error()), redact.TerminalOptions{MaxRunes: 300, Ellipsis: true})
}

// printKeyChanges writes the change list as one block: the terminal filter
// trims the edges of each write, so indented lines go out together.
func printKeyChanges(w io.Writer, path string, changes []enroll.KeyChange, dryRun, created bool) {
	var b strings.Builder
	switch {
	case dryRun:
		fmt.Fprintf(&b, "would change %s (--dry-run: nothing written):\n", path)
	case created:
		fmt.Fprintf(&b, "created %s (there was none):\n", path)
	default:
		fmt.Fprintf(&b, "updated %s (the previous file is kept in the backups folder of the data directory):\n", path)
	}
	overrideURLs := false
	for _, c := range changes {
		switch {
		case c.To == "":
			comment := ""
			if c.Comment {
				comment = " and its comment"
			}
			fmt.Fprintf(&b, "  remove %s (was %s)%s\n", c.Key, c.From, comment)
			switch c.Key {
			case "cockpit.api_url", "cockpit.ingest_url", "cockpit.stream_url":
				overrideURLs = true
			}
		case c.From == "":
			fmt.Fprintf(&b, "  set    %s: %s\n", c.Key, c.To)
		default:
			fmt.Fprintf(&b, "  set    %s: %s (was %s)\n", c.Key, c.To, c.From)
		}
	}
	if overrideURLs {
		b.WriteString("cockpit.api_url, cockpit.ingest_url and cockpit.stream_url each override cockpit_url, so a kept one would leave this machine pointed at its old address.\n")
	}
	_, _ = io.WriteString(w, b.String())
}

// printTokenRefNotes warns about an env. reference: it resolves in the
// environment of the process that reads it, and a daemon the OS starts at login
// does not inherit this shell's variables.
func printTokenRefNotes(w io.Writer, link enroll.CockpitLink) {
	for _, ref := range []string{link.MachineTokenRef, link.ReadTokenRef} {
		if name, ok := strings.CutPrefix(ref, "env."); ok {
			fmt.Fprintf(w, "note: %s is read from the environment of the process that uses it. The daemon needs %s in its own environment; "+
				"a daemon the OS starts at login does not see this shell's variables (keychain:, credman:, file: or bws: avoid that)\n", ref, name)
		}
	}
}

// warnEquipTokenRefs warns when equip.yaml holds a different reference for a
// token connect sets: profile.yaml's reference wins while it is set, so the
// equip.yaml one is not used, and an operator who updates it sees no effect. It
// reads equip.yaml as cockpit.LoadClient does; an equip.yaml that cannot be read
// gives no warning here (the checks, or the daemon, report it).
func warnEquipTokenRefs(w io.Writer, resolver paths.Resolver, link enroll.CockpitLink) {
	noOverrides := func(string) (string, bool) { return "", false }
	_, cfg, err := cockpit.LoadClient(cockpit.LoadOptions{Resolver: resolver, Profile: &formats.ProfileConfig{Version: 1}, EnvLookup: noOverrides})
	if err != nil {
		return
	}
	pairs := []struct{ equipName, profileKey, ref string }{
		{cockpit.MachineTokenSetting, "cockpit.ingest_token_ref", link.MachineTokenRef},
		{cockpit.ReadTokenSetting, "cockpit.read_token_ref", link.ReadTokenRef},
	}
	for _, p := range pairs {
		other := strings.TrimSpace(cfg.EquipSecrets[p.equipName])
		if p.ref == "" || other == "" || other == p.ref {
			continue
		}
		fmt.Fprintf(w, "warning: equip.yaml sets %s to %s, a different reference: %s in profile.yaml (%s) wins while it is set, so the equip.yaml one is not used\n",
			p.equipName, redact.DLP(other), p.profileKey, p.ref)
	}
}

// warnCockpitEnvOverrides names each environment variable set in this shell
// that replaces a profile.yaml Cockpit setting.
func warnCockpitEnvOverrides(w io.Writer) {
	for _, k := range cockpit.OverrideEnvVars() {
		if v, ok := os.LookupEnv(k); ok && strings.TrimSpace(v) != "" {
			fmt.Fprintf(w, "warning: this shell sets %s, which replaces the profile.yaml setting for every opskit started from it\n", k)
		}
	}
}

func runCockpitDisconnect(args []string, resolver paths.Resolver, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("cockpit disconnect", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dryRun := fs.Bool("dry-run", false, "show the change and write nothing")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintln(stderr, "opskit cockpit disconnect: unexpected argument (not repeated here, in case it is a token)")
		return 2
	}
	path, changes, err := enroll.NewProfileService(resolver).SetCockpitLink(nil, *dryRun)
	if err != nil {
		fmt.Fprintf(stderr, "opskit cockpit disconnect: %v\n", err)
		return 1
	}
	warnCockpitEnvOverrides(stderr)
	if len(changes) == 0 {
		fmt.Fprintf(stdout, "%s points at no Cockpit; nothing changed\n", path)
		return 0
	}
	printKeyChanges(stdout, path, changes, *dryRun, false)
	if *dryRun {
		return 0
	}
	fmt.Fprintln(stdout, "The daemon keeps its old connection until it restarts: run `opskit daemon restart`. After that this machine works standalone, with no Cockpit.")
	return 0
}

func runCockpitStatus(args []string, resolver paths.Resolver, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("cockpit status", flag.ContinueOnError)
	fs.SetOutput(stderr)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintln(stderr, "opskit cockpit status: unexpected argument (not repeated here, in case it is a token)")
		return 2
	}
	profilePath, _ := resolver.ProfilePath()
	client, cfg, err := cockpit.LoadClient(cockpit.LoadOptions{Resolver: resolver, EnvLookup: os.LookupEnv})
	if err != nil {
		fmt.Fprintf(stderr, "opskit cockpit status: %s\n", cockpitProbeError(err))
		return 1
	}
	warnCockpitEnvOverrides(stderr)
	if client == nil {
		fmt.Fprintf(stdout, "state: %s\nThis machine points at no Cockpit (%s sets none). Connect it with `opskit cockpit connect`.\n", doctor.MechAbsent, profilePath)
		return 0
	}
	dataDir, _ := resolver.DataDir()
	ctx := context.Background()
	var results []doctor.CheckResult
	for _, c := range doctor.NewCockpitChecks(cockpitCheckOptions(resolver, dataDir)) {
		results = append(results, c.Run(ctx))
	}

	fmt.Fprintf(stdout, "state: %s\n", connectionState(results))
	fmt.Fprintf(stdout, "profile:       %s\n", profilePath)
	fmt.Fprintf(stdout, "address:       %s\n", cfg.APIURL)
	if cfg.IngestURL != cfg.APIURL {
		fmt.Fprintf(stdout, "write address: %s\n", cfg.IngestURL)
	}
	machine := cfg.MachineID
	if machine == "" {
		machine = "(not set)"
	}
	fmt.Fprintf(stdout, "machine id:    %s\n", machine)
	_, _ = io.WriteString(stdout, "machine token: "+credentialLine(ctx, cfg, true, client.MachineCredentialAvailable(ctx))+"\n")
	_, _ = io.WriteString(stdout, "read token:    "+credentialLine(ctx, cfg, false, client.ReadCredentialAvailable(ctx))+"\n")
	_, _ = io.WriteString(stdout, "reads use:     "+readsUseLine(client.ReadsCredential(ctx))+"\n")
	fmt.Fprintf(stdout, "contract:      this opskit %s (the server's is in cockpit.handshake below)\n", cockpitapi.ContractVersion)
	var b strings.Builder
	for _, r := range results {
		fmt.Fprintf(&b, "%-14s %s: %s\n", r.Mechanism, r.ID, r.Message)
		if r.Hint != "" {
			fmt.Fprintf(&b, "%-14s hint: %s\n", "", r.Hint)
		}
	}
	_, _ = io.WriteString(stdout, b.String())
	fmt.Fprintln(stdout, "The same checks run in `opskit doctor`. After a change to profile.yaml, run `opskit daemon restart`.")
	return 0
}

// readsUseLine says in plain words which credential reads carry now
// (cockpit.ReadsCredential, the rule every read uses), and why none when none.
func readsUseLine(rc cockpit.ReadCredential) string {
	switch rc.Kind {
	case cockpit.ReadsUseReadToken:
		return "the read token"
	case cockpit.ReadsUseMachineToken:
		return "the machine token (no read token resolves here, and reads and writes go to the same address)"
	}
	return "nothing: " + rc.Reason
}

// credentialLine says which reference is in force for the machine token
// (machine true) or the read token, from which place (cockpit.TokenRefPlace),
// and whether it resolves now, in this process. When profile.yaml or the
// environment wins over a different equip.yaml reference, a second line names
// the hidden one. It never shows a value.
func credentialLine(ctx context.Context, cfg cockpit.Config, machine bool, resolves bool) string {
	profileRef, equipName, profileKey := cfg.ReadTokenRef, cockpit.ReadTokenSetting, "cockpit.read_token_ref"
	if machine {
		profileRef, equipName, profileKey = cfg.IngestTokenRef, cockpit.MachineTokenSetting, "cockpit.ingest_token_ref"
	}
	equipRef := strings.TrimSpace(cfg.EquipSecrets[equipName])
	var source string
	switch cockpit.TokenRefPlace(cfg, machine) {
	case cockpit.TokenPlaceEnv:
		source = profileRef + " (environment variable " + cockpit.TokenRefEnvVar(machine) + ", which replaces profile.yaml)"
	case cockpit.TokenPlaceProfile:
		source = profileRef + " (profile.yaml " + profileKey + ")"
	case cockpit.TokenPlaceEquip:
		source = redact.DLP(equipRef) + " (equip.yaml " + equipName + ")"
	default:
		source = "no reference set"
	}
	line := source + "; "
	if resolves {
		line += "resolves here (the value is not shown)"
	} else {
		line += "does not resolve here"
		if profileRef != "" && cfg.SecretRegistry != nil {
			if r := cfg.SecretRegistry.Check(ctx, equipName, profileRef); r.Reason != "" {
				line += ": " + redact.DLP(r.Reason)
			}
		}
	}
	if profileRef != "" && equipRef != "" && equipRef != profileRef {
		line += "\n               equip.yaml also has " + redact.DLP(equipRef) + " (" + equipName + "), not used while the reference above is set"
	}
	return line
}

// connectionState is the one word for the whole connection: its weakest part,
// over the Cockpit checks that apply (absent ones do not count).
func connectionState(results []doctor.CheckResult) doctor.MechanismState {
	rank := map[doctor.MechanismState]int{doctor.MechPresentInert: 1, doctor.MechArmed: 2, doctor.MechLive: 3}
	state := doctor.MechAbsent
	for _, r := range results {
		n, ok := rank[r.Mechanism]
		if !ok {
			continue
		}
		if state == doctor.MechAbsent || n < rank[state] {
			state = r.Mechanism
		}
	}
	return state
}
