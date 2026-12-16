package main

import (
	"flag"
	"fmt"
	"io"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/hive-controls/ops-kit/internal/enroll"
	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/paths"
)

func runProfile(args []string, stdout, stderr io.Writer) (code int) {
	// Only `profile show` has --json; it opts in below.
	env, stderr := beginEnvelope(nil, kindProfileShow, stdout, stderr)
	defer env.finish(&code)
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: opskit profile <init|show|set-harness|set-mcp> [flags]")
		return 2
	}
	svc := enroll.NewProfileService(paths.Default())
	switch args[0] {
	case "help", "-h", "--help":
		fmt.Fprintln(stdout, "usage: opskit profile <init|show|set-harness|set-mcp> [flags]")
		return 0
	case "init":
		fs := flag.NewFlagSet("profile init", flag.ContinueOnError)
		fs.SetOutput(stderr)
		defProfile := fs.String("default", "standard", "default profile (solo|standard|team)")
		force := fs.Bool("force", false, "overwrite existing profile.yaml")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		p, err := svc.InitProfile(*defProfile, *force)
		if err != nil {
			fmt.Fprintf(stderr, "opskit profile init: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "initialized %s\n", p)
		return 0

	case "show":
		fs := flag.NewFlagSet("profile show", flag.ContinueOnError)
		fs.SetOutput(stderr)
		jsonOut := fs.Bool("json", false, "output JSON")
		env.bind(argsRequestJSON(args[1:]))
		if err := fs.Parse(args[1:]); err != nil {
			return env.usage(err)
		}
		env.bind(*jsonOut)
		cfg, _, err := svc.LoadProfile()
		if err != nil {
			fmt.Fprintf(stderr, "opskit profile show: %v\n", err)
			return 1
		}
		if *jsonOut {
			env.payload(kindProfileShow, cfg)
			return 0
		}
		raw, err := yaml.Marshal(cfg)
		if err != nil {
			fmt.Fprintf(stderr, "opskit profile show: %v\n", err)
			return 1
		}
		_, _ = stdout.Write(raw)
		return 0

	case "set-harness":
		fs := flag.NewFlagSet("profile set-harness", flag.ContinueOnError)
		fs.SetOutput(stderr)
		enabled := fs.Bool("enabled", true, "enable or disable harness")
		configPath := fs.String("config-path", "", "optional custom config path")
		nameFlag := fs.String("name", "", "harness name")
		subArgs := args[1:]
		positional := ""
		if len(subArgs) > 0 && !strings.HasPrefix(subArgs[0], "-") {
			positional = subArgs[0]
			subArgs = subArgs[1:]
		}
		if err := fs.Parse(subArgs); err != nil {
			return 2
		}
		name := strings.TrimSpace(*nameFlag)
		if name == "" {
			name = strings.TrimSpace(positional)
		}
		if name == "" && fs.NArg() > 0 {
			name = fs.Arg(0)
		}
		if name == "" {
			fmt.Fprintln(stderr, "usage: opskit profile set-harness <name> [--enabled=true|false] [--config-path <path>]")
			return 2
		}
		if !isKnownHarnessName(name) {
			fmt.Fprintf(stderr, "opskit profile set-harness: unknown harness %q (valid: %s)\n", name, strings.Join(knownHarnessNames(), ", "))
			return 2
		}
		if err := svc.SetHarness(name, *enabled, *configPath); err != nil {
			fmt.Fprintf(stderr, "opskit profile set-harness: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "updated harness %s (enabled=%t)\n", name, *enabled)
		return 0

	case "set-mcp":
		fs := flag.NewFlagSet("profile set-mcp", flag.ContinueOnError)
		fs.SetOutput(stderr)
		command := fs.String("command", "", "stdio command")
		argsCSV := fs.String("args", "", "comma-separated command arguments")
		urlFlag := fs.String("url", "", "streamable HTTP URL")
		enabled := fs.Bool("enabled", true, "enable or disable MCP")
		nameFlag := fs.String("name", "", "MCP server name")
		var envRefFlags stringSliceFlag
		fs.Var(&envRefFlags, "env-ref", "environment secret reference KEY=REF (repeatable)")
		subArgs := args[1:]
		positional := ""
		if len(subArgs) > 0 && !strings.HasPrefix(subArgs[0], "-") {
			positional = subArgs[0]
			subArgs = subArgs[1:]
		}
		if err := fs.Parse(subArgs); err != nil {
			return 2
		}
		name := strings.TrimSpace(*nameFlag)
		if name == "" {
			name = strings.TrimSpace(positional)
		}
		if name == "" && fs.NArg() > 0 {
			name = fs.Arg(0)
		}
		if name == "" || (strings.TrimSpace(*command) == "" && strings.TrimSpace(*urlFlag) == "") {
			fmt.Fprintln(stderr, "usage: opskit profile set-mcp <name> (--command <cmd> | --url <url>) [--args <csv>] [--env-ref KEY=REF ...] [--enabled=true|false]")
			return 2
		}
		var envRefs map[string]string
		if len(envRefFlags) > 0 {
			envRefs = make(map[string]string, len(envRefFlags))
			for _, rawRef := range envRefFlags {
				k, v, ok := strings.Cut(rawRef, "=")
				k = strings.TrimSpace(k)
				v = strings.TrimSpace(v)
				if !ok || k == "" || v == "" {
					fmt.Fprintf(stderr, "opskit profile set-mcp: invalid --env-ref %q (expected KEY=REF)\n", rawRef)
					return 2
				}
				envRefs[k] = v
			}
		}
		var mcpArgs []string
		for _, a := range strings.Split(*argsCSV, ",") {
			if t := strings.TrimSpace(a); t != "" {
				mcpArgs = append(mcpArgs, t)
			}
		}
		en := *enabled
		spec := formats.MCPServerSpec{
			Command: strings.TrimSpace(*command),
			Args:    mcpArgs,
			URL:     strings.TrimSpace(*urlFlag),
			EnvRefs: envRefs,
			Enabled: &en,
		}
		if err := svc.SetMCP(name, spec); err != nil {
			fmt.Fprintf(stderr, "opskit profile set-mcp: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "updated mcp %s\n", name)
		return 0

	default:
		fmt.Fprintf(stderr, "opskit profile: unknown subcommand %q\n", args[0])
		return 2
	}
}
