package policy

import "strings"

// launcherCommands start another program given among their arguments: Windows `start`, `runas`, Windows Terminal
// (`wt`), `conhost`, PowerShell's Start-Process (`saps`), `winpty`, `mintty` and BSD `script <file> <command>`. The
// analyser strips the launcher and its options and analyses the rest as a command, as it does after env or sudo.
var launcherCommands = map[string]bool{
	"start": true, "runas": true, "wt": true, "conhost": true, "start-process": true, "saps": true,
	"winpty": true, "mintty": true, "script": true,
}

// launcherValueOptions are the options of a launcher that take a value, so the value is not taken for the
// program. Other options are taken as switches.
var launcherValueOptions = map[string]map[string]bool{
	"start":   {"/d": true},
	"wt":      {"-w": true, "--window": true, "-p": true, "--profile": true, "-d": true, "--startingdirectory": true, "--title": true, "--tabcolor": true, "--colorscheme": true, "-s": true, "--size": true, "--pos": true},
	"conhost": {"--width": true, "--height": true, "--signal": true, "--server": true},
	"mintty":  {"-t": true, "--title": true, "-o": true, "--option": true, "-p": true, "--position": true, "-s": true, "--size": true, "-c": true, "--config": true, "-h": true, "--hold": true, "-i": true, "--icon": true, "-l": true, "--log": true, "-w": true, "--window": true, "--class": true, "-C": true, "-R": true},
	"script":  {"-t": true, "-F": true, "-T": true, "-I": true, "-O": true, "-B": true, "-E": true, "-m": true},
	"winpty":  {},
	"runas":   {},
}

// wtSubcommands are Windows Terminal's own words before the command it opens.
var wtSubcommands = map[string]bool{"new-tab": true, "nt": true, "split-pane": true, "sp": true, "focus-tab": true, "ft": true, "move-focus": true, "mf": true, ";": true}

// innerCommand returns the command that norm runs as a whole command line: the program a launcher starts, or what
// `cmd /c` and PowerShell's -Command run when it is given as several words (one word is a script:
// extractSubshellInline reads it). Only its first word, the command, has to resolve. found is false when norm runs
// no such command.
func innerCommand(norm string, args []string, ok []bool) (argv []string, argvOK []bool, found bool) {
	switch norm {
	case "cmd":
		for i, a := range args {
			if l := strings.ToLower(a); (l == "/c" || l == "/k") && len(args)-i > 2 {
				return args[i+1:], ok[i+1:], true
			}
		}
		return nil, nil, false
	case "pwsh", "powershell":
		for i, a := range args {
			if isPwshCommandParam(strings.ToLower(a)) && len(args)-i > 2 {
				return args[i+1:], ok[i+1:], true
			}
		}
		return nil, nil, false
	case "start-process", "saps":
		return startProcessCommand(args, ok, false)
	}
	if !launcherCommands[norm] {
		return nil, nil, false
	}
	values := launcherValueOptions[norm]
	rest := func(i int) ([]string, []bool, bool) {
		if i >= len(args) {
			return nil, nil, false
		}
		return args[i:], ok[i:], true
	}
	for i := 0; i < len(args); i++ {
		a, l := args[i], strings.ToLower(args[i])
		switch {
		case a == "--", norm == "mintty" && a == "-e":
			return rest(i + 1)
		case norm == "script" && (a == "--command" || strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.ContainsRune(a[1:], 'c')):
			return nil, nil, false // script -c "<command>" is a script word: extractSubshellInline's
		case values[l] || values[a]:
			i++ // the option's value
		case norm == "wt" && wtSubcommands[l], norm == "start" && a == "" && i == 0: // `start "" <program>`: a title
		case strings.HasPrefix(a, "-"), (norm == "start" || norm == "runas") && strings.HasPrefix(a, "/") && !strings.Contains(a[1:], "/"):
		default:
			if norm == "script" {
				i++ // BSD script <file> <command...>: the typescript file comes first
			}
			return rest(i)
		}
	}
	return nil, nil, false
}

// isPwshCommandParam reports pwsh's -Command parameter, by any prefix PowerShell accepts.
func isPwshCommandParam(l string) bool { return len(l) >= 2 && strings.HasPrefix("-command", l) }

// startProcessCommand reads Start-Process: the program is -FilePath or the first positional argument, and its
// arguments are -ArgumentList (-Args) or the second, split at commas and spaces as PowerShell passes them. From
// PowerShell's own reading (windows), an argument list is one command line the program splits (windowsArgv), and a
// parameter may be any unambiguous prefix.
func startProcessCommand(args []string, ok []bool, windows bool) ([]string, []bool, bool) {
	file, fileOK := "", true
	var list []string
	var listOK []bool
	addList := func(v string, vOK bool) {
		if windows {
			list = append(list, v)
			listOK = append(listOK, vOK)
			return
		}
		for _, f := range strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
			list = append(list, f)
			listOK = append(listOK, vOK)
		}
	}
	minPrefix := 3
	if windows {
		minPrefix = 2
	}
	positional := 0
	for i := 0; i < len(args); i++ {
		a, l := args[i], strings.ToLower(args[i])
		switch {
		case len(l) >= minPrefix && (strings.HasPrefix("-filepath", l) || l == "-path"):
			if i+1 < len(args) {
				file, fileOK = args[i+1], ok[i+1]
				i++
			}
		case len(l) >= minPrefix && (strings.HasPrefix("-argumentlist", l) || l == "-args"):
			if i+1 < len(args) {
				addList(args[i+1], ok[i+1])
				i++
			}
		case strings.HasPrefix(l, "-"):
			switch l {
			case "-wait", "-nonewwindow", "-passthru", "-usenewenvironment", "-loaduserprofile", "-whatif", "-confirm":
			default:
				i++ // -WorkingDirectory, -WindowStyle, -Verb, -Redirect*: a value follows
			}
		default:
			switch positional {
			case 0:
				file, fileOK = a, ok[i]
			case 1:
				addList(a, ok[i])
			}
			positional++
		}
	}
	if file == "" {
		return nil, nil, false
	}
	if windows {
		lineOK := true
		for _, k := range listOK {
			lineOK = lineOK && k
		}
		list = windowsArgv(strings.Join(list, " "))
		listOK = make([]bool, len(list))
		for i := range listOK {
			listOK[i] = lineOK
		}
	}
	return append([]string{file}, list...), append([]bool{fileOK}, listOK...), true
}
