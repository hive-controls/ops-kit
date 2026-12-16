package notify_test

import (
	"context"
	"errors"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/hive-controls/ops-kit/internal/harness"
	"github.com/hive-controls/ops-kit/internal/harness/notify"
)

func TestKindAndAvailable(t *testing.T) {
	ctx := context.Background()
	ad := notify.New()
	if ad.Kind() != "notify" {
		t.Fatalf("Kind() = %q, want notify", ad.Kind())
	}

	ad.LookPath = func(string) (string, error) { return "/usr/bin/helper", nil }
	wantAvail := runtime.GOOS == "darwin" || runtime.GOOS == "linux" || runtime.GOOS == "windows"
	if got := ad.Available(ctx); got != wantAvail {
		t.Fatalf("Available() = %v, want %v on %s", got, wantAvail, runtime.GOOS)
	}

	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if ad.Available(cancelled) {
		t.Fatal("expected Available() == false on cancelled ctx")
	}

	ad.LookPath = func(string) (string, error) { return "", errors.New("missing") }
	if ad.Available(ctx) {
		t.Fatal("expected Available() == false when OS binary missing")
	}
}

func TestSanitizeControlsDLPAndCaps(t *testing.T) {
	fakeTok := "ghp_" + "1234567890abcdefghijklmnop"
	rawTitle := "Alert\r\n\t\x00\x1b" + fakeTok + " " + strings.Repeat("é", 100)
	rawBody := "Line1\nLine2\r\n\x7f" + fakeTok + " " + strings.Repeat("界", 250)

	title, body, err := notify.Sanitize(rawTitle, rawBody)
	if err != nil {
		t.Fatalf("Sanitize() err = %v", err)
	}
	if strings.Contains(title, fakeTok) || strings.Contains(body, fakeTok) {
		t.Fatalf("DLP failed to scrub token: title=%q body=%q", title, body)
	}
	if !strings.Contains(title, "[REDACTED_TOKEN]") || !strings.Contains(body, "[REDACTED_TOKEN]") {
		t.Fatalf("expected [REDACTED_TOKEN] marker: title=%q body=%q", title, body)
	}
	for _, field := range []string{title, body} {
		for _, r := range field {
			if r < 0x20 || r == 0x7f {
				t.Fatalf("control character %U survived sanitization in %q", r, field)
			}
		}
	}
	if utf8.RuneCountInString(title) > notify.MaxTitleRunes {
		t.Fatalf("title rune count %d exceeds %d", utf8.RuneCountInString(title), notify.MaxTitleRunes)
	}
	if utf8.RuneCountInString(body) > notify.MaxBodyRunes {
		t.Fatalf("body rune count %d exceeds %d", utf8.RuneCountInString(body), notify.MaxBodyRunes)
	}

	if gotTitle, gotBody, err := notify.Sanitize("\x00\r\n  ", "hello"); err != nil || gotTitle != "ops-kit" || gotBody != "hello" {
		t.Fatalf("empty title neutralization got (%q, %q, %v)", gotTitle, gotBody, err)
	}
	if _, _, err := notify.Sanitize("ok", "\x00\r\n\t   "); err == nil {
		t.Fatal("expected empty/control-only body to be rejected")
	}
}

func TestWakeInjectionPayloads(t *testing.T) {
	ctx := context.Background()
	payloads := []struct {
		name  string
		title string
		body  string
	}{
		{
			name:  "applescript_quote_escape",
			title: `"; do shell script "id"`,
			body:  `hello "; do shell script "rm -rf /"`,
		},
		{
			name:  "backtick_and_subshell",
			title: "`whoami`",
			body:  "$(calc) && `id`",
		},
		{
			name:  "leading_dash_flags",
			title: "-e 'evil'",
			body:  "--urgency=critical -u low",
		},
		{
			name:  "xml_metachars",
			title: `<script>&"`,
			body:  `</text><command>calc</command>`,
		},
	}

	for _, tc := range payloads {
		t.Run(tc.name, func(t *testing.T) {
			var gotName string
			var gotEnv []string
			var gotArgs []string

			ad := notify.New()
			ad.Exec = func(_ context.Context, name string, env []string, args ...string) ([]byte, error) {
				gotName = name
				gotEnv = append([]string(nil), env...)
				gotArgs = append([]string(nil), args...)
				return nil, nil
			}

			err := ad.Notify(ctx, tc.title, tc.body)
			switch runtime.GOOS {
			case "darwin":
				if err != nil {
					t.Fatalf("Notify() err = %v", err)
				}
				want := []string{
					"-e", "on run {ttl, msg}",
					"-e", "display notification msg with title ttl",
					"-e", "end run",
					"--", tc.title, tc.body,
				}
				if gotName != "osascript" || !reflect.DeepEqual(gotArgs, want) {
					t.Fatalf("got (%q, %v), want (osascript, %v)", gotName, gotArgs, want)
				}
				if len(gotEnv) != 0 {
					t.Fatalf("unexpected env %v", gotEnv)
				}
			case "linux":
				if err != nil {
					t.Fatalf("Notify() err = %v", err)
				}
				want := []string{"--", tc.title, tc.body}
				if gotName != "notify-send" || !reflect.DeepEqual(gotArgs, want) {
					t.Fatalf("got (%q, %v), want (notify-send, %v)", gotName, gotArgs, want)
				}
			case "windows":
				if err != nil {
					t.Fatalf("Notify() err = %v", err)
				}
				if gotName != "powershell" {
					t.Fatalf("got name %q, want powershell", gotName)
				}
				if len(gotArgs) != 4 || gotArgs[0] != "-NoProfile" || gotArgs[1] != "-NonInteractive" || gotArgs[2] != "-Command" {
					t.Fatalf("unexpected powershell flags: %v", gotArgs)
				}
				if strings.Contains(gotArgs[3], tc.title) || strings.Contains(gotArgs[3], tc.body) {
					t.Fatalf("powershell -Command must be static without interpolated payload: %s", gotArgs[3])
				}
				wantEnv := []string{
					"OPSKIT_NOTIFY_TITLE=" + tc.title,
					"OPSKIT_NOTIFY_BODY=" + tc.body,
				}
				if !reflect.DeepEqual(gotEnv, wantEnv) {
					t.Fatalf("env = %v, want %v", gotEnv, wantEnv)
				}
			default:
				if err == nil {
					t.Fatalf("expected unsupported OS error on %s", runtime.GOOS)
				}
			}
		})
	}
}

func TestWakeDerivesTitleAndScrubsErrors(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" && runtime.GOOS != "windows" {
		t.Skip("unsupported test OS")
	}

	ctx := context.Background()
	fakeTok := "ghp_" + "1234567890abcdefghijklmnop"

	ad := notify.New()
	ad.Exec = func(_ context.Context, _ string, _ []string, _ ...string) ([]byte, error) {
		return []byte("notify failed token=" + fakeTok), errors.New("exit 1")
	}

	err := ad.Wake(ctx, harness.WakePayload{
		Runtime: "notify",
		SeatID:  "seat-alpha",
		Message: "check build",
	})
	if err == nil {
		t.Fatal("expected error from Exec failure")
	}
	if strings.Contains(err.Error(), fakeTok) {
		t.Fatalf("secret leaked in notify error: %v", err)
	}
}
