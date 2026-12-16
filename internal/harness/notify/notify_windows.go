//go:build windows

package notify

import (
	"context"
	"fmt"
	"strings"

	"github.com/hive-controls/ops-kit/internal/redact"
)

const staticPSScript = `$t = [System.Security.SecurityElement]::Escape($env:OPSKIT_NOTIFY_TITLE)
$b = [System.Security.SecurityElement]::Escape($env:OPSKIT_NOTIFY_BODY)
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] > $null
[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] > $null
$xml = New-Object Windows.Data.Xml.Dom.XmlDocument
$xml.LoadXml("<toast><visual><binding template='ToastText02'><text id='1'>$t</text><text id='2'>$b</text></binding></visual></toast>")
$toast = [Windows.UI.Notifications.ToastNotification]::new($xml)
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('ops-kit').Show($toast)`

func platformAvailable(lookPath func(string) (string, error)) bool {
	_, err := lookPath("powershell")
	return err == nil
}

func platformNotify(ctx context.Context, execFn ExecFunc, title, body string) error {
	env := []string{
		"OPSKIT_NOTIFY_TITLE=" + title,
		"OPSKIT_NOTIFY_BODY=" + body,
	}
	out, err := execFn(
		ctx,
		"powershell",
		env,
		"-NoProfile",
		"-NonInteractive",
		"-Command",
		staticPSScript,
	)
	if err != nil {
		detail := strings.TrimSpace(redact.DLP(string(out)))
		if detail != "" {
			return fmt.Errorf("notify windows: %w: %s", err, detail)
		}
		return fmt.Errorf("notify windows: %w", err)
	}
	return nil
}
