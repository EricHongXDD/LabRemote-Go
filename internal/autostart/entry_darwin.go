package autostart

import (
	"bytes"
	"encoding/xml"
	"os"
	"path/filepath"
)

const agentLabel = "io.github.EricHongXDD.LabRemote"

func entryPath() (string, error) {
	home, err := os.UserHomeDir()
	return filepath.Join(home, "Library", "LaunchAgents", agentLabel+".plist"), err
}

func entryData(exe string) (string, error) {
	var path bytes.Buffer
	if err := xml.EscapeText(&path, []byte(exe)); err != nil {
		return "", err
	}
	return `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>Label</key><string>` + agentLabel + `</string>
<key>LimitLoadToSessionType</key><string>Aqua</string>
<key>ProgramArguments</key><array><string>` + path.String() + `</string></array>
<key>RunAtLoad</key><true/>
</dict></plist>
`, nil
}
