package autostart

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func entryPath() (string, error) {
	dir, err := os.UserConfigDir()
	return filepath.Join(dir, "autostart", "LabRemote.desktop"), err
}

func entryData(exe string) (string, error) {
	if strings.ContainsAny(exe, "\r\n") {
		return "", fmt.Errorf("启动路径不能包含换行符")
	}
	// Exec 先解析桌面文件转义，再解析双引号内的参数和百分号字段。
	arg := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "$", `\$`, "`", "\\`", "%", "%%").Replace(exe)
	arg = strings.ReplaceAll(arg, `\`, `\\`)
	return "[Desktop Entry]\nType=Application\nName=LabRemote\nExec=\"" + arg + "\"\n", nil
}
