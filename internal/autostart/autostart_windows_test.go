package autostart

import (
	"crypto/rand"
	"os"
	"testing"

	"golang.org/x/sys/windows/registry"
)

func TestRegistryPreference(t *testing.T) {
	// 仅操作临时测试键，不改动当前账户的真实启动项。
	path := `Software\LabRemote-Autostart-Test-` + rand.Text()
	t.Cleanup(func() { registry.DeleteKey(registry.CURRENT_USER, path) })
	for _, want := range []bool{false, true, true, false, false} {
		if err := register(path, want); err != nil {
			t.Fatal(err)
		}
		if got, err := registered(path); err != nil || got != want {
			t.Fatalf("registered() = %v, %v; want %v", got, err, want)
		}
		if want {
			key, err := registry.OpenKey(registry.CURRENT_USER, path, registry.QUERY_VALUE|registry.WOW64_64KEY)
			if err != nil {
				t.Fatal(err)
			}
			value, _, err := key.GetStringValue("LabRemote")
			key.Close()
			exe, exeErr := os.Executable()
			if err != nil || exeErr != nil || value != `"`+exe+`"` {
				t.Fatalf("启动命令无效：%q, %v, %v", value, err, exeErr)
			}
		}
	}
}
