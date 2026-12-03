//go:build darwin || linux

package autostart

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoginPreference(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	for _, want := range []bool{false, true, true, false, false} {
		if err := SetEnabled(want); err != nil {
			t.Fatal(err)
		}
		if got, err := Enabled(); err != nil || got != want {
			t.Fatalf("Enabled() = %v, %v; want %v", got, err, want)
		}
	}
}

func TestEnablePropagatesDirectoryError(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, nil, 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", file)
	t.Setenv("XDG_CONFIG_HOME", file)
	if err := SetEnabled(true); err == nil {
		t.Fatal("无法创建目录时应返回错误")
	}
}
