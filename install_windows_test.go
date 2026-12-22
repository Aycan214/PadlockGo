//go:build windows

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/windows/registry"
)

// The PATH update runs on a throwaway key, never the user's Environment.
func TestAddPathEntry(t *testing.T) {
	name := fmt.Sprintf(`Software\padlockgo-test-%d`, time.Now().UnixNano())
	k, _, err := registry.CreateKey(registry.CURRENT_USER, name, registry.ALL_ACCESS)
	if err != nil {
		t.Skipf("registry not writable: %v", err)
	}
	defer registry.DeleteKey(registry.CURRENT_USER, name)
	defer k.Close()
	if err := k.SetExpandStringValue("Path", `%USERPROFILE%\bin;C:\Tools\`); err != nil {
		t.Fatal(err)
	}
	dir := `C:\Users\x\AppData\Local\Programs\padlockgo`
	if added, err := addPathEntry(k, dir); err != nil || !added {
		t.Fatalf("first add: %v %v", added, err)
	}
	if added, err := addPathEntry(k, dir+`\`); err != nil || added {
		t.Fatalf("second add must be a no-op: %v %v", added, err)
	}
	got, typ, _ := k.GetStringValue("Path")
	if got != `%USERPROFILE%\bin;C:\Tools\;`+dir || typ != registry.EXPAND_SZ {
		t.Errorf("Path = %q (type %d)", got, typ)
	}
}

func TestCopySelf(t *testing.T) {
	dir := t.TempDir()
	dest, err := copySelf(filepath.Join(dir, "Programs", "padlockgo"), "padlockgo.exe")
	if err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(dest); err != nil || st.Size() == 0 {
		t.Errorf("copy missing: %v", err)
	}
}
