//go:build windows

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const installSupported = true

// installDir is %LOCALAPPDATA%\Programs\certgate, where per-user programs live.
func installDir() (string, error) {
	base := os.Getenv("LOCALAPPDATA")
	if base == "" {
		return "", fmt.Errorf("LOCALAPPDATA is not set")
	}
	return filepath.Join(base, "Programs", "certgate"), nil
}

func installBinary(dir string) error {
	dest, err := copySelf(dir, "certgate.exe")
	if err != nil {
		return err
	}
	added, err := addToUserPath(dir)
	if err != nil {
		return fmt.Errorf("copied to %s, but could not add it to PATH: %w", dest, err)
	}
	fmt.Printf("Installed %s\n", dest)
	if added {
		fmt.Println("Added it to your user PATH. Open a new terminal (PowerShell or Command Prompt) and run:")
	} else {
		fmt.Println("It was already on your PATH. In any terminal, run:")
	}
	fmt.Println("  certgate path/to/migrations")
	fmt.Println("  certgate C:\\path\\to\\your-project")
	return nil
}

// addToUserPath appends dir to HKCU\Environment\Path and tells running
// programs.
func addToUserPath(dir string) (bool, error) {
	k, err := registry.OpenKey(registry.CURRENT_USER, `Environment`, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return false, err
	}
	defer k.Close()
	added, err := addPathEntry(k, dir)
	if added {
		broadcastEnvironmentChange()
	}
	return added, err
}

// addPathEntry appends dir to the key's Path value unless it is there,
// keeping the value's type so %VARIABLES% in it still expand.
func addPathEntry(k registry.Key, dir string) (bool, error) {
	current, valType, err := k.GetStringValue("Path")
	if err != nil && err != registry.ErrNotExist {
		return false, err
	}
	for _, p := range strings.Split(current, ";") {
		if strings.EqualFold(strings.TrimRight(strings.TrimSpace(p), `\`), strings.TrimRight(dir, `\`)) {
			return false, nil
		}
	}
	updated := dir
	if strings.TrimSpace(current) != "" {
		updated = strings.TrimRight(current, ";") + ";" + dir
	}
	if valType == registry.SZ {
		err = k.SetStringValue("Path", updated)
	} else {
		err = k.SetExpandStringValue("Path", updated)
	}
	return err == nil, err
}

// broadcastEnvironmentChange makes Explorer pick up the new PATH, so
// terminals opened from now on see it without signing out.
func broadcastEnvironmentChange() {
	env, _ := windows.UTF16PtrFromString("Environment")
	user32 := windows.NewLazySystemDLL("user32.dll")
	send := user32.NewProc("SendMessageTimeoutW")
	const hwndBroadcast, wmSettingChange, smtoAbortIfHung = 0xffff, 0x001A, 0x0002
	var result uintptr
	_, _, _ = send.Call(hwndBroadcast, wmSettingChange, 0, uintptr(unsafe.Pointer(env)), smtoAbortIfHung, 3000, uintptr(unsafe.Pointer(&result)))
}
