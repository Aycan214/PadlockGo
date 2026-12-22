package main

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Someone who downloads padlockgo.exe and double-clicks it should be able to
// type `padlockgo` in any terminal afterwards: `padlockgo install` copies the
// binary to a per-user folder and puts that folder on the user's PATH (no
// administrator rights). Double-clicking offers it once.

// runInstall installs the running binary for the current user.
func runInstall() int {
	dir, err := installDir()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		return exitError
	}
	if err := installBinary(dir); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		return exitError
	}
	return exitOK
}

// copySelf copies the running executable to dir/name, unless it already
// runs from there.
func copySelf(dir, name string) (string, error) {
	self, err := os.Executable()
	if err != nil {
		return "", err
	}
	if resolved, err := filepath.EvalSymlinks(self); err == nil {
		self = resolved
	}
	dest := filepath.Join(dir, name)
	if strings.EqualFold(filepath.Clean(self), filepath.Clean(dest)) {
		return dest, nil
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	data, err := os.ReadFile(self)
	if err != nil {
		return "", err
	}
	// Write next to the destination and rename, so a PadlockGo that is running
	// from there (an older version) doesn't block the update halfway.
	tmp := dest + ".new"
	if err := os.WriteFile(tmp, data, 0o755); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, dest); err != nil {
		os.Remove(tmp)
		return "", fmt.Errorf("could not replace %s (close any running PadlockGo and try again): %w", dest, err)
	}
	return dest, nil
}

// onPath reports whether dir is one of the PATH entries of this process.
func onPath(dir string) bool {
	for _, p := range filepath.SplitList(os.Getenv("PATH")) {
		if p != "" && strings.EqualFold(filepath.Clean(p), filepath.Clean(dir)) {
			return true
		}
	}
	return false
}

// offerInstall asks a double-clicked PadlockGo, once, to add itself to the
// command line.
func offerInstall() {
	dir, err := installDir()
	if err != nil || onPath(dir) || !installSupported || os.Getenv("CI") != "" {
		return
	}
	marker := ""
	if cfg, err := os.UserConfigDir(); err == nil {
		marker = filepath.Join(cfg, "padlockgo", "install-offered")
		if _, err := os.Stat(marker); err == nil {
			return
		}
	}
	fmt.Print("Add PadlockGo to the command line, so `padlockgo example.com` works in any terminal?\n" +
		"(copies it to " + dir + " and adds that folder to your user PATH; no admin rights) [Y/n] ")
	answer, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	switch strings.ToLower(strings.TrimSpace(answer)) {
	case "", "y", "yes", "e", "evet":
		if err := installBinary(dir); err != nil {
			fmt.Fprintf(os.Stderr, "Could not install: %v\n", err)
		}
	default:
		fmt.Println("Skipped. Run `padlockgo install` any time to do it later.")
	}
	if marker != "" {
		_ = os.MkdirAll(filepath.Dir(marker), 0o755)
		_ = os.WriteFile(marker, nil, 0o644)
	}
	fmt.Println()
}
