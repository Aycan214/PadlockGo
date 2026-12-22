//go:build !windows

package main

import (
	"fmt"
	"os"
	"path/filepath"
)

// On macOS and Linux a binary is usually installed with Homebrew or moved to
// a folder on PATH by hand; certgate install puts it in ~/.local/bin.
const installSupported = false

func installDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".local", "bin"), nil
}

func installBinary(dir string) error {
	dest, err := copySelf(dir, "certgate")
	if err != nil {
		return err
	}
	fmt.Printf("Installed %s\n", dest)
	if !onPath(dir) {
		fmt.Printf("Add it to your PATH (for example in ~/.zshrc or ~/.bashrc):\n  export PATH=\"%s:$PATH\"\n", dir)
	}
	fmt.Println("Then run: certgate path/to/migrations")
	return nil
}
