// Command gen rebuilds internal/data/bundle.json.gz from the vendors' own
// files. With a folder as argument it reads them from there instead.
package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/Aycan214/padlockgo/internal/data"
	"github.com/Aycan214/padlockgo/internal/netguard"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "gen:", err)
		os.Exit(1)
	}
}

func run() error {
	f := netguard.NewFetcher(2*time.Minute, "padlockgo-gen")
	get := func(ctx context.Context, _, url string) ([]byte, error) {
		b, _, err := f.Get(ctx, url, 32<<20)
		return b, err
	}
	if len(os.Args) > 1 {
		get = func(_ context.Context, name, _ string) ([]byte, error) {
			return os.ReadFile(filepath.Join(os.Args[1], name))
		}
	}
	b, err := data.Build(context.Background(), get, time.Now())
	if err != nil {
		return err
	}
	raw, err := b.Encode()
	if err != nil {
		return err
	}
	out := "bundle.json.gz"
	if _, err := os.Stat("internal/data"); err == nil {
		out = "internal/data/bundle.json.gz"
	}
	if err := os.WriteFile(out, raw, 0o644); err != nil {
		return err
	}
	fmt.Printf("%s: %d roots, %d logs, %d CAs, %d KB\n", out, len(b.Roots), len(b.Logs), len(b.CAA), len(raw)>>10)
	return nil
}
