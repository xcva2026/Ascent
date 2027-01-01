// Smoke client: proves the Go SDK can talk to a real console in CI.
package main

import (
	"context"
	"fmt"
	"os"

	lowhunt "lowhunt/sdk"
)

func main() {
	base := os.Getenv("LOWHUNT_BASE")
	if base == "" {
		base = "http://127.0.0.1:8808"
	}
	client := lowhunt.New(base)
	if token := os.Getenv("LOWHUNT_TOKEN"); token != "" {
		client = client.WithToken(token)
	}
	meta, err := client.Meta(context.Background())
	if err != nil {
		fmt.Fprintln(os.Stderr, "meta:", err)
		os.Exit(1)
	}
	fmt.Printf("go-sdk: lowhunt %s · %d checks\n", meta.Version, meta.Checks)
	if meta.Checks < 60 {
		fmt.Fprintln(os.Stderr, "unexpectedly small catalogue")
		os.Exit(1)
	}
}
