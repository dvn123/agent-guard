// Command agent-guard is the Agent Guard hook and diagnostics binary.
package main

import (
	"os"

	"github.com/dvn123/agent-guard/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}
