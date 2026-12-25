package main

import (
	"os"

	"github.com/alexno10/TerraTrack/internal/cli"
)

func main() {
	os.Exit(cli.Execute())
}
