package main

import (
	"fmt"
	"github.com/AlgoQX/nixnetes/internal/cluster"
	"os"
)

func main() {
	if err := cluster.Run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "nixnetes:", err)
		os.Exit(1)
	}
}
