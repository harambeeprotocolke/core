// Command hb-stress is the Harambee stress test harness: multi-node mesh
// testing with fault injection, load generation, and convergence assertion.
package main

import (
	"fmt"
	"os"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: hb-stress <command>")
		fmt.Fprintln(os.Stderr, "commands: stress, stress-node, snapshots")
		os.Exit(1)
	}

	switch os.Args[1] {
	case "stress":
		if err := cmdStress(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
	case "stress-node":
		if err := cmdStressNode(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
	case "snapshots":
		if err := cmdSnapshots(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
	case "soak":
		if err := cmdSoak(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n", os.Args[1])
		os.Exit(1)
	}
}
