package main

import (
	"context"
	"fmt"
	"io"
	"time"
)

// healthcheckTimeout stays under the timeout of the health check of
// deployments/docker/compose.yaml.
const healthcheckTimeout = 4 * time.Second

// runCommand runs a sub-command of the Manager binary and returns its exit
// status.
func runCommand(args []string, stdout, stderr io.Writer, load func() (Config, error)) int {
	command := ""
	if len(args) == 1 {
		command = args[0]
	}
	if command != "polkit-rule" && command != "healthcheck" {
		fmt.Fprintln(stderr, "usage: monoops [polkit-rule | healthcheck]")
		fmt.Fprintln(stderr, "  polkit-rule  print the polkit rule of systemd_manageable_units for "+polkitRuleFile)
		fmt.Fprintln(stderr, "  healthcheck  ask the running Manager whether it answers")
		return 2
	}
	config, err := load()
	if err != nil {
		fmt.Fprintf(stderr, "configuration error: %v\n", err)
		return 1
	}
	if command == "healthcheck" {
		ctx, cancel := context.WithTimeout(context.Background(), healthcheckTimeout)
		defer cancel()
		if err := checkHealth(ctx, config); err != nil {
			fmt.Fprintf(stderr, "healthcheck: %v\n", err)
			return 1
		}
		return 0
	}
	rule, err := polkitRule(config.ManageableUnits)
	if err != nil {
		fmt.Fprintf(stderr, "polkit rule: %v\n", err)
		return 1
	}
	if _, err := io.WriteString(stdout, rule); err != nil {
		fmt.Fprintf(stderr, "write the rule: %v\n", err)
		return 1
	}
	return 0
}
