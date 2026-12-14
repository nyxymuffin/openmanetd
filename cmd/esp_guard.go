/*
Copyright © 2026 OpenMANET

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.
*/
package cmd

import (
	"fmt"

	"github.com/openmanet/openmanetd/internal/config"
	"github.com/openmanet/openmanetd/internal/espgroup"
	"github.com/openmanet/openmanetd/internal/macsecgroup"
	"github.com/openmanet/openmanetd/internal/network"
	"github.com/openmanet/openmanetd/internal/openmanet"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

// espGuardMeshSection is the UCI network section of the mesh interface,
// whose ipaddr the guard lets the node reach itself on.
const espGuardMeshSection = "ahwlan"

// espGuardCmd installs the ESP boot guard. An init script runs it before
// the network comes up; see espgroup.GuardPolicies.
var espGuardCmd = &cobra.Command{ //nolint:gochecknoglobals
	Use:   "esp-guard",
	Short: "Block mesh IP traffic until the ESP group starts",
	Long: `Install the ESP boot guard: kernel policies that block IP traffic to and
from mesh nodes until openmanetd's ESP group daemon starts and replaces them.

Run it once at boot, before the network starts. It does nothing when no group
is stored or the group is turned off. Without it a node sends and accepts mesh
traffic in clear between boot and the start of ESP.

If ESP never starts the guard stays and the node has no mesh IP (fail-closed).
MIND, batman-adv and the node's own AP and Ethernet still work. Turning the
group off in Settings > Groups removes the guard.`,
	Args: cobra.NoArgs,
	RunE: runESPGuard,
}

func init() {
	rootCmd.AddCommand(espGuardCmd)
}

func runESPGuard(cmd *cobra.Command, _ []string) error {
	cmd.SilenceUsage = true

	cfg := config.NewWithoutWatch(viper.GetViper())

	var meshAddr string
	if v, ok := network.NewUCINetworkConfigReader().Get("network", espGuardMeshSection, "ipaddr"); ok && len(v) > 0 {
		meshAddr = v[0]
	}

	g, ok, err := openmanet.PlanESPGuard(cfg, macsecgroup.NewStore(macsecgroup.DefaultStoreDir), meshAddr)
	if err != nil {
		return err
	}

	if !ok {
		fmt.Fprintln(cmd.OutOrStdout(), "esp-guard: no group enabled; nothing to guard")

		return nil
	}

	if err := espgroup.InstallGuard(g); err != nil {
		return fmt.Errorf("esp-guard: %w", err)
	}

	local := "unknown"
	if g.Local.IsValid() {
		local = g.Local.String()
	}

	fmt.Fprintf(cmd.OutOrStdout(), "esp-guard: mesh IP to and from %s blocked until ESP starts (mesh %s, self %s)\n",
		g.Block, g.Mesh, local)

	return nil
}
