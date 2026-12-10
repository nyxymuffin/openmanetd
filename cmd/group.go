package cmd

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/openmanet/openmanetd/internal/groupkey"
	"github.com/openmanet/openmanetd/internal/meshgroup"
	"github.com/spf13/cobra"
)

// groupCmd puts a group on a node from the shell, for testing ESP group
// keying and MIND before the web UI has a group page. It works on the
// group key store directly; a running openmanetd picks the change up on
// restart. No subcommand prints the CAK: create prints the share code
// once, and the code is the only way to copy the key to another node.
var groupCmd = &cobra.Command{ //nolint:gochecknoglobals // cobra command
	Use:   "group",
	Short: "Create, import, show or clear this node's group key",
	Long: `Manage the node's group key in ` + meshgroup.DefaultStoreDir + `/group.json.

A node holds at most one group. A node with no group is in the mesh-wide
default. Restart openmanetd after a change:

  /etc/init.d/openmanetd restart`,
}

func init() {
	groupCmd.PersistentFlags().String("dir", meshgroup.DefaultStoreDir, "group key store directory")

	groupCmd.AddCommand(&cobra.Command{
		Use:          "create NAME",
		Short:        "Create a group with a new key and print its share code once",
		SilenceUsage: true,
		Args:         cobra.ExactArgs(1),
		RunE: func(c *cobra.Command, args []string) error {
			return runGroupCreate(c, groupStore(c), args[0])
		},
	})
	groupCmd.AddCommand(&cobra.Command{
		Use:          "import CODE",
		Short:        "Store the group from a share code made on another node",
		SilenceUsage: true,
		Args:         cobra.ExactArgs(1),
		RunE: func(c *cobra.Command, args []string) error {
			return runGroupImport(c, groupStore(c), args[0])
		},
	})
	groupCmd.AddCommand(&cobra.Command{
		Use:          "show",
		Short:        "Show the stored group's name, ID and key fingerprint",
		SilenceUsage: true,
		Args:         cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			return runGroupShow(c, groupStore(c))
		},
	})
	groupCmd.AddCommand(&cobra.Command{
		Use:          "clear",
		Short:        "Delete the stored group; the node returns to the mesh-wide default",
		SilenceUsage: true,
		Args:         cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			return runGroupClear(c, groupStore(c))
		},
	})

	rootCmd.AddCommand(groupCmd)
}

func groupStore(c *cobra.Command) *meshgroup.Store {
	dir, err := c.Flags().GetString("dir")
	if err != nil || dir == "" {
		dir = meshgroup.DefaultStoreDir
	}

	return meshgroup.NewStore(dir)
}

// errGroupStored stops create and import from replacing a group by
// accident: replacing the CAK cuts the node off from its group.
var errGroupStored = errors.New("a group is already stored; run 'openmanetd group clear' first") //nolint:gochecknoglobals // sentinel error

func ensureNoGroup(store *meshgroup.Store) error {
	rec, err := store.Load()

	switch {
	case err == nil:
		return fmt.Errorf("%w (current group %q)", errGroupStored, rec.Name)
	case errors.Is(err, meshgroup.ErrNotFound):
		return nil
	default:
		return fmt.Errorf("read group store: %w", err)
	}
}

func runGroupCreate(c *cobra.Command, store *meshgroup.Store, name string) error {
	if err := ensureNoGroup(store); err != nil {
		return err
	}

	rec, err := meshgroup.NewRecord(name, rand.Reader, time.Now())
	if err != nil {
		return fmt.Errorf("create group: %w", err)
	}

	host, _ := os.Hostname() // display only; an empty hostname is allowed
	if len(host) > groupkey.MaxHostnameLen {
		host = host[:groupkey.MaxHostnameLen]
	}

	code, err := groupkey.Encode(host, rec)
	if err != nil {
		return fmt.Errorf("encode share code: %w", err)
	}

	if err := store.Save(rec); err != nil {
		return fmt.Errorf("save group: %w", err)
	}

	out := c.OutOrStdout()
	printGroup(out, rec)
	fmt.Fprintln(out, "")
	fmt.Fprintln(out, "Share code (shown once; it carries the group key, keep it private):")
	fmt.Fprintln(out, code)
	fmt.Fprintln(out, "")
	fmt.Fprintln(out, "On each other node: openmanetd group import <code>")
	fmt.Fprintln(out, "Restart openmanetd to use the group: /etc/init.d/openmanetd restart")

	return nil
}

func runGroupImport(c *cobra.Command, store *meshgroup.Store, code string) error {
	if err := ensureNoGroup(store); err != nil {
		return err
	}

	p, err := groupkey.Decode(code)
	if err != nil {
		return fmt.Errorf("import group: %w", err)
	}

	if err := store.Save(p.Group); err != nil {
		return fmt.Errorf("save group: %w", err)
	}

	out := c.OutOrStdout()
	printGroup(out, p.Group)

	if p.SourceHostname != "" {
		fmt.Fprintf(out, "From:        %s\n", p.SourceHostname)
	}

	fmt.Fprintln(out, "Restart openmanetd to use the group: /etc/init.d/openmanetd restart")

	return nil
}

func runGroupShow(c *cobra.Command, store *meshgroup.Store) error {
	rec, err := store.Load()
	if errors.Is(err, meshgroup.ErrNotFound) {
		fmt.Fprintln(c.OutOrStdout(), "No group stored; this node is in the mesh-wide default.")

		return nil
	}

	if err != nil {
		return fmt.Errorf("read group store: %w", err)
	}

	printGroup(c.OutOrStdout(), rec)

	return nil
}

func runGroupClear(c *cobra.Command, store *meshgroup.Store) error {
	if err := store.Delete(); err != nil {
		return fmt.Errorf("clear group: %w", err)
	}

	fmt.Fprintln(c.OutOrStdout(), "Group cleared; this node is in the mesh-wide default.")
	fmt.Fprintln(c.OutOrStdout(), "Restart openmanetd to apply: /etc/init.d/openmanetd restart")

	return nil
}

// printGroup writes everything about rec except the key itself.
func printGroup(out io.Writer, rec meshgroup.Record) {
	id, err := rec.ID()

	idText := id.String()
	if err != nil {
		idText = "invalid"
	}

	fmt.Fprintf(out, "Group:       %s\n", rec.Name)
	fmt.Fprintf(out, "ID:          %s\n", idText)
	fmt.Fprintf(out, "Fingerprint: %s\n", groupkey.Fingerprint(rec.CAK))
	fmt.Fprintf(out, "Enabled:     %t\n", rec.Enabled)

	if !rec.CreatedAt.IsZero() {
		fmt.Fprintf(out, "Created:     %s\n", rec.CreatedAt.UTC().Format(time.RFC3339))
	}
}
