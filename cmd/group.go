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

// maxCodeInput bounds how much import reads from stdin. A share code is
// under 250 characters; groupkey.Decode refuses anything over 1024.
const maxCodeInput = 4096

// errGroupStored stops create and import from replacing a group by
// accident: replacing the CAK cuts the node off from its group.
var errGroupStored = errors.New("a group is already stored; run 'openmanetd group clear' first") //nolint:gochecknoglobals // sentinel error

func init() {
	rootCmd.AddCommand(NewGroupCommand())
}

// NewGroupCommand builds the `group` command tree. It puts a group on a
// node from the shell, for testing ESP group keying and MIND before the
// web UI has a group page. It works on the group key store directly; a
// running openmanetd's MIND picks the change up within five seconds. No subcommand
// prints the CAK: create prints the share code once, and the code is the
// only way to copy the key to another node.
func NewGroupCommand() *cobra.Command {
	group := &cobra.Command{
		Use:   "group",
		Short: "Create, import, show or clear this node's group key",
		Long: `Manage the node's group key in ` + meshgroup.DefaultStoreDir + `/group.json.

A node holds at most one group. A node with no group is in the mesh-wide
default. A running openmanetd's MIND picks a change up within five seconds;
no restart is needed.

To change a group's key, run 'group clear' and then 'group import' (or
'group create') on each member. The cleared record is kept
in previous.json, and MIND opens frames sealed with it for 21 minutes after
the clear, so members can change over one at a time.`,
	}

	group.PersistentFlags().String("dir", meshgroup.DefaultStoreDir, "group key store directory")

	group.AddCommand(&cobra.Command{
		Use:          "create NAME",
		Short:        "Create a group with a new key and print its share code once",
		SilenceUsage: true,
		Args:         cobra.ExactArgs(1),
		RunE: func(c *cobra.Command, args []string) error {
			return runGroupCreate(c, groupStore(c), args[0])
		},
	})
	group.AddCommand(&cobra.Command{
		Use:   "import [CODE | -]",
		Short: "Store the group from a share code made on another node",
		Long: `Store the group from a share code made on another node.

Give the code on standard input (preferred), so the key stays out of the
process list and the shell history:

  openmanetd group import < code.txt
  openmanetd group import          (paste the code, then Ctrl-D)

A CODE argument also works, but anyone on the node can read it with ps
while the command runs, and the shell may save it in its history.`,
		SilenceUsage: true,
		Args:         cobra.MaximumNArgs(1),
		RunE: func(c *cobra.Command, args []string) error {
			code, err := shareCode(c, args)
			if err != nil {
				return err
			}

			return runGroupImport(c, groupStore(c), code)
		},
	})
	group.AddCommand(&cobra.Command{
		Use:          "show",
		Short:        "Show the stored group's name, ID and key fingerprint",
		SilenceUsage: true,
		Args:         cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			return runGroupShow(c, groupStore(c))
		},
	})
	group.AddCommand(&cobra.Command{
		Use:          "clear",
		Short:        "Delete the stored group; the node returns to the mesh-wide default",
		SilenceUsage: true,
		Args:         cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			return runGroupClear(c, groupStore(c))
		},
	})

	return group
}

func groupStore(c *cobra.Command) *meshgroup.Store {
	dir, err := c.Flags().GetString("dir")
	if err != nil || dir == "" {
		dir = meshgroup.DefaultStoreDir
	}

	return meshgroup.NewStore(dir)
}

// shareCode returns the CODE argument, or reads the code from stdin when
// there is no argument or it is "-". Decode trims the whitespace.
func shareCode(c *cobra.Command, args []string) (string, error) {
	if len(args) == 1 && args[0] != "-" {
		return args[0], nil
	}

	data, err := io.ReadAll(io.LimitReader(c.InOrStdin(), maxCodeInput))
	if err != nil {
		return "", fmt.Errorf("read share code: %w", err)
	}

	return string(data), nil
}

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

// createGroup stores rec unless a group is stored. The Load in
// ensureNoGroup names the current group and catches a corrupt store;
// Store.Create closes the race with another process doing the same.
func createGroup(store *meshgroup.Store, rec meshgroup.Record) error {
	if err := store.Create(rec); err != nil {
		if errors.Is(err, meshgroup.ErrExists) {
			return errGroupStored
		}

		return fmt.Errorf("save group: %w", err)
	}

	return nil
}

// shareHostname is this node's hostname as a share code carries it:
// printable ASCII, at most groupkey.MaxHostnameLen characters.
func shareHostname(host string) string {
	host = groupkey.SanitizeHostname(host)
	if len(host) > groupkey.MaxHostnameLen {
		host = host[:groupkey.MaxHostnameLen]
	}

	return host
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

	code, err := groupkey.Encode(shareHostname(host), rec)
	if err != nil {
		return fmt.Errorf("encode share code: %w", err)
	}

	if err := createGroup(store, rec); err != nil {
		return err
	}

	out := c.OutOrStdout()
	printGroup(out, rec)
	fmt.Fprintln(out, "")
	fmt.Fprintln(out, "Share code (shown once; it carries the group key, keep it private):")
	fmt.Fprintln(out, code)
	fmt.Fprintln(out, "")
	fmt.Fprintln(out, "On each other node, save the code to a file and run:")
	fmt.Fprintln(out, "  openmanetd group import < code.txt")
	fmt.Fprintln(out, "or run 'openmanetd group import', paste the code and press Ctrl-D.")
	fmt.Fprintln(out, "MIND moves to the group within five seconds; no restart is needed.")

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

	if err := createGroup(store, p.Group); err != nil {
		return err
	}

	out := c.OutOrStdout()
	printGroup(out, p.Group)

	if p.SourceHostname != "" {
		// Decode has already replaced anything outside printable ASCII.
		fmt.Fprintf(out, "From:        %s\n", p.SourceHostname)
	}

	fmt.Fprintln(out, "MIND moves to the group within five seconds; no restart is needed.")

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
	fmt.Fprintln(c.OutOrStdout(), "MIND moves to mesh scope within five seconds; no restart is needed.")
	fmt.Fprintln(c.OutOrStdout(), "MIND keeps opening the old key's frames for 21 minutes after the clear, so members can change over one at a time.")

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
