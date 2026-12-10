package cmd_test

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/openmanet/openmanetd/cmd"
	"github.com/openmanet/openmanetd/internal/groupkey"
	"github.com/openmanet/openmanetd/internal/meshgroup"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// runGroup runs `group args... --dir dir` with stdin and returns what it
// printed to stdout and stderr.
func runGroup(t *testing.T, dir, stdin string, args ...string) (string, error) {
	t.Helper()

	c := cmd.NewGroupCommand()

	var out bytes.Buffer

	c.SetOut(&out)
	c.SetErr(&out)
	c.SetIn(strings.NewReader(stdin))
	c.SetArgs(append(args, "--dir", dir))

	err := c.Execute()

	return out.String(), err
}

// storeDir is a fresh store directory that does not exist yet.
func storeDir(t *testing.T) string {
	t.Helper()

	return filepath.Join(t.TempDir(), "groupkeys")
}

// fixtureCode is a share code for group "Blue" exported by "alpha", with
// a recognizable key.
func fixtureCode(t *testing.T) (string, meshgroup.Record) {
	t.Helper()

	cak := make([]byte, meshgroup.CAKLen)
	for i := range cak {
		cak[i] = byte(0xa0 + i)
	}

	rec, err := meshgroup.NewRecord("Blue", bytes.NewReader(cak), time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC))
	require.NoError(t, err)

	code, err := groupkey.Encode("alpha", rec)
	require.NoError(t, err)

	return code, rec
}

// assertNoKey fails if out holds the key in any encoding a bug might
// print it in.
func assertNoKey(t *testing.T, out string, key meshgroup.CAK) {
	t.Helper()

	raw := key.Bytes()

	for _, leak := range []string{
		hex.EncodeToString(raw),
		strings.ToUpper(hex.EncodeToString(raw)),
		base64.StdEncoding.EncodeToString(raw),
		base64.RawStdEncoding.EncodeToString(raw),
		base64.URLEncoding.EncodeToString(raw),
		base64.RawURLEncoding.EncodeToString(raw),
		string(raw),
	} {
		assert.NotContains(t, out, leak)
	}
}

// shareCodeLine returns the one line of out that is a share code.
func shareCodeLine(t *testing.T, out string) string {
	t.Helper()

	var codes []string

	for line := range strings.Lines(out) {
		if strings.HasPrefix(line, groupkey.Prefix) {
			codes = append(codes, strings.TrimSpace(line))
		}
	}

	require.Len(t, codes, 1, "create prints the share code exactly once")

	return codes[0]
}

func TestGroupCreate(t *testing.T) {
	dir := storeDir(t)

	out, err := runGroup(t, dir, "", "create", "Blue")
	require.NoError(t, err)

	rec, err := meshgroup.NewStore(dir).Load()
	require.NoError(t, err)
	assert.Equal(t, "Blue", rec.Name)

	code := shareCodeLine(t, out)
	p, err := groupkey.Decode(code)
	require.NoError(t, err)
	assert.True(t, p.Group.CAK.Equal(rec.CAK), "the code carries the stored key")

	// The source hostname is printable ASCII and at most 63 characters,
	// however the node is named.
	assert.LessOrEqual(t, len(p.SourceHostname), groupkey.MaxHostnameLen)
	assert.Equal(t, groupkey.SanitizeHostname(p.SourceHostname), p.SourceHostname)

	assert.Contains(t, out, "Fingerprint: "+groupkey.Fingerprint(rec.CAK))
	assert.Contains(t, out, "group import < code.txt", "stdin is the documented way to import")
	assertNoKey(t, strings.Replace(out, code, "", 1), rec.CAK)
}

func TestGroupCreate_refusesWhenStored(t *testing.T) {
	dir := storeDir(t)

	_, err := runGroup(t, dir, "", "create", "Blue")
	require.NoError(t, err)

	before, err := meshgroup.NewStore(dir).Load()
	require.NoError(t, err)

	code, _ := fixtureCode(t)

	tests := map[string][]string{
		"create again": {"create", "Red"},
		"import":       {"import", code},
	}

	for name, args := range tests {
		t.Run(name, func(t *testing.T) {
			out, runErr := runGroup(t, dir, "", args...)
			require.Error(t, runErr)
			assert.Contains(t, runErr.Error(), "a group is already stored")
			assert.Contains(t, runErr.Error(), `"Blue"`)
			assert.NotContains(t, out, groupkey.Prefix)

			after, loadErr := meshgroup.NewStore(dir).Load()
			require.NoError(t, loadErr)
			assert.Equal(t, before, after, "the stored group is untouched")
		})
	}
}

func TestGroupCreate_refusesBadName(t *testing.T) {
	dir := storeDir(t)

	_, err := runGroup(t, dir, "", "create", "g56392")
	require.ErrorIs(t, err, meshgroup.ErrReservedID)

	_, err = meshgroup.NewStore(dir).Load()
	assert.ErrorIs(t, err, meshgroup.ErrNotFound, "nothing was stored")
}

func TestGroupCreate_corruptStore(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "group.json"), []byte(`{"cak":`), 0o600))

	for _, args := range [][]string{{"create", "Blue"}, {"import", "unused"}, {"show"}} {
		_, err := runGroup(t, dir, "", args...)
		require.ErrorIs(t, err, meshgroup.ErrCorrupt, args[0])
	}

	data, err := os.ReadFile(filepath.Join(dir, "group.json"))
	require.NoError(t, err)
	assert.Equal(t, `{"cak":`, string(data), "a corrupt store is reported, never overwritten")
}

func TestGroupImport(t *testing.T) {
	code, want := fixtureCode(t)

	tests := map[string]struct {
		args  []string
		stdin string
	}{
		"stdin":          {args: []string{"import"}, stdin: code + "\n"},
		"stdin dash":     {args: []string{"import", "-"}, stdin: "  " + code + "\r\n"},
		"argument":       {args: []string{"import", code}},
		"pasted, padded": {args: []string{"import"}, stdin: "\n\n" + code + "\n\n"},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			dir := storeDir(t)

			out, err := runGroup(t, dir, tc.stdin, tc.args...)
			require.NoError(t, err)

			got, err := meshgroup.NewStore(dir).Load()
			require.NoError(t, err)
			assert.Equal(t, want, got)

			assert.Contains(t, out, "Group:       Blue")
			assert.Contains(t, out, "From:        alpha")
			assert.Contains(t, out, "Fingerprint: "+groupkey.Fingerprint(want.CAK))
			assertNoKey(t, out, want.CAK)
		})
	}
}

func TestGroupImport_badCode(t *testing.T) {
	dir := storeDir(t)

	_, err := runGroup(t, dir, "not a code", "import")
	require.ErrorIs(t, err, groupkey.ErrNotGroupKey)

	_, err = runGroup(t, dir, "", "import")
	require.ErrorIs(t, err, groupkey.ErrNotGroupKey, "empty stdin")

	_, err = meshgroup.NewStore(dir).Load()
	assert.ErrorIs(t, err, meshgroup.ErrNotFound)
}

func TestGroupShow(t *testing.T) {
	dir := storeDir(t)

	out, err := runGroup(t, dir, "", "show")
	require.NoError(t, err)
	assert.Contains(t, out, "No group stored; this node is in the mesh-wide default.")

	code, want := fixtureCode(t)
	_, err = runGroup(t, dir, code, "import")
	require.NoError(t, err)

	out, err = runGroup(t, dir, "", "show")
	require.NoError(t, err)

	id, err := want.ID()
	require.NoError(t, err)

	assert.Contains(t, out, "Group:       Blue")
	assert.Contains(t, out, "ID:          "+id.String())
	assert.Contains(t, out, "Fingerprint: "+groupkey.Fingerprint(want.CAK))
	assert.Contains(t, out, "Created:     2026-12-09T00:00:00Z")
	assert.NotContains(t, out, groupkey.Prefix, "show never prints the share code")
	assertNoKey(t, out, want.CAK)
}

func TestGroupClear(t *testing.T) {
	dir := storeDir(t)
	code, _ := fixtureCode(t)

	_, err := runGroup(t, dir, code, "import")
	require.NoError(t, err)

	for range 2 {
		out, clearErr := runGroup(t, dir, "", "clear")
		require.NoError(t, clearErr, "clearing twice is fine")
		assert.Contains(t, out, "Group cleared")
	}

	out, err := runGroup(t, dir, "", "show")
	require.NoError(t, err)
	assert.Contains(t, out, "mesh-wide default")

	_, err = runGroup(t, dir, "", "create", "Red")
	assert.NoError(t, err, "a cleared node can take a new group")
}
