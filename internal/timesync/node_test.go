package timesync_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/openmanet/openmanetd/internal/timesync"
)

const networkAhwlan = `config interface 'ahwlan'
	option proto 'static'
	option ipaddr '10.41.3.7'
	option netmask '255.255.0.0'
`

func writeUCI(t *testing.T, dir, name, content string) {
	t.Helper()
	require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600))
}

func TestNodeDeps_factsAndWarnings(t *testing.T) {
	uciDir := t.TempDir()
	writeUCI(t, uciDir, "wireless", wirelessMesh)
	writeUCI(t, uciDir, "network", networkAhwlan)
	writeUCI(t, uciDir, "system", "config timeserver 'ntp'\n\tlist interface 'lan'\n")

	boardDir := t.TempDir()
	writeUCI(t, boardDir, "gps.conf", "server 127.127.28.0 minpoll 4 maxpoll 4\n")
	writeUCI(t, boardDir, "other.conf", "tinker panic 0\n")

	deps, err := timesync.NodeDeps(timesync.NodeOptions{
		MeshNetInterface: "br-ahwlan", UCIDir: uciDir, BoardFragmentDir: boardDir,
	})
	require.NoError(t, err)

	facts, err := deps.Facts(context.Background())
	require.NoError(t, err)
	assert.Equal(t, "openmanet", facts.Credentials.MeshID)
	assert.Equal(t, "10.41.0.0/16", facts.Subnet.String())
	assert.False(t, facts.GPS, "GNSS disabled")
	require.Len(t, facts.Warnings, 2)
	assert.Contains(t, facts.Warnings[0], "gps.conf")
	assert.Contains(t, facts.Warnings[1], `"ahwlan"`)
}

func TestNodeDeps_gpsdUnknownWhenSilent(t *testing.T) {
	uciDir := t.TempDir()
	writeUCI(t, uciDir, "wireless", wirelessMesh)
	writeUCI(t, uciDir, "network", networkAhwlan)

	deps, err := timesync.NodeDeps(timesync.NodeOptions{
		MeshNetInterface: "br-ahwlan", UCIDir: uciDir, BoardFragmentDir: t.TempDir(),
		GNSSEnabled: true, GPSDAddr: "127.0.0.1:1", // nothing listens
	})
	require.NoError(t, err)

	facts, err := deps.Facts(context.Background())
	require.NoError(t, err)
	assert.True(t, facts.GPSUnknown)
	assert.False(t, facts.GPS)
}

func TestNodeDeps_badInterface(t *testing.T) {
	_, err := timesync.NodeDeps(timesync.NodeOptions{MeshNetInterface: ""})
	require.Error(t, err)
}
