package timesync_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/openmanet/openmanetd/internal/timesync"
)

const wirelessNoMesh = `config wifi-device 'radio0'
	option type 'morse'
`

const wirelessMesh = `config wifi-device 'radio0'
	option type 'morse'

config wifi-iface 'mesh0'
	option device 'radio0'
	option mode 'mesh'
	option mesh_id 'openmanet'
	option key 'openmanet-test-passphrase'
	option encryption 'sae'
`

// The wizard commits wireless through another tree; the next tick must see it.
func TestTreeReader_reloadSeesExternalEdits(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "wireless")
	require.NoError(t, os.WriteFile(path, []byte(wirelessNoMesh), 0o600))

	r := timesync.NewTreeReader(dir)

	require.NoError(t, r.ReloadConfig())
	_, err := timesync.ReadMeshCredentials(r)
	require.ErrorIs(t, err, timesync.ErrNoMeshIface)

	require.NoError(t, os.WriteFile(path, []byte(wirelessMesh), 0o600))

	require.NoError(t, r.ReloadConfig())
	creds, err := timesync.ReadMeshCredentials(r)
	require.NoError(t, err)
	assert.Equal(t, "openmanet", creds.MeshID)

	// A passphrase change is seen too.
	newKey := strings.Replace(wirelessMesh, "openmanet-test-passphrase", "a-new-passphrase", 1)
	require.NoError(t, os.WriteFile(path, []byte(newKey), 0o600))

	require.NoError(t, r.ReloadConfig())
	creds, err = timesync.ReadMeshCredentials(r)
	require.NoError(t, err)
	assert.Equal(t, "a-new-passphrase", creds.Passphrase)
}

func TestTreeReader_missingPackagesSkipped(t *testing.T) {
	r := timesync.NewTreeReader(t.TempDir())
	require.NoError(t, r.ReloadConfig())
}
