package mgmt

import (
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestNewDeviceSettings_CopiesForceflood pins ledger finding F5 after the
// device settings moved out of NewManager: the forceflood value passed in
// must reach configureBatmanForceflood, or bat0 always gets the zero value
// whatever batman.multicastForceflood says. NewDeviceSettings tolerates an
// unavailable nl80211 socket (logged, not returned), so it runs in CI.
func TestNewDeviceSettings_CopiesForceflood(t *testing.T) {
	tests := []struct {
		name       string
		forceflood bool
	}{
		{name: "true", forceflood: true},
		{name: "false", forceflood: false},
	}

	for _, tc := range tests {
		t.Run("forceflood="+tc.name, func(t *testing.T) {
			d := NewDeviceSettings(zerolog.Nop(), "bat7", tc.forceflood)

			if d.WirelessConfig != nil {
				t.Cleanup(func() { _ = d.WirelessConfig.Close() })
			}

			assert.Equal(t, tc.forceflood, d.BatmanMulticastForceflood,
				"NewDeviceSettings must copy the forceflood value")
			assert.Equal(t, "bat7", d.BatInterface, "NewDeviceSettings must copy the batman interface")
		})
	}
}

// TestNewManager_CopiesNodeExpiry guards against the ledger-F5 class of
// bug (a field passed in but dropped by NewManager).
func TestNewManager_CopiesNodeExpiry(t *testing.T) {
	m, err := NewManager(ManagementConfig{
		Log:          zerolog.Nop(),
		BatInterface: "bat0",
		NodeExpiry:   36 * time.Hour,
	})
	require.NoError(t, err)

	assert.Equal(t, 36*time.Hour, m.NodeExpiry, "NewManager must copy NodeExpiry")
}
