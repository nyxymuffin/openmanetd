package mgmt

import (
	"context"

	"github.com/openmanet/openmanetd/internal/network"
	"github.com/rs/zerolog"
)

// DeviceSettings applies the node settings that are not mesh-info work:
// the transport MTU pass, batman-adv multicast forceflood, and the batmesh1
// setup and tuning reconcile. It also owns the nl80211 WirelessConfig the
// Wi-Fi provider reads. These used to run inside the ALFRED manager's Start,
// so a node with alfred.enable=false skipped them; DeviceSettings runs on
// every start whatever alfred.enable and mind.enable say.
type DeviceSettings struct {
	Log zerolog.Logger
	// WirelessConfig is nil when nl80211 init failed; the MTU pass then
	// logs and skips, and the Wi-Fi provider stays unset.
	WirelessConfig            *WirelessConfig
	uciOpenMANETConfig        *network.UCIOpenMANETConfigReader
	BatInterface              string
	BatmanMulticastForceflood bool
}

// NewDeviceSettings opens the nl80211 client and returns the settings for
// batInterface. A failed nl80211 init is logged, not returned, as NewManager
// did before: the daemon keeps running without the MTU pass and Wi-Fi API.
func NewDeviceSettings(log zerolog.Logger, batInterface string, forceflood bool) *DeviceSettings {
	wirelessConfig, err := NewWirelessConfig()
	if err != nil {
		log.Error().Err(err).Msg("Failed to load wireless configuration")

		wirelessConfig = nil
	}

	return &DeviceSettings{
		Log:                       log,
		WirelessConfig:            wirelessConfig,
		uciOpenMANETConfig:        network.NewUCIOpenMANETConfigReader(),
		BatInterface:              batInterface,
		BatmanMulticastForceflood: forceflood,
	}
}

// Apply runs the MTU pass, the forceflood write, and the batmesh1 setup and
// reconcile, in the order mgmt.Start ran them. Each failure is logged and
// the next step still runs.
func (m *DeviceSettings) Apply(ctx context.Context) {
	if err := m.setTransportInterfaceMTU(); err != nil {
		m.Log.Error().Err(err).Msg("Failed to set MTU for transport interface")
	}

	if err := m.configureBatmanForceflood(ctx); err != nil {
		m.Log.Error().Err(err).Msg("Failed to configure batman-adv multicast forceflood")
	}

	if err := m.setupBatMesh1Interface(ctx); err != nil {
		m.Log.Error().Err(err).Msg("Failed to setup batmesh1 interface")
	}

	if err := m.reconcileBatMesh1Options(ctx); err != nil {
		m.Log.Error().Err(err).Msg("Failed to reconcile batmesh1 tuning options")
	}
}
