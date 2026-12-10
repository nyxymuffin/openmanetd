package mind_test

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/openmanet/openmanetd/internal/mind"
)

type renumberFixture struct {
	network, dhcp, openmanet *fakeConfigReader
	reloads, reboots         int
	rebootErr                error
}

func (f *renumberFixture) renumberer(t *testing.T) mind.UCIRenumber {
	t.Helper()

	return mind.UCIRenumber{
		Network:   f.network,
		DHCP:      f.dhcp,
		OpenMANET: f.openmanet,
		ReloadNetwork: func(context.Context) error {
			f.reloads++

			return nil
		},
		Reboot: func() error {
			f.reboots++

			return f.rebootErr
		},
		Log:       zerolog.Nop(),
		Interface: "br-ahwlan",
		Subnet:    testSubnet(t),
	}
}

func newRenumberFixture() *renumberFixture {
	return &renumberFixture{network: newFakeConfigReader(), dhcp: newFakeConfigReader(), openmanet: newFakeConfigReader()}
}

func TestUCIRenumber_nodeSlot(t *testing.T) {
	f := newRenumberFixture()
	f.network.WriteOnDisk("network", "ahwlan", "dns", "10.41.0.1") // another writer's change survives

	require.NoError(t, f.renumberer(t).Renumber(t.Context(), mind.SpaceNode, 4))

	assert.Equal(t, []string{"10.41.1.5"}, f.network.OnDisk("network", "ahwlan", "ipaddr"))
	assert.Equal(t, []string{"255.255.0.0"}, f.network.OnDisk("network", "ahwlan", "netmask"))
	assert.Equal(t, []string{"static"}, f.network.OnDisk("network", "ahwlan", "proto"))
	assert.Equal(t, []string{"br-ahwlan"}, f.network.OnDisk("network", "ahwlan", "device"))
	assert.Equal(t, []string{"10.41.0.1"}, f.network.OnDisk("network", "ahwlan", "dns"))
	assert.Equal(t, []string{"4160"}, f.dhcp.OnDisk("dhcp", "ahwlan", "start"), ".16.0 + 16*4")
	assert.Equal(t, []string{"16"}, f.dhcp.OnDisk("dhcp", "ahwlan", "limit"))
	assert.Equal(t, []string{"ahwlan"}, f.dhcp.OnDisk("dhcp", "ahwlan", "interface"))
	assert.Equal(t, []string{"1"}, f.openmanet.OnDisk("openmanetd", "config", "dhcpconfigured"))
	assert.Equal(t, 1, f.reloads, "the lan cleanup reloads the network on a node")
	assert.Equal(t, 1, f.reboots)
}

func TestUCIRenumber_gatewaySlot(t *testing.T) {
	f := newRenumberFixture()

	require.NoError(t, f.renumberer(t).Renumber(t.Context(), mind.SpaceGateway, 2))

	assert.Equal(t, []string{"10.41.0.3"}, f.network.OnDisk("network", "ahwlan", "ipaddr"))
	assert.Equal(t, []string{"61216"}, f.dhcp.OnDisk("dhcp", "ahwlan", "start"), ".239.0 + 16*2")
	assert.Zero(t, f.reloads, "a gateway keeps its lan sections")
	assert.Equal(t, 1, f.reboots)
}

func TestUCIRenumber_errors(t *testing.T) {
	t.Run("slot out of range", func(t *testing.T) {
		f := newRenumberFixture()
		require.ErrorIs(t, f.renumberer(t).Renumber(t.Context(), mind.SpaceGateway, 128), mind.ErrSlotRange)
		assert.Zero(t, f.reboots)
	})

	t.Run("reload fails", func(t *testing.T) {
		f := newRenumberFixture()
		f.dhcp.reloadErr = errors.New("parse error")
		require.Error(t, f.renumberer(t).Renumber(t.Context(), mind.SpaceNode, 1))
		assert.Zero(t, f.reboots)
	})

	t.Run("write fails", func(t *testing.T) {
		f := newRenumberFixture()
		f.network.setErr = errors.New("read-only")
		require.Error(t, f.renumberer(t).Renumber(t.Context(), mind.SpaceNode, 1))
		assert.Zero(t, f.reboots)
	})

	t.Run("reboot fails", func(t *testing.T) {
		f := newRenumberFixture()
		f.rebootErr = errors.New("no reboot")
		require.Error(t, f.renumberer(t).Renumber(t.Context(), mind.SpaceNode, 1))
	})
}

func TestFileMark(t *testing.T) {
	m := mind.FileMark{Path: filepath.Join(t.TempDir(), "mind-renumbered")}

	marked, err := m.Renumbered()
	require.NoError(t, err)
	assert.False(t, marked)

	require.NoError(t, m.ClearRenumbered(), "clearing a missing mark is fine")
	require.NoError(t, m.SetRenumbered())

	marked, err = m.Renumbered()
	require.NoError(t, err)
	assert.True(t, marked)

	require.NoError(t, m.ClearRenumbered())

	marked, err = m.Renumbered()
	require.NoError(t, err)
	assert.False(t, marked)

	bad := mind.FileMark{Path: filepath.Join(t.TempDir(), "missing", "dir", "mark")}
	require.Error(t, bad.SetRenumbered())
}
