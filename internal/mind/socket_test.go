package mind_test

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/openmanet/openmanetd/internal/mind"
)

func TestPinBatMAC(t *testing.T) {
	hard := mustMAC(t, "02:11:22:33:44:55")

	t.Run("sets a different MAC", func(t *testing.T) {
		links := newFakeLinkHandle("bat0", mustMAC(t, "a6:00:00:00:00:01").HardwareAddr())

		changed, err := mind.PinBatMAC(links, "bat0", hard)
		require.NoError(t, err)
		assert.True(t, changed)
		assert.Equal(t, hard.HardwareAddr(), links.MAC("bat0"))
	})

	t.Run("leaves an equal MAC alone", func(t *testing.T) {
		links := newFakeLinkHandle("bat0", hard.HardwareAddr())

		changed, err := mind.PinBatMAC(links, "bat0", hard)
		require.NoError(t, err)
		assert.False(t, changed)
		assert.Zero(t, links.SetCalls())
	})

	t.Run("missing link", func(t *testing.T) {
		links := newFakeLinkHandle("bat1", hard.HardwareAddr())

		_, err := mind.PinBatMAC(links, "bat0", hard)
		require.Error(t, err)
	})

	t.Run("set fails", func(t *testing.T) {
		links := newFakeLinkHandle("bat0", nil)
		links.setErr = errors.New("busy")

		changed, err := mind.PinBatMAC(links, "bat0", hard)
		require.Error(t, err)
		assert.False(t, changed)
	})

	t.Run("refuses an invalid hard MAC", func(t *testing.T) {
		links := newFakeLinkHandle("bat0", nil)

		_, err := mind.PinBatMAC(links, "bat0", mind.MAC{})
		require.ErrorIs(t, err, mind.ErrSourceMAC)

		_, err = mind.PinBatMAC(links, "bat0", mustMAC(t, "01:00:5e:00:00:01"))
		require.ErrorIs(t, err, mind.ErrSourceMAC)
		assert.Zero(t, links.SetCalls())
	})
}
