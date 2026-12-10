package espgroup_test

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/openmanet/openmanetd/internal/espgroup"
)

func TestConn_loopbackRoundTrip(t *testing.T) {
	lo := netip.MustParseAddr("127.0.0.1")

	rx, err := espgroup.Listen(t.Context(), lo, 0)
	require.NoError(t, err)
	t.Cleanup(func() { _ = rx.Close() }) // test teardown

	tx, err := espgroup.Listen(t.Context(), lo, 0)
	require.NoError(t, err)
	t.Cleanup(func() { _ = tx.Close() }) // test teardown

	key := testHelloKey(t)
	frame, err := espgroup.Encode(key, emuAnnounceMsg())
	require.NoError(t, err)
	require.NoError(t, tx.Send(frame, lo, rx.LocalPort()))

	buf := make([]byte, espgroup.FrameLen+1)
	n, from, err := rx.Receive(buf)
	require.NoError(t, err)
	assert.Equal(t, lo, from)

	got, err := espgroup.Decode(key, testGID(), buf[:n])
	require.NoError(t, err)
	assert.Equal(t, emuAnnounceMsg(), got)
}

func TestConn_receiveAfterClose(t *testing.T) {
	c, err := espgroup.Listen(t.Context(), netip.MustParseAddr("127.0.0.1"), 0)
	require.NoError(t, err)
	require.NoError(t, c.Close())

	_, _, err = c.Receive(make([]byte, espgroup.FrameLen))
	assert.Error(t, err)
}

func TestListen_rejects(t *testing.T) {
	_, err := espgroup.Listen(t.Context(), netip.MustParseAddr("::1"), 0)
	require.ErrorIs(t, err, espgroup.ErrNotIPv4)

	_, err = espgroup.Listen(t.Context(), netip.MustParseAddr("192.0.2.1"), 0)
	assert.ErrorContains(t, err, "no interface holds")
}
