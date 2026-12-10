package espgroup_test

import (
	"bytes"
	"encoding/hex"
	"errors"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/openmanet/openmanetd/internal/espgroup"
)

// The vectors come from the mesh emulator's prototype (meshemu/macsec_esp.py, sa_key and
// hello_key at commit 94d12db), so the two implementations derive identical keys.

func seqCAK() []byte {
	cak := make([]byte, espgroup.CAKLen)
	for i := range cak {
		cak[i] = byte(i)
	}

	return cak
}

func fillNonce(start byte, step byte) espgroup.Nonce {
	var n espgroup.Nonce
	for i := range n {
		n[i] = start + byte(i)*step
	}

	return n
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()

	b, err := hex.DecodeString(s)
	require.NoError(t, err)

	return b
}

func TestSAKey_vectors(t *testing.T) {
	a5 := bytes.Repeat([]byte{0xa5}, espgroup.CAKLen)

	tests := []struct {
		name     string
		cak      []byte
		gid      espgroup.GroupID
		src, dst string
		spi      uint32
		nonce    espgroup.Nonce
		want     string
	}{
		{
			name: "multicast", cak: seqCAK(), gid: espgroup.GroupID{0x57, 0xaf},
			src: "10.41.0.1", dst: "239.192.41.1", spi: 0x1234, nonce: fillNonce(1, 0),
			want: "e9c2a0ba2eb5bdaecd5be7e0c525b9b8a5fc2de73a90c6ec3b59d47339e47f987dd83dba",
		},
		{
			name: "unicast", cak: seqCAK(), gid: espgroup.GroupID{0x57, 0xaf},
			src: "10.41.0.1", dst: "10.41.3.7", spi: 0xdeadbeef, nonce: fillNonce(16, 1),
			want: "80b8882edca98123e0b2e407204c8dbcdb71508b30a576090a555bde1fcf44622901629b",
		},
		{
			name: "other CAK and group", cak: a5, gid: espgroup.GroupID{0x00, 0x01},
			src: "10.41.3.7", dst: "10.41.0.1", spi: 0x100, nonce: espgroup.Nonce{},
			want: "2c1242fbc6ad4f8dec345239e4a1485eb412e70417e3275ca102ffeb96146f3317c74851",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := espgroup.SAKey(tc.cak, tc.gid, netip.MustParseAddr(tc.src), netip.MustParseAddr(tc.dst), tc.spi, tc.nonce)
			require.NoError(t, err)
			assert.Len(t, got, espgroup.SAKeyLen)
			assert.Equal(t, unhex(t, tc.want), got)
		})
	}
}

func TestHelloKey_vectors(t *testing.T) {
	got, err := espgroup.HelloKey(seqCAK(), espgroup.GroupID{0x57, 0xaf})
	require.NoError(t, err)
	assert.Equal(t, unhex(t, "ecbd005667b02654d939bb50c032eb764c5ce274bd639d7b1416b84779e1ee9b"), got)

	got, err = espgroup.HelloKey(bytes.Repeat([]byte{0xa5}, espgroup.CAKLen), espgroup.GroupID{0x00, 0x01})
	require.NoError(t, err)
	assert.Len(t, got, espgroup.HelloKeyLen)
	assert.Equal(t, unhex(t, "1dda8aaed32a01c5c697afc1f6ae77dea4f7838cbac8b9e0c39756278f0f753d"), got)
}

func TestSAKey_everyInputMatters(t *testing.T) {
	cak, gid := seqCAK(), espgroup.GroupID{0x57, 0xaf}
	src, dst := netip.MustParseAddr("10.41.0.1"), netip.MustParseAddr("10.41.3.7")
	nonce := fillNonce(1, 0)
	base, err := espgroup.SAKey(cak, gid, src, dst, 0x1234, nonce)
	require.NoError(t, err)

	otherCAK := seqCAK()
	otherCAK[0] ^= 1

	variants := map[string]func() ([]byte, error){
		"CAK": func() ([]byte, error) { return espgroup.SAKey(otherCAK, gid, src, dst, 0x1234, nonce) },
		"group": func() ([]byte, error) {
			return espgroup.SAKey(cak, espgroup.GroupID{0x57, 0xb0}, src, dst, 0x1234, nonce)
		},
		"direction": func() ([]byte, error) { return espgroup.SAKey(cak, gid, dst, src, 0x1234, nonce) },
		"SPI":       func() ([]byte, error) { return espgroup.SAKey(cak, gid, src, dst, 0x1235, nonce) },
		"nonce":     func() ([]byte, error) { return espgroup.SAKey(cak, gid, src, dst, 0x1234, fillNonce(2, 0)) },
	}
	for name, derive := range variants {
		t.Run(name, func(t *testing.T) {
			got, err := derive()
			require.NoError(t, err)
			assert.NotEqual(t, base, got)
		})
	}

	hello, err := espgroup.HelloKey(cak, gid)
	require.NoError(t, err)
	assert.NotEqual(t, base[:espgroup.HelloKeyLen], hello)
}

func TestSAKey_rejectsBadInput(t *testing.T) {
	v4, v6 := netip.MustParseAddr("10.41.0.1"), netip.MustParseAddr("fd00::1")
	mapped := netip.MustParseAddr("::ffff:10.41.0.1")

	_, err := espgroup.SAKey(make([]byte, 16), espgroup.GroupID{}, v4, v4, 0x100, espgroup.Nonce{})
	require.ErrorIs(t, err, espgroup.ErrCAKLength)

	for name, pair := range map[string][2]netip.Addr{"IPv6 source": {v6, v4}, "IPv6 destination": {v4, v6}, "v4-mapped": {mapped, v4}, "zero": {{}, v4}} {
		t.Run(name, func(t *testing.T) {
			_, err := espgroup.SAKey(seqCAK(), espgroup.GroupID{}, pair[0], pair[1], 0x100, espgroup.Nonce{})
			require.ErrorIs(t, err, espgroup.ErrNotIPv4)
		})
	}

	_, err = espgroup.HelloKey(make([]byte, 33), espgroup.GroupID{})
	require.ErrorIs(t, err, espgroup.ErrCAKLength)
}

type errReader struct{ err error }

func (r errReader) Read([]byte) (int, error) { return 0, r.err }

func TestNewNonce(t *testing.T) {
	src := bytes.NewReader(bytes.Repeat([]byte{7}, espgroup.NonceLen+1))
	n, err := espgroup.NewNonce(src)
	require.NoError(t, err)
	assert.Equal(t, fillNonce(7, 0), n)
	assert.Equal(t, 1, src.Len(), "reads exactly NonceLen bytes")

	boom := errors.New("boom")
	_, err = espgroup.NewNonce(errReader{err: boom})
	require.ErrorIs(t, err, boom)

	_, err = espgroup.NewNonce(bytes.NewReader(make([]byte, espgroup.NonceLen-1)))
	require.Error(t, err)
}

func TestNewSPI(t *testing.T) {
	tests := []struct {
		name string
		in   []byte
		want uint32
	}{
		{name: "first draw", in: []byte{0x12, 0x34, 0x56, 0x78}, want: 0x12345678},
		{name: "lowest allowed", in: []byte{0, 0, 1, 0}, want: 0x100},
		{name: "redraws 0", in: []byte{0, 0, 0, 0, 0xde, 0xad, 0xbe, 0xef}, want: 0xdeadbeef},
		{name: "redraws 255", in: []byte{0, 0, 0, 0xff, 0, 0, 0, 1, 0, 0, 2, 0}, want: 0x200},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := espgroup.NewSPI(bytes.NewReader(tc.in))
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}

	boom := errors.New("boom")
	_, err := espgroup.NewSPI(errReader{err: boom})
	require.ErrorIs(t, err, boom)

	_, err = espgroup.NewSPI(bytes.NewReader([]byte{0, 0, 0, 1}))
	require.Error(t, err, "runs out while only reserved values were drawn")
}
