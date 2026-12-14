package espgroup_test

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/openmanet/openmanetd/internal/espgroup"
)

// Frames made by the mesh emulator's encode() (src/meshemu/macsec_esp.py).
const (
	emuAnnounce = "030157af0a290001efc02901000012340101010101010101010101010101010100000001000000050000019b02fb927be806bdf35cd6903e513b6ad01d5013d5"
	emuRequest  = "030257af0a2903070a290001deadbeef0000000000000000000000000000000000000000000000000000019b02fb95e711f7d513158476f83b781321d2720479"
)

func testGID() espgroup.GroupID { return espgroup.GroupID{0x57, 0xaf} }

func testHelloKey(t *testing.T) []byte {
	t.Helper()

	cak := make([]byte, espgroup.CAKLen)
	for i := range cak {
		cak[i] = byte(i)
	}

	key, err := espgroup.HelloKey(cak, testGID())
	require.NoError(t, err)

	return key
}

func emuAnnounceMsg() espgroup.Message {
	var nonce espgroup.Nonce
	for i := range nonce {
		nonce[i] = 0x01
	}

	return espgroup.Message{
		Kind:   espgroup.KindAnnounce,
		Group:  testGID(),
		Src:    netip.MustParseAddr("10.41.0.1"),
		Dst:    netip.MustParseAddr("239.192.41.1"),
		SPI:    0x1234,
		Nonce:  nonce,
		Seq:    0x1_0000_0005,
		TimeMs: 1765281600123,
	}
}

func emuRequestMsg() espgroup.Message {
	return espgroup.Message{
		Kind:   espgroup.KindRequest,
		Group:  testGID(),
		Src:    netip.MustParseAddr("10.41.3.7"),
		Dst:    netip.MustParseAddr("10.41.0.1"),
		SPI:    0xdeadbeef,
		TimeMs: 1765281600999,
	}
}

func TestEncode_matchesEmulator(t *testing.T) {
	key := testHelloKey(t)

	for name, tc := range map[string]struct {
		msg  espgroup.Message
		want string
	}{
		"announce": {msg: emuAnnounceMsg(), want: emuAnnounce},
		"request":  {msg: emuRequestMsg(), want: emuRequest},
	} {
		t.Run(name, func(t *testing.T) {
			frame, err := espgroup.Encode(key, tc.msg)
			require.NoError(t, err)
			assert.Len(t, frame, espgroup.FrameLen)
			assert.Equal(t, tc.want, hex.EncodeToString(frame))

			got, err := espgroup.Decode(key, testGID(), frame)
			require.NoError(t, err)
			assert.Equal(t, tc.msg, got)
		})
	}
}

func TestDecode_rejects(t *testing.T) {
	key := testHelloKey(t)
	good, err := hex.DecodeString(emuAnnounce)
	require.NoError(t, err)

	reMAC := func(t *testing.T, mutate func(m *espgroup.Message)) []byte {
		t.Helper()

		m := emuAnnounceMsg()
		mutate(&m)
		frame, encErr := espgroup.Encode(key, m)
		require.NoError(t, encErr)

		return frame
	}

	flip := func(i int) []byte {
		b := append([]byte(nil), good...)
		b[i] ^= 0x01

		return b
	}

	otherKey := append([]byte(nil), key...)
	otherKey[0] ^= 0xff

	for name, tc := range map[string]struct {
		key   []byte
		gid   espgroup.GroupID
		frame []byte
		want  error
	}{
		"empty":           {key: key, gid: testGID(), frame: nil, want: espgroup.ErrFrameLength},
		"short":           {key: key, gid: testGID(), frame: good[:espgroup.FrameLen-1], want: espgroup.ErrFrameLength},
		"trailing byte":   {key: key, gid: testGID(), frame: append(append([]byte(nil), good...), 0), want: espgroup.ErrFrameLength},
		"altered SPI":     {key: key, gid: testGID(), frame: flip(15), want: espgroup.ErrMAC},
		"altered seq":     {key: key, gid: testGID(), frame: flip(39), want: espgroup.ErrMAC},
		"altered MAC":     {key: key, gid: testGID(), frame: flip(espgroup.FrameLen - 1), want: espgroup.ErrMAC},
		"other group key": {key: otherKey, gid: testGID(), frame: good, want: espgroup.ErrMAC},
		"wrong group ID":  {key: key, gid: espgroup.GroupID{0x00, 0x01}, frame: good, want: espgroup.ErrGroup},
		"group ID in body": {
			key: key, gid: testGID(),
			frame: reMAC(t, func(m *espgroup.Message) { m.Group = espgroup.GroupID{0x00, 0x01} }),
			want:  espgroup.ErrGroup,
		},
	} {
		t.Run(name, func(t *testing.T) {
			_, decErr := espgroup.Decode(tc.key, tc.gid, tc.frame)
			assert.ErrorIs(t, decErr, tc.want)
		})
	}
}

func TestDecode_versionAndKind(t *testing.T) {
	key := testHelloKey(t)

	// A group member holding the key can MAC any header, so version and kind
	// are checked after the MAC: patch the byte, then re-tag the frame.
	for name, tc := range map[string]struct {
		idx  int
		val  byte
		want error
	}{
		"older version": {idx: 0, val: 2, want: espgroup.ErrVersion},
		"newer version": {idx: 0, val: 4, want: espgroup.ErrVersion},
		"kind zero":     {idx: 1, val: 0, want: espgroup.ErrKind},
		"kind four":     {idx: 1, val: 4, want: espgroup.ErrKind},
	} {
		t.Run(name, func(t *testing.T) {
			frame, err := espgroup.Encode(key, emuAnnounceMsg())
			require.NoError(t, err)

			frame[tc.idx] = tc.val
			body := frame[:espgroup.FrameLen-16]
			mac := hmac.New(sha256.New, key)
			mac.Write(body)
			copy(frame[len(body):], mac.Sum(nil))

			_, err = espgroup.Decode(key, testGID(), frame)
			assert.ErrorIs(t, err, tc.want)
		})
	}
}

func TestEncode_rejects(t *testing.T) {
	key := testHelloKey(t)

	for name, tc := range map[string]struct {
		key  []byte
		msg  func() espgroup.Message
		want error
	}{
		"short key": {key: key[:16], msg: emuAnnounceMsg},
		"IPv6 source": {key: key, want: espgroup.ErrNotIPv4, msg: func() espgroup.Message {
			m := emuAnnounceMsg()
			m.Src = netip.MustParseAddr("fd00::1")

			return m
		}},
		"zero destination": {key: key, want: espgroup.ErrNotIPv4, msg: func() espgroup.Message {
			m := emuAnnounceMsg()
			m.Dst = netip.Addr{}

			return m
		}},
		"unknown kind": {key: key, want: espgroup.ErrKind, msg: func() espgroup.Message {
			m := emuAnnounceMsg()
			m.Kind = 7

			return m
		}},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := espgroup.Encode(tc.key, tc.msg())
			require.Error(t, err)

			if tc.want != nil {
				assert.ErrorIs(t, err, tc.want)
			}
		})
	}
}

func TestEncodeDecode_tunnelAnnounce(t *testing.T) {
	key := testHelloKey(t)
	m := emuAnnounceMsg()
	m.Kind = espgroup.KindAnnounceTunnel

	frame, err := espgroup.Encode(key, m)
	require.NoError(t, err)

	got, err := espgroup.Decode(key, testGID(), frame)
	require.NoError(t, err)
	assert.Equal(t, m, got)
}
