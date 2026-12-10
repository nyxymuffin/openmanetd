package comms

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/openmanet/openmanetd/internal/comms/p25crypt"
	"github.com/openmanet/openmanetd/internal/config"
)

const (
	testKeyHex   = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	otherKeyHex  = "ff0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	testKeyID    = 0x1234
	testKeyIDStr = "0x1234"
)

func tgPort(t *testing.T, tg int) int {
	t.Helper()

	groups := config.GetMulticastTalkGroups()
	require.GreaterOrEqual(t, len(groups), tg)

	return groups[tg-1].Port
}

func writeKeyFile(t *testing.T, body string) string {
	t.Helper()

	p := filepath.Join(t.TempDir(), "keys")
	require.NoError(t, os.WriteFile(p, []byte(body), 0o600))

	return p
}

// newCryptPort builds a send- and receive-enabled port for talk group tg,
// encrypted with keyHex under testKeyID when keyHex is not empty.
func newCryptPort(t *testing.T, tg int, keyHex string) (*PortChannel, *mockRTPSender) {
	t.Helper()

	sess := &mockRTPSender{}
	pc := &PortChannel{cfg: McastPortConfig{Port: tgPort(t, tg), Send: true, Receive: true}, RTPSess: sess}
	pc.SendEnabled.Store(true)

	if keyHex != "" {
		cfg := &CommsConfig{
			Log:                 zerolog.Nop(),
			KeyFile:             writeKeyFile(t, testKeyIDStr+" "+keyHex+"\n"),
			EncryptedTalkGroups: map[string]any{"1": testKeyIDStr, "2": testKeyIDStr},
		}
		require.NoError(t, cfg.buildPortCrypt([]*PortChannel{pc}))
		require.NotNil(t, pc.crypt)
	}

	return pc, sess
}

func plainFrame(seed byte) []byte {
	cw := make([]byte, p25crypt.FrameLen)
	for i := range cw {
		cw[i] = seed + byte(i)
	}

	return cw
}

func TestReadKeyFile(t *testing.T) {
	keys, err := readKeyFile(strings.NewReader("# traffic keys\n\n" +
		"0x1234 " + testKeyHex + "\n  7  " + strings.ToUpper(otherKeyHex) + "  \n"))
	require.NoError(t, err)
	assert.Len(t, keys, 2)
	assert.Equal(t, byte(0x1f), keys[0x1234][31])
	assert.Equal(t, byte(0xff), keys[7][0])
}

func TestReadKeyFile_errorsHideKeys(t *testing.T) {
	short := testKeyHex[:62]

	for name, body := range map[string]string{
		"one field":    testKeyHex,
		"short key":    "1 " + short,
		"not hex":      "1 " + strings.Repeat("zz", 32),
		"key ID zero":  "0 " + testKeyHex,
		"key ID 65536": "65536 " + testKeyHex,
		"duplicate ID": "1 " + testKeyHex + "\n0x1 " + otherKeyHex,
		"three fields": "1 " + testKeyHex + " extra",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := readKeyFile(strings.NewReader(body))
			require.Error(t, err)
			assert.NotContains(t, err.Error(), short, "error leaks key material")
			assert.NotContains(t, err.Error(), otherKeyHex[:16], "error leaks key material")
		})
	}
}

func TestParseEncryptedTalkGroups(t *testing.T) {
	got, err := parseEncryptedTalkGroups(map[string]any{"1": 0x1234, "2": "0x00ff", "3": int64(9), "4": uint64(10)})
	require.NoError(t, err)
	assert.ElementsMatch(t, []TalkGroupKey{{1, 0x1234}, {2, 0xff}, {3, 9}, {4, 10}}, got)

	empty, err := parseEncryptedTalkGroups(nil)
	require.NoError(t, err)
	assert.Empty(t, empty)
}

func TestParseEncryptedTalkGroups_rejects(t *testing.T) {
	for name, raw := range map[string]map[string]any{
		"talk group 0":        {"0": 1},
		"talk group too big":  {"99": 1},
		"talk group name":     {"ops": 1},
		"talk group negative": {"-1": 1},
		"talk group 16 bits":  {"65537": 1},
		"key ID 0":            {"1": 0},
		"key ID too big":      {"1": 0x10000},
		"key ID not number":   {"1": true},
		"key ID bad string":   {"1": "abc"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := parseEncryptedTalkGroups(raw)
			require.ErrorIs(t, err, errCryptConfig)
		})
	}
}

func TestValidate_rejectsBadEncryptionConfig(t *testing.T) {
	cfg := &CommsConfig{EncryptedTalkGroups: map[string]any{"1": "nope"}}
	assert.ErrorIs(t, cfg.Validate(), errCryptConfig)
}

func TestBuildPortCrypt(t *testing.T) {
	clear1 := &PortChannel{cfg: McastPortConfig{Port: tgPort(t, 1)}}
	secure2 := &PortChannel{cfg: McastPortConfig{Port: tgPort(t, 2)}}

	cfg := &CommsConfig{
		Log:                 zerolog.Nop(),
		KeyFile:             writeKeyFile(t, testKeyIDStr+" "+testKeyHex+"\n"),
		EncryptedTalkGroups: map[string]any{"2": testKeyID},
	}
	require.NoError(t, cfg.buildPortCrypt([]*PortChannel{clear1, secure2}))

	assert.Nil(t, clear1.crypt, "talk group 1 stays clear")
	require.NotNil(t, secure2.crypt)
	assert.Equal(t, uint16(testKeyID), secure2.crypt.kid)
}

func TestBuildPortCrypt_failsClosed(t *testing.T) {
	pc := &PortChannel{cfg: McastPortConfig{Port: tgPort(t, 1)}}

	t.Run("no key file", func(t *testing.T) {
		cfg := &CommsConfig{
			Log: zerolog.Nop(), KeyFile: filepath.Join(t.TempDir(), "missing"),
			EncryptedTalkGroups: map[string]any{"1": 1},
		}
		assert.ErrorIs(t, cfg.buildPortCrypt([]*PortChannel{pc}), errCryptConfig)
	})

	t.Run("key ID not in file", func(t *testing.T) {
		cfg := &CommsConfig{
			Log: zerolog.Nop(), KeyFile: writeKeyFile(t, "7 "+testKeyHex),
			EncryptedTalkGroups: map[string]any{"1": 8},
		}
		assert.ErrorIs(t, cfg.buildPortCrypt([]*PortChannel{pc}), errCryptConfig)
	})

	t.Run("no encrypted talk groups needs no key file", func(t *testing.T) {
		cfg := &CommsConfig{Log: zerolog.Nop(), KeyFile: filepath.Join(t.TempDir(), "missing")}
		assert.NoError(t, cfg.buildPortCrypt([]*PortChannel{pc}))
	})
}

// TestEncryptedTalkGroup_roundTrip sends through sendToAllPorts on one node
// and admits the packet on another holding the same key.
func TestEncryptedTalkGroup_roundTrip(t *testing.T) {
	tx, sess := newCryptPort(t, 1, testKeyHex)
	rx, _ := newCryptPort(t, 1, testKeyHex)

	cfg := &CommsConfig{Log: zerolog.Nop()}
	rt := &CommsRuntime{Ports: []*PortChannel{tx}}
	plain := plainFrame(0x40)

	cfg.sendToAllPorts(rt, plain)

	require.Len(t, sess.Payloads, 1)
	wire, sync := sess.Payloads[0], sess.Exts[0]
	assert.NotEqual(t, plain, wire, "payload went out in the clear")
	require.Len(t, sync, cryptSyncLen)
	assert.Equal(t, p25crypt.AlgIDAES256, sync[0])
	assert.Equal(t, uint16(testKeyID), binary.BigEndian.Uint16(sync[1:3]))
	assert.Equal(t, byte(0), sync[cryptSyncLen-1], "first frame of a call")
	assert.Equal(t, int64(1), tx.CryptTxEncrypted.Load())

	require.True(t, rx.admitRxFrame(wire, sync))
	assert.Equal(t, plain, wire)
	assert.Equal(t, int64(1), rx.CryptRxDecrypted.Load())
}

func TestClearTalkGroup_sendsPlain(t *testing.T) {
	pc, sess := newCryptPort(t, 1, "")
	cfg := &CommsConfig{Log: zerolog.Nop()}
	plain := plainFrame(1)

	cfg.sendToAllPorts(&CommsRuntime{Ports: []*PortChannel{pc}}, plain)

	require.Len(t, sess.Payloads, 1)
	assert.Equal(t, plain, sess.Payloads[0])
	assert.Nil(t, sess.Exts[0])
	assert.True(t, pc.admitRxFrame(plainFrame(1), nil))
}

func TestAdmitRxFrame_strict(t *testing.T) {
	secure, _ := newCryptPort(t, 1, testKeyHex)
	wrongKey, _ := newCryptPort(t, 1, otherKeyHex)
	clearPort, _ := newCryptPort(t, 2, "")

	frame, sync, err := secure.sealTxFrame(plainFrame(9), time.Now())
	require.NoError(t, err)

	syncCopy := append([]byte(nil), sync...)

	t.Run("clear frame on encrypted talk group", func(t *testing.T) {
		assert.False(t, secure.admitRxFrame(plainFrame(9), nil))
		assert.Equal(t, int64(1), secure.CryptRxClearDenied.Load())
	})

	t.Run("encrypted frame on clear talk group", func(t *testing.T) {
		assert.False(t, clearPort.admitRxFrame(append([]byte(nil), frame...), syncCopy))
		assert.Equal(t, int64(1), clearPort.CryptRxNoKey.Load())
	})

	t.Run("other key ID", func(t *testing.T) {
		other := append([]byte(nil), syncCopy...)
		binary.BigEndian.PutUint16(other[1:3], testKeyID+1)
		assert.False(t, secure.admitRxFrame(append([]byte(nil), frame...), other))
	})

	t.Run("other algorithm", func(t *testing.T) {
		other := append([]byte(nil), syncCopy...)
		other[0] = p25crypt.AlgIDClear
		assert.False(t, secure.admitRxFrame(append([]byte(nil), frame...), other))
	})

	t.Run("short sync", func(t *testing.T) {
		assert.False(t, secure.admitRxFrame(append([]byte(nil), frame...), syncCopy[:5]))
	})

	t.Run("frame index out of range", func(t *testing.T) {
		other := append([]byte(nil), syncCopy...)
		other[cryptSyncLen-1] = p25crypt.FramesPerSuperframe
		assert.False(t, secure.admitRxFrame(append([]byte(nil), frame...), other))
	})

	assert.Equal(t, int64(4), secure.CryptRxNoKey.Load())

	t.Run("same key ID, different key decodes garbage", func(t *testing.T) {
		// No authentication in P25: a mismatched key is not detectable.
		cw := append([]byte(nil), frame...)
		assert.True(t, wrongKey.admitRxFrame(cw, syncCopy))
		assert.NotEqual(t, plainFrame(9), cw)
	})
}

func TestSealTxFrame_messageIndicator(t *testing.T) {
	pc, _ := newCryptPort(t, 1, testKeyHex)
	now := time.Unix(1000, 0)

	miOf := func(sync []byte) p25crypt.MI {
		var mi p25crypt.MI
		copy(mi[:], sync[3:3+p25crypt.MILen])

		return mi
	}

	var first p25crypt.MI

	for i := range p25crypt.FramesPerSuperframe {
		_, sync, err := pc.sealTxFrame(plainFrame(0), now)
		require.NoError(t, err)

		if i == 0 {
			first = miOf(sync)
		}

		assert.Equal(t, first, miOf(sync), "frame %d", i)
		assert.Equal(t, byte(i), sync[cryptSyncLen-1])

		now = now.Add(20 * time.Millisecond)
	}

	_, sync, err := pc.sealTxFrame(plainFrame(0), now)
	require.NoError(t, err)
	assert.Equal(t, p25crypt.NextMI(first), miOf(sync), "superframe 2 steps the LFSR")
	assert.Equal(t, byte(0), sync[cryptSyncLen-1])

	_, sync, err = pc.sealTxFrame(plainFrame(0), now.Add(newCallGap+time.Millisecond))
	require.NoError(t, err)
	assert.NotEqual(t, p25crypt.NextMI(first), miOf(sync), "a new call draws a fresh MI")
	assert.NotEqual(t, p25crypt.NextMI(p25crypt.NextMI(first)), miOf(sync))
	assert.Equal(t, byte(0), sync[cryptSyncLen-1])
}

func TestSealTxFrame_rejectsWrongLength(t *testing.T) {
	pc, sess := newCryptPort(t, 1, testKeyHex)

	(&CommsConfig{Log: zerolog.Nop()}).sendToAllPorts(&CommsRuntime{Ports: []*PortChannel{pc}}, []byte{1, 2, 3})

	assert.Empty(t, sess.Payloads, "a frame that cannot be encrypted is never sent clear")
}

func TestBuildPortCrypt_ekc(t *testing.T) {
	vector, err := os.ReadFile("ekc/testdata/kfdtool.ekc") // AES-256 key 0x1234, password below
	require.NoError(t, err)

	dir := t.TempDir()
	keyFile := filepath.Join(dir, "keys.EKC")
	require.NoError(t, os.WriteFile(keyFile, vector, 0o600)) //nolint:gosec // G703: a t.TempDir path

	pc := &PortChannel{cfg: McastPortConfig{Port: tgPort(t, 2)}}
	cfg := &CommsConfig{Log: zerolog.Nop(), KeyFile: keyFile, EncryptedTalkGroups: map[string]any{"2": 0x1234}}

	assert.ErrorIs(t, cfg.buildPortCrypt([]*PortChannel{pc}), errCryptConfig, "no password file")

	require.NoError(t, os.WriteFile(keyFile+EKCPasswordSuffix, []byte("wrong\n"), 0o600))
	assert.ErrorIs(t, cfg.buildPortCrypt([]*PortChannel{pc}), errCryptConfig, "wrong password")

	require.NoError(t, os.WriteFile(keyFile+EKCPasswordSuffix, []byte("correct horse battery\n"), 0o600))
	require.NoError(t, cfg.buildPortCrypt([]*PortChannel{pc}))
	require.NotNil(t, pc.crypt)
	assert.Equal(t, uint16(0x1234), pc.crypt.kid)
}
