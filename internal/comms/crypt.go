package comms

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/openmanet/openmanetd/internal/comms/ekc"
	"github.com/openmanet/openmanetd/internal/comms/p25crypt"
	"github.com/openmanet/openmanetd/internal/config"
)

// Encrypted talk groups carry P25 AES-256 voice (see p25crypt): each IMBE
// codeword is encrypted, and the encryption sync travels in every packet's
// rtp.CryptExtensionID header extension so a listener can join mid-call.
// Talk groups are strict: an encrypted talk group drops clear frames, and
// any talk group drops frames it holds no key for.

const (
	// cryptSyncLen is the header extension size: algorithm ID, key ID,
	// message indicator, frame index.
	cryptSyncLen = 1 + 2 + p25crypt.MILen + 1

	// newCallGap is the silence after which the next transmitted frame
	// starts a new call with a fresh message indicator.
	newCallGap = 200 * time.Millisecond
)

var errCryptConfig = errors.New("comms: encryption config")

// TalkGroupKey binds an encrypted talk group to a key ID in the key file.
type TalkGroupKey struct {
	TalkGroup int
	KeyID     uint16
}

// parseEncryptedTalkGroups turns the raw comms.encryption.talkGroups map
// (talk group number → key ID) into TalkGroupKeys. Any malformed entry is
// an error: a talk group meant to be encrypted must never fall back to
// clear.
func parseEncryptedTalkGroups(raw map[string]any) ([]TalkGroupKey, error) {
	out := make([]TalkGroupKey, 0, len(raw))
	channels := len(config.GetMulticastTalkGroups())

	for k, v := range raw {
		// A fixed bit size, not Atoi, bounds tg for the uint32 API conversion.
		u, err := strconv.ParseUint(k, 10, 16)
		tg := int(u)

		if err != nil || tg < 1 || tg > channels {
			return nil, fmt.Errorf("%w: talk group %q is not 1-%d", errCryptConfig, k, channels)
		}

		var kid int64

		switch val := v.(type) {
		case int:
			kid = int64(val)
		case int64:
			kid = val
		case uint64:
			kid = int64(val) //nolint:gosec // range-checked below
		case string:
			kid, err = strconv.ParseInt(val, 0, 32)
			if err != nil {
				return nil, fmt.Errorf("%w: talk group %d key ID %q: %w", errCryptConfig, tg, val, err)
			}
		default:
			return nil, fmt.Errorf("%w: talk group %d key ID must be a number", errCryptConfig, tg)
		}

		if kid < 1 || kid > 0xFFFF {
			return nil, fmt.Errorf("%w: talk group %d key ID %d is not 1-65535", errCryptConfig, tg, kid)
		}

		out = append(out, TalkGroupKey{TalkGroup: tg, KeyID: uint16(kid)})
	}

	return out, nil
}

// readKeyFile parses a key file: one "<key ID> <64 hex digits>" pair per
// line, key IDs in decimal or 0x hex, # comments and blank lines ignored.
// Errors never include key material.
func readKeyFile(r io.Reader) (map[uint16][]byte, error) {
	keys := make(map[uint16][]byte)
	sc := bufio.NewScanner(r)

	for line := 1; sc.Scan(); line++ {
		text := strings.TrimSpace(sc.Text())
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}

		fields := strings.Fields(text)
		if len(fields) != 2 {
			return nil, fmt.Errorf("line %d: want \"<key ID> <key>\"", line)
		}

		kid, err := strconv.ParseUint(fields[0], 0, 16)
		if err != nil || kid == 0 {
			return nil, fmt.Errorf("line %d: key ID is not 1-65535", line)
		}

		key, err := hex.DecodeString(fields[1])
		if err != nil || len(key) != p25crypt.KeyLen {
			return nil, fmt.Errorf("line %d: key is not %d hex digits", line, 2*p25crypt.KeyLen)
		}

		if _, dup := keys[uint16(kid)]; dup {
			return nil, fmt.Errorf("line %d: key ID 0x%04X appears twice", line, kid)
		}

		keys[uint16(kid)] = key
	}

	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read: %w", err)
	}

	return keys, nil
}

// EKCPasswordSuffix names the file holding a .ekc key file's password:
// keys.ekc's password is in keys.ekc.pass.
const EKCPasswordSuffix = ".pass"

// IsEKC reports whether path is a .ekc key container.
func IsEKC(path string) bool { return strings.EqualFold(filepath.Ext(path), ".ekc") }

// loadKeys reads the key file, a plain key file or a .ekc container, warning
// when other users can read it.
func (cfg *CommsConfig) loadKeys() (map[uint16][]byte, error) {
	f, err := cfg.openSecret(cfg.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("%w: key file: %w", errCryptConfig, err)
	}
	defer func() { _ = f.Close() }()

	if !IsEKC(cfg.KeyFile) {
		keys, readErr := readKeyFile(f)
		if readErr != nil {
			return nil, fmt.Errorf("%w: key file %s: %w", errCryptConfig, cfg.KeyFile, readErr)
		}

		return keys, nil
	}

	pw, err := cfg.openSecret(cfg.KeyFile + EKCPasswordSuffix)
	if err != nil {
		return nil, fmt.Errorf("%w: key container password: %w", errCryptConfig, err)
	}

	password, err := io.ReadAll(io.LimitReader(pw, 4096))
	_ = pw.Close() // read-only

	if err != nil {
		return nil, fmt.Errorf("%w: key container password: %w", errCryptConfig, err)
	}

	c, err := ekc.Read(f, strings.TrimRight(string(password), "\r\n"))
	if err != nil {
		return nil, fmt.Errorf("%w: key file %s: %w", errCryptConfig, cfg.KeyFile, err)
	}

	cfg.Log.Info().Int("keys", len(c.Keys)).Int("skipped", c.Skipped).
		Msg("comms: key container unlocked")

	return c.Keys, nil
}

// openSecret opens a key or password file, warning when other users can
// read it.
func (cfg *CommsConfig) openSecret(path string) (*os.File, error) {
	f, err := os.Open(path) //nolint:gosec // G304: operator-configured path
	if err != nil {
		return nil, err //nolint:wrapcheck // wrapped by the caller
	}

	if st, statErr := f.Stat(); statErr == nil && st.Mode().Perm()&0o077 != 0 {
		cfg.Log.Warn().Str("file", path).Str("mode", st.Mode().Perm().String()).
			Msg("comms: key file is readable by other users; chmod 600 it")
	}

	return f, nil
}

// buildPortCrypt gives every port of an encrypted talk group its ciphers.
// Any missing key is an error, so comms refuses to start rather than run
// an encrypted talk group in the clear.
func (cfg *CommsConfig) buildPortCrypt(ports []*PortChannel) error {
	groups, err := parseEncryptedTalkGroups(cfg.EncryptedTalkGroups)
	if err != nil || len(groups) == 0 {
		return err
	}

	keys, err := cfg.loadKeys()
	if err != nil {
		return err
	}

	byTG := make(map[int]uint16, len(groups))
	for _, e := range groups {
		byTG[e.TalkGroup] = e.KeyID
	}

	for _, pc := range ports {
		tg, tgErr := config.TalkGroupChannel(pc.cfg.Port)
		if tgErr != nil {
			continue
		}

		kid, ok := byTG[tg]
		if !ok {
			continue
		}

		key, ok := keys[kid]
		if !ok {
			return fmt.Errorf("%w: talk group %d uses key ID 0x%04X, which is not in %s",
				errCryptConfig, tg, kid, cfg.KeyFile)
		}

		pcr, newErr := newPortCrypt(kid, key)
		if newErr != nil {
			return fmt.Errorf("%w: talk group %d: %w", errCryptConfig, tg, newErr)
		}

		pc.crypt = pcr

		cfg.Log.Info().Int("talk_group", tg).Str("key_id", fmt.Sprintf("0x%04X", kid)).
			Msg("comms: talk group encrypted (AES-256)")
	}

	return nil
}

// portCrypt is one encrypted talk group's cipher state. The TX fields are
// used only under CommsRuntime.txMu and the RX cipher only by the port's
// receiveLoop, so neither needs its own lock.
type portCrypt struct {
	tx      *p25crypt.Cipher
	rx      *p25crypt.Cipher
	lastTx  time.Time
	txIdx   int
	kid     uint16
	txFrame [p25crypt.FrameLen]byte
	txSync  [cryptSyncLen]byte
	txMI    p25crypt.MI
}

func newPortCrypt(kid uint16, key []byte) (*portCrypt, error) {
	tx, err := p25crypt.New(key)
	if err != nil {
		return nil, err //nolint:wrapcheck // p25crypt errors are already prefixed
	}

	rx, err := p25crypt.New(key)
	if err != nil {
		return nil, err //nolint:wrapcheck // p25crypt errors are already prefixed
	}

	return &portCrypt{tx: tx, rx: rx, kid: kid}, nil
}

// encrypt returns the encrypted frame and its header extension. Both alias
// buffers in pc that are reused on the next call. A gap of newCallGap
// starts a new call with a fresh message indicator.
func (pc *portCrypt) encrypt(payload []byte, now time.Time) (frame, sync []byte, err error) {
	if len(payload) != p25crypt.FrameLen {
		return nil, nil, fmt.Errorf("%w: %d bytes", p25crypt.ErrFrame, len(payload))
	}

	switch {
	case pc.lastTx.IsZero() || now.Sub(pc.lastTx) > newCallGap:
		mi, miErr := p25crypt.NewMI()
		if miErr != nil {
			return nil, nil, miErr //nolint:wrapcheck // already prefixed
		}

		pc.txMI, pc.txIdx = mi, 0
	case pc.txIdx == p25crypt.FramesPerSuperframe:
		pc.txMI, pc.txIdx = p25crypt.NextMI(pc.txMI), 0
	}

	pc.lastTx = now

	copy(pc.txFrame[:], payload)

	if err := pc.tx.XORFrame(pc.txMI, pc.txIdx, pc.txFrame[:]); err != nil {
		return nil, nil, err //nolint:wrapcheck // already prefixed
	}

	putCryptSync(pc.txSync[:], pc.kid, pc.txMI, pc.txIdx)
	pc.txIdx++

	return pc.txFrame[:], pc.txSync[:], nil
}

func putCryptSync(dst []byte, kid uint16, mi p25crypt.MI, idx int) {
	dst[0] = p25crypt.AlgIDAES256
	binary.BigEndian.PutUint16(dst[1:3], kid)
	copy(dst[3:3+p25crypt.MILen], mi[:])
	dst[cryptSyncLen-1] = byte(idx)
}

// cryptCounters are a port's encryption counters for the snapshot. Every
// port has them, so a clear talk group can report encrypted frames it
// dropped.
type cryptCounters struct {
	CryptTxEncrypted   atomic.Int64
	CryptRxDecrypted   atomic.Int64
	CryptRxNoKey       atomic.Int64
	CryptRxClearDenied atomic.Int64
}

// admitRxFrame applies the port's encryption policy to one received frame,
// decrypting payload in place, and reports whether it may be played. sync
// is the frame's rtp.CryptExtensionID extension, nil for a clear frame.
// Called only from the port's receiveLoop.
func (pc *PortChannel) admitRxFrame(payload, sync []byte) bool {
	c := pc.crypt

	switch {
	case c == nil && sync == nil:
		return true
	case c == nil:
		// A clear talk group holds no key; ciphertext would decode to noise.
		pc.CryptRxNoKey.Add(1)

		return false
	case sync == nil:
		pc.CryptRxClearDenied.Add(1)

		return false
	case len(sync) != cryptSyncLen || sync[0] != p25crypt.AlgIDAES256 ||
		binary.BigEndian.Uint16(sync[1:3]) != c.kid:
		pc.CryptRxNoKey.Add(1)

		return false
	}

	var mi p25crypt.MI
	copy(mi[:], sync[3:3+p25crypt.MILen])

	if err := c.rx.XORFrame(mi, int(sync[cryptSyncLen-1]), payload); err != nil {
		pc.CryptRxNoKey.Add(1)

		return false
	}

	pc.CryptRxDecrypted.Add(1)

	return true
}

// sealTxFrame returns what to send for payload on this port: the payload
// and no extension on a clear talk group, or the encrypted frame and its
// sync extension (both reused on the next call). Called only from the send
// path.
func (pc *PortChannel) sealTxFrame(payload []byte, now time.Time) (frame, sync []byte, err error) {
	if pc.crypt == nil {
		return payload, nil, nil
	}

	frame, sync, err = pc.crypt.encrypt(payload, now)
	if err == nil {
		pc.CryptTxEncrypted.Add(1)
	}

	return frame, sync, err
}
