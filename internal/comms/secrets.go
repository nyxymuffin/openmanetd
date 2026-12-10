package comms

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/openmanet/openmanetd/internal/comms/ekc"
	"github.com/openmanet/openmanetd/internal/comms/fne"
	"github.com/openmanet/openmanetd/internal/config"
)

// ErrBadSecret means a secret given through the API cannot be stored.
var ErrBadSecret = errors.New("comms: bad secret")

// ValidateP25 checks a radio ID and FNE gateway config the way comms does
// at start.
func ValidateP25(radioID int, f config.CommsFNE) error {
	return (&CommsConfig{RadioID: radioID, FNE: f}).validateFNE()
}

// FNESecretsState reports which secrets the FNE secret file holds. A
// missing or unreadable file holds none.
func FNESecretsState(path string) (password, presharedKey bool) {
	f, err := os.Open(path) //nolint:gosec // G304: operator-configured path
	if err != nil {
		return false, false
	}
	defer func() { _ = f.Close() }()

	pw, psk, err := parseFNESecrets(f)
	if err != nil {
		return false, false
	}

	return pw != "", psk != nil
}

// UpdateFNESecrets rewrites the FNE secret file at path (0600, atomically).
// A nil password or psk leaves that secret as it is; an empty one removes
// it. Errors never include the secrets.
func UpdateFNESecrets(path string, password *string, psk *[]byte) error {
	var (
		curPW  string
		curPSK []byte
	)

	if f, err := os.Open(path); err == nil { //nolint:gosec // G304: operator-configured path
		curPW, curPSK, _ = parseFNESecrets(f) // a damaged file is replaced
		_ = f.Close()
	}

	if password != nil {
		pw := *password
		if pw != strings.TrimSpace(pw) || strings.ContainsFunc(pw, func(r rune) bool { return r < ' ' || r == 0x7F }) {
			return fmt.Errorf("%w: the password must not have control characters or surrounding spaces", ErrBadSecret)
		}

		curPW = pw
	}

	if psk != nil {
		if len(*psk) != 0 && len(*psk) != fne.PresharedKeyLen {
			return fmt.Errorf("%w: the preshared key must be %d bytes", ErrBadSecret, fne.PresharedKeyLen)
		}

		curPSK = *psk
	}

	var b strings.Builder

	b.WriteString("# FNE gateway secrets, written by openmanetd\n")

	if curPW != "" {
		fmt.Fprintf(&b, "password %s\n", curPW)
	}

	if len(curPSK) != 0 {
		fmt.Fprintf(&b, "presharedKey %x\n", curPSK)
	}

	return writeSecretFile(path, []byte(b.String()))
}

// ImportKeyContainer unlocks a .ekc container and replaces keyFile with a
// plain key file (0600) holding its AES-256 traffic keys. The password is
// not stored. It returns the key IDs written.
func ImportKeyContainer(container []byte, password, keyFile string) (keyIDs []uint16, skipped int, err error) {
	if IsEKC(keyFile) {
		return nil, 0, fmt.Errorf("%w: import writes a plain key file, not %s", ErrBadSecret, keyFile)
	}

	c, err := ekc.Read(bytes.NewReader(container), password)
	if err != nil {
		return nil, 0, err //nolint:wrapcheck // ekc errors are the API's messages
	}

	defer func() {
		for _, k := range c.Keys {
			clear(k)
		}
	}()

	if len(c.Keys) == 0 {
		return nil, c.Skipped, fmt.Errorf("%w: the container has no AES-256 traffic keys", ekc.ErrFormat)
	}

	for kid := range c.Keys {
		keyIDs = append(keyIDs, kid)
	}

	slices.Sort(keyIDs)

	var b strings.Builder

	b.WriteString("# talk group keys, imported from a key container by openmanetd\n")

	for _, kid := range keyIDs {
		fmt.Fprintf(&b, "0x%04X %x\n", kid, c.Keys[kid])
	}

	if err = writeSecretFile(keyFile, []byte(b.String())); err != nil {
		return nil, 0, err
	}

	return keyIDs, c.Skipped, nil
}

// writeSecretFile replaces path with data, mode 0600, so a reader sees the
// old file or the new one, never a partial write.
func writeSecretFile(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}

	defer func() { _ = os.Remove(tmp.Name()) }() // no-op after the rename

	_, err = tmp.Write(data)
	if err == nil {
		err = tmp.Sync()
	}

	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}

	if err == nil {
		err = os.Rename(tmp.Name(), path)
	}

	if err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}

	return nil
}

// ValidateEncryptedTalkGroups checks a comms.encryption.talkGroups map the
// way comms does at start.
func ValidateEncryptedTalkGroups(raw map[string]any) ([]TalkGroupKey, error) {
	return parseEncryptedTalkGroups(raw)
}

// KeyIDs lists the key IDs in a plain key file, sorted. ok is false when
// they cannot be known without unlocking: the file is missing, unreadable,
// malformed or a .ekc container.
func KeyIDs(keyFile string) (ids []uint16, ok bool) {
	if IsEKC(keyFile) {
		return nil, false
	}

	f, err := os.Open(keyFile) //nolint:gosec // G304: operator-configured path
	if err != nil {
		return nil, false
	}
	defer func() { _ = f.Close() }()

	keys, err := readKeyFile(f)
	if err != nil {
		return nil, false
	}

	for kid, k := range keys {
		ids = append(ids, kid)

		clear(k)
	}

	slices.Sort(ids)

	return ids, true
}
