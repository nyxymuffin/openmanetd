package comms

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/openmanet/openmanetd/internal/comms/ekc"
)

func TestUpdateFNESecrets(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fne")

	pw, psk := FNESecretsState(path)
	assert.False(t, pw || psk, "no file holds nothing")

	password := "s3cret pass"
	require.NoError(t, UpdateFNESecrets(path, &password, nil))

	key := bytes.Repeat([]byte{0xAB}, 32)
	require.NoError(t, UpdateFNESecrets(path, nil, &key), "the password is kept")

	st, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), st.Mode().Perm())

	f, err := os.Open(path)
	require.NoError(t, err)
	gotPW, gotPSK, err := readFNESecrets(f)
	_ = f.Close()

	require.NoError(t, err)
	assert.Equal(t, password, gotPW)
	assert.Equal(t, key, gotPSK)

	none := []byte{}
	require.NoError(t, UpdateFNESecrets(path, nil, &none))
	pw, psk = FNESecretsState(path)
	assert.True(t, pw)
	assert.False(t, psk, "an empty key removes it")

	for name, bad := range map[string]string{"newline": "a\npresharedKey 00", "spaces": " a"} {
		err := UpdateFNESecrets(path, &bad, nil)
		require.ErrorIs(t, err, ErrBadSecret, name)
		assert.NotContains(t, err.Error(), bad, name)
	}

	short := []byte{1, 2, 3}
	assert.ErrorIs(t, UpdateFNESecrets(path, nil, &short), ErrBadSecret)
}

func TestImportKeyContainer(t *testing.T) {
	vector, err := os.ReadFile("ekc/testdata/kfdtool.ekc")
	require.NoError(t, err)

	keyFile := filepath.Join(t.TempDir(), "keys")

	_, _, err = ImportKeyContainer(vector, "wrong", keyFile)
	require.ErrorIs(t, err, ekc.ErrPassword)
	assert.NoFileExists(t, keyFile, "nothing written on failure")

	ids, skipped, err := ImportKeyContainer(vector, "correct horse battery", keyFile)
	require.NoError(t, err)
	assert.Equal(t, []uint16{0x0050, 0x1234}, ids)
	assert.Equal(t, 2, skipped)

	st, err := os.Stat(keyFile)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), st.Mode().Perm())

	f, err := os.Open(keyFile)
	require.NoError(t, err)
	keys, err := readKeyFile(f)
	_ = f.Close()

	require.NoError(t, err)
	assert.Len(t, keys, 2)
	assert.Equal(t, byte(0x1F), keys[0x1234][31])

	_, _, err = ImportKeyContainer(vector, "correct horse battery", keyFile+".ekc")
	assert.ErrorIs(t, err, ErrBadSecret, "never overwrite a container path")
}

func TestKeyIDs(t *testing.T) {
	dir := t.TempDir()
	plain := filepath.Join(dir, "keys")
	require.NoError(t, os.WriteFile(plain, []byte("0x1234 "+testKeyHex+"\n7 "+testKeyHex+"\n"), 0o600))

	ids, ok := KeyIDs(plain)
	assert.True(t, ok)
	assert.Equal(t, []uint16{7, 0x1234}, ids)

	for name, path := range map[string]string{"missing": filepath.Join(dir, "none"), "container": filepath.Join(dir, "k.ekc")} {
		_, ok := KeyIDs(path)
		assert.False(t, ok, name)
	}
}
