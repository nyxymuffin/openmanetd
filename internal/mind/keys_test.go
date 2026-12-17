package mind_test

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/chacha20poly1305"

	"github.com/openmanet/openmanetd/internal/meshgroup"
	"github.com/openmanet/openmanetd/internal/mind"
)

// Vector computed independently with Python's hmac/hashlib (RFC 5869
// extract and one expand block): ikm = bytes 0x00-0x1f,
// salt = "openmanet-mind-v1", info = "mind" || 0x12 0x34.
const (
	vectorKeyHex = "fdf38b036d772f67673815681c5a568166bfbc9ba4b0ab9de503a2cf96c1749b"
	vectorKeyID  = 0x39
)

// sharedIDStartA and sharedIDStartB are two seqCAK starts whose keys for
// vectorGroup share key ID 0x39, found by searching starts 0-255. They
// exercise the 1-in-256 case where the current and previous keys have the
// same key ID.
const (
	sharedIDStartA = 0
	sharedIDStartB = 34
)

func seqCAK(t *testing.T, start byte) meshgroup.CAK {
	t.Helper()

	cak, err := meshgroup.CAKFromBytes(seqBytes(meshgroup.CAKLen, start))
	require.NoError(t, err)

	return cak
}

func mustKey(t *testing.T, start byte, gid meshgroup.GroupID) *mind.GroupKey {
	t.Helper()

	k, err := mind.DeriveGroupKey(seqCAK(t, start), gid)
	require.NoError(t, err)

	return k
}

func vectorGroup() meshgroup.GroupID { return meshgroup.GroupID{0x12, 0x34} }

func TestDeriveGroupKey_vector(t *testing.T) {
	k := mustKey(t, 0, vectorGroup())
	assert.Equal(t, uint8(vectorKeyID), k.ID())
	assert.Equal(t, vectorGroup(), k.Group())

	// The derived key must be the vector: a frame sealed with it opens
	// under the vector key used directly.
	raw, err := hex.DecodeString(vectorKeyHex)
	require.NoError(t, err)

	aead, err := chacha20poly1305.NewX(raw)
	require.NoError(t, err)

	h := sampleHeader(t)
	h.Type = mind.TypeGatewayRequest
	h.Scope = mind.ScopeGroup

	frame, err := mind.EncodeFrame(h, []byte("body"), k, nil)
	require.NoError(t, err)

	plain, err := aead.Open(nil, h.Nonce[:], frame[mind.BodyOffset:], frame[:mind.BodyOffset])
	require.NoError(t, err)
	assert.Equal(t, []byte("body"), plain)
}

func TestDeriveGroupKey_refuses(t *testing.T) {
	_, err := mind.DeriveGroupKey(meshgroup.CAK{}, vectorGroup())
	require.ErrorIs(t, err, mind.ErrZeroCAK)

	_, err = mind.DeriveGroupKey(seqCAK(t, 0), meshgroup.GroupID{})
	require.ErrorIs(t, err, mind.ErrZeroGroup)
}

func TestDeriveGroupKey_separatesGroupsAndCAKs(t *testing.T) {
	a := mustKey(t, 0, vectorGroup())
	assert.True(t, a.Equal(mustKey(t, 0, vectorGroup())))
	assert.False(t, a.Equal(mustKey(t, 0, meshgroup.GroupID{0x12, 0x35})))
	assert.False(t, a.Equal(mustKey(t, 1, vectorGroup())))
	assert.False(t, a.Equal(nil))
}

func TestGroupKey_redacted(t *testing.T) {
	k := mustKey(t, 0, vectorGroup())

	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%x", "%X", "%d", "%q"} {
		out := fmt.Sprintf(verb, k)
		assert.NotContains(t, out, vectorKeyHex[:8], verb)
		assert.Contains(t, out, "redacted", verb)
	}

	// A dereferenced key, alone or held by value, prints only a pointer to
	// the material, not the key bytes or the cipher's key schedule.
	raw, err := hex.DecodeString(vectorKeyHex)
	require.NoError(t, err)

	for _, out := range []string{
		fmt.Sprintf("%v", *k), fmt.Sprintf("%+v", *k), fmt.Sprintf("%#v", *k),
		fmt.Sprintf("%+v", struct{ K mind.GroupKey }{K: *k}),
	} {
		assert.NotContains(t, out, fmt.Sprint(raw[:4])[1:12], "decimal key bytes")
		assert.NotContains(t, out, vectorKeyHex[:8])
	}

	j, err := json.Marshal(struct{ K *mind.GroupKey }{K: k})
	require.NoError(t, err)
	assert.NotContains(t, string(j), vectorKeyHex[:8])
	assert.Contains(t, string(j), "redacted")
}

func TestKeyring_currentAndPrevious(t *testing.T) {
	clk := newFakeClock()
	old := mustKey(t, 0, vectorGroup())
	next := mustKey(t, 1, vectorGroup())

	var r mind.Keyring

	assert.Nil(t, r.Current())
	assert.True(t, r.Group().IsZero(), "an empty keyring has no group")

	_, err := r.Lookup(vectorGroup(), old.ID(), clk.Now())
	require.ErrorIs(t, err, mind.ErrNoGroupKey)

	r.Set(old, clk.Now())
	assert.Equal(t, vectorGroup(), r.Group())

	keys, err := r.Lookup(vectorGroup(), old.ID(), clk.Now())
	require.NoError(t, err)
	require.Len(t, keys, 1)
	assert.True(t, keys[0].Equal(old))

	_, err = r.Lookup(meshgroup.GroupID{9, 9}, old.ID(), clk.Now())
	require.ErrorIs(t, err, mind.ErrNoGroupKey, "another group's ID")

	require.NotEqual(t, old.ID(), next.ID(), "precondition: distinct key IDs; see TestKeyring_sharedKeyID")

	_, err = r.Lookup(vectorGroup(), next.ID(), clk.Now())
	require.ErrorIs(t, err, mind.ErrNoGroupKey, "an unknown key ID")

	clk.Advance(time.Minute)
	r.Set(next, clk.Now())
	assert.True(t, r.Current().Equal(next))

	keys, err = r.Lookup(vectorGroup(), old.ID(), clk.Now())
	require.NoError(t, err, "the previous key still opens frames")
	assert.True(t, keys[len(keys)-1].Equal(old))

	r.Set(mustKey(t, 1, vectorGroup()), clk.Now()) // same key again changes nothing

	clk.Advance(mind.PreviousKeyLifetime - time.Second)
	_, err = r.Lookup(vectorGroup(), old.ID(), clk.Now())
	require.NoError(t, err)

	clk.Advance(time.Second)
	_, err = r.Lookup(vectorGroup(), old.ID(), clk.Now())
	require.ErrorIs(t, err, mind.ErrNoGroupKey, "the previous key expires after 1,260 s")

	r.Set(nil, clk.Now())
	assert.True(t, r.Group().IsZero(), "clearing the key leaves the node with no group")
}

func TestKeyring_sharedKeyID(t *testing.T) {
	clk := newFakeClock()
	old := mustKey(t, sharedIDStartA, vectorGroup())
	next := mustKey(t, sharedIDStartB, vectorGroup())
	require.Equal(t, old.ID(), next.ID(), "precondition: the keys share a key ID")
	require.False(t, old.Equal(next))

	var r mind.Keyring

	r.Set(old, clk.Now())
	clk.Advance(time.Minute)
	r.Set(next, clk.Now())

	keys, err := r.Lookup(vectorGroup(), old.ID(), clk.Now())
	require.NoError(t, err)
	require.Len(t, keys, 2, "current and previous both match the key ID")
	assert.True(t, keys[0].Equal(next), "current first")
	assert.True(t, keys[1].Equal(old))

	// A frame sealed with the previous key fails under the current key and
	// opens under the previous one, which OpenFrame reports.
	h := mind.Header{
		Dst: mustMAC(t, "02:00:00:00:00:01"), Src: mustMAC(t, "02:00:00:00:00:02"),
		Type: mind.TypeGatewayRequest, Scope: mind.ScopeGroup, Seq: 1,
	}
	h.Nonce[0] = 7

	frame, err := mind.EncodeFrame(h, []byte{}, old, nil)
	require.NoError(t, err)

	parsed, body, err := mind.ParseHeader(frame)
	require.NoError(t, err)

	_, used, err := mind.OpenFrame(frame, &parsed, body, keys, nil)
	require.NoError(t, err)
	assert.True(t, used.Equal(old))

	_, _, err = mind.OpenFrame(frame, &parsed, body, keys[:1], nil)
	require.ErrorIs(t, err, mind.ErrOpen, "the current key with the same ID cannot open it")

	clk.Advance(mind.PreviousKeyLifetime)
	keys, err = r.Lookup(vectorGroup(), old.ID(), clk.Now())
	require.NoError(t, err)
	require.Len(t, keys, 1, "the previous key expires")
	assert.True(t, keys[0].Equal(next))
}

func TestLoadKeyring(t *testing.T) {
	now := time.Unix(1000, 0)
	alpha, err := meshgroup.DeriveID("alpha")
	require.NoError(t, err)

	t.Run("no group is mesh scope", func(t *testing.T) {
		ring, loadErr := mind.LoadKeyring(fakeGroupLoader{err: meshgroup.ErrNotFound}, now)
		require.NoError(t, loadErr)
		assert.Nil(t, ring.Current())
		assert.True(t, ring.Group().IsZero())
	})

	t.Run("disabled group is mesh scope", func(t *testing.T) {
		rec := meshgroup.Record{Name: "alpha", CAK: seqCAK(t, 1)}
		ring, loadErr := mind.LoadKeyring(fakeGroupLoader{rec: rec}, now)
		require.NoError(t, loadErr)
		assert.Nil(t, ring.Current())
	})

	t.Run("enabled group keys the ring", func(t *testing.T) {
		rec := meshgroup.Record{Name: "alpha", CAK: seqCAK(t, 1), Enabled: true}
		ring, loadErr := mind.LoadKeyring(fakeGroupLoader{rec: rec}, now)
		require.NoError(t, loadErr)
		assert.Equal(t, alpha, ring.Group())
		assert.True(t, ring.Current().Equal(mustKey(t, 1, alpha)))
	})

	t.Run("corrupt store is an error", func(t *testing.T) {
		_, loadErr := mind.LoadKeyring(fakeGroupLoader{err: meshgroup.ErrCorrupt}, now)
		require.ErrorIs(t, loadErr, meshgroup.ErrCorrupt)
	})

	t.Run("zero CAK is an error", func(t *testing.T) {
		rec := meshgroup.Record{Name: "alpha", Enabled: true}
		_, loadErr := mind.LoadKeyring(fakeGroupLoader{rec: rec}, now)
		require.ErrorIs(t, loadErr, mind.ErrZeroCAK)
	})
}

// TestKeyring_Reload walks a node through the group changes the group
// key API makes while openmanetd runs: none, added, unchanged, rekeyed,
// disabled, unreadable and deleted.
func TestKeyring_Reload(t *testing.T) {
	now := time.Unix(1000, 0)
	alpha, err := meshgroup.DeriveID("alpha")
	require.NoError(t, err)

	key1, key2 := mustKey(t, 1, alpha), mustKey(t, 2, alpha)
	rec1 := meshgroup.Record{Name: "alpha", CAK: seqCAK(t, 1), Enabled: true}
	rec2 := meshgroup.Record{Name: "alpha", CAK: seqCAK(t, 2), Enabled: true}

	ring, err := mind.LoadKeyring(fakeGroupLoader{err: meshgroup.ErrNotFound}, now)
	require.NoError(t, err)

	changed, err := ring.Reload(fakeGroupLoader{err: meshgroup.ErrNotFound}, now)
	require.NoError(t, err)
	assert.False(t, changed, "still no group")

	changed, err = ring.Reload(fakeGroupLoader{rec: rec1}, now)
	require.NoError(t, err)
	assert.True(t, changed, "group added")
	assert.Equal(t, alpha, ring.Group())

	changed, err = ring.Reload(fakeGroupLoader{rec: rec1}, now)
	require.NoError(t, err)
	assert.False(t, changed, "same group and CAK")

	changed, err = ring.Reload(fakeGroupLoader{rec: rec2}, now)
	require.NoError(t, err)
	assert.True(t, changed, "rekeyed")
	assert.True(t, ring.Current().Equal(key2))

	keys, err := ring.Lookup(alpha, key1.ID(), now)
	require.NoError(t, err, "the old CAK still opens during the previous-key window")
	assert.True(t, keys[len(keys)-1].Equal(key1))

	changed, err = ring.Reload(fakeGroupLoader{err: meshgroup.ErrCorrupt}, now)
	require.ErrorIs(t, err, meshgroup.ErrCorrupt)
	assert.False(t, changed)
	assert.True(t, ring.Current().Equal(key2), "an unreadable store keeps the current group")

	disabled := rec2
	disabled.Enabled = false

	changed, err = ring.Reload(fakeGroupLoader{rec: disabled}, now)
	require.NoError(t, err)
	assert.True(t, changed, "disabled group is mesh scope")
	assert.True(t, ring.Group().IsZero())

	changed, err = ring.Reload(fakeGroupLoader{rec: rec2}, now)
	require.NoError(t, err)
	require.True(t, changed)

	changed, err = ring.Reload(fakeGroupLoader{err: meshgroup.ErrNotFound}, now)
	require.NoError(t, err)
	assert.True(t, changed, "group deleted")
	assert.Nil(t, ring.Current())

	_, err = ring.Lookup(alpha, key2.ID(), now)
	require.NoError(t, err, "the deleted group's key still opens during the window")
}

func TestLoadKeyring_previousKey(t *testing.T) {
	now := time.Unix(10_000, 0)
	alpha, err := meshgroup.DeriveID("alpha")
	require.NoError(t, err)

	cur := meshgroup.Record{Name: "alpha", CAK: seqCAK(t, 2), Enabled: true}
	prev := meshgroup.Record{Name: "alpha", CAK: seqCAK(t, 1), Enabled: true}
	oldKey, newKey := mustKey(t, 1, alpha), mustKey(t, 2, alpha)

	t.Run("replaced key opens for the rest of the window", func(t *testing.T) {
		store := fakeGroupLoader{rec: cur, prev: prev, retiredAt: now.Add(-100 * time.Second)}
		ring, loadErr := mind.LoadKeyring(store, now)
		require.NoError(t, loadErr)
		assert.True(t, ring.Current().Equal(newKey))

		left := mind.PreviousKeyLifetime - 100*time.Second

		keys, lookErr := ring.Lookup(alpha, oldKey.ID(), now.Add(left-time.Second))
		require.NoError(t, lookErr)
		assert.True(t, keys[len(keys)-1].Equal(oldKey))

		_, lookErr = ring.Lookup(alpha, oldKey.ID(), now.Add(left))
		require.ErrorIs(t, lookErr, mind.ErrNoGroupKey, "the window counts from the change, not the restart")
	})

	t.Run("change stamped in the future gets the whole window", func(t *testing.T) {
		store := fakeGroupLoader{rec: cur, prev: prev, retiredAt: now.Add(time.Hour)}
		ring, loadErr := mind.LoadKeyring(store, now)
		require.NoError(t, loadErr)

		_, lookErr := ring.Lookup(alpha, oldKey.ID(), now.Add(mind.PreviousKeyLifetime-time.Second))
		require.NoError(t, lookErr)

		_, lookErr = ring.Lookup(alpha, oldKey.ID(), now.Add(mind.PreviousKeyLifetime))
		require.ErrorIs(t, lookErr, mind.ErrNoGroupKey)
	})

	t.Run("cleared group keeps the old key with no current", func(t *testing.T) {
		store := fakeGroupLoader{err: meshgroup.ErrNotFound, prev: prev, retiredAt: now}
		ring, loadErr := mind.LoadKeyring(store, now)
		require.NoError(t, loadErr)
		assert.Nil(t, ring.Current())

		_, lookErr := ring.Lookup(alpha, oldKey.ID(), now)
		require.NoError(t, lookErr)
	})

	for name, store := range map[string]fakeGroupLoader{
		"corrupt previous":  {rec: cur, prevErr: meshgroup.ErrCorrupt},
		"disabled previous": {rec: cur, prev: meshgroup.Record{Name: "alpha", CAK: seqCAK(t, 1)}, retiredAt: now},
		"zero CAK previous": {rec: cur, prev: meshgroup.Record{Name: "alpha", Enabled: true}, retiredAt: now},
		"same key previous": {rec: cur, prev: cur, retiredAt: now},
	} {
		t.Run(name+" is skipped", func(t *testing.T) {
			ring, loadErr := mind.LoadKeyring(store, now)
			require.NoError(t, loadErr, "the previous key never stops MIND")
			assert.True(t, ring.Current().Equal(newKey))

			_, lookErr := ring.Lookup(alpha, oldKey.ID(), now)
			require.ErrorIs(t, lookErr, mind.ErrNoGroupKey)
		})
	}
}

// TestLoadKeyring_rollingChangeAcrossRestart runs a group change through
// the real store: clear the old group, import the new one, restart.
func TestLoadKeyring_rollingChangeAcrossRestart(t *testing.T) {
	changed := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	store := meshgroup.NewStoreWithClock(t.TempDir(), func() time.Time { return changed })

	alpha, err := meshgroup.DeriveID("alpha")
	require.NoError(t, err)

	require.NoError(t, store.Create(meshgroup.Record{Name: "alpha", CAK: seqCAK(t, 1), Enabled: true}))
	require.NoError(t, store.Delete())
	require.NoError(t, store.Create(meshgroup.Record{Name: "alpha", CAK: seqCAK(t, 2), Enabled: true}))

	restart := changed.Add(30 * time.Second)
	ring, err := mind.LoadKeyring(store, restart)
	require.NoError(t, err)
	assert.True(t, ring.Current().Equal(mustKey(t, 2, alpha)))

	oldID := mustKey(t, 1, alpha).ID()
	_, err = ring.Lookup(alpha, oldID, changed.Add(mind.PreviousKeyLifetime-time.Second))
	require.NoError(t, err, "frames from members still on the old CAK open after the restart")

	_, err = ring.Lookup(alpha, oldID, changed.Add(mind.PreviousKeyLifetime))
	require.ErrorIs(t, err, mind.ErrNoGroupKey)

	ring, err = mind.LoadKeyring(store, changed.Add(mind.PreviousKeyLifetime))
	require.NoError(t, err)

	_, err = ring.Lookup(alpha, oldID, changed.Add(mind.PreviousKeyLifetime))
	require.ErrorIs(t, err, mind.ErrNoGroupKey, "a restart after the window holds only the new key")
}
