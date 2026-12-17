package mind

import (
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"

	"github.com/openmanet/openmanetd/internal/meshgroup"
)

const (
	// KeyLen is the length of a MIND group key.
	KeyLen = chacha20poly1305.KeySize

	// PreviousKeyLifetime is how long a node keeps opening frames sealed
	// with its previous group key after the key changes, so a rolling
	// change does not cut lookups. It matches the claimant expiry.
	PreviousKeyLifetime = 1260 * time.Second

	// keySalt changes whenever the key layout does.
	keySalt = "openmanet-mind-v1"
	// keyInfo is followed by the 2-byte group ID.
	keyInfo = "mind"

	redactedKey = "mind.GroupKey(redacted)"
)

var (
	// ErrNoGroupKey is returned when a group-scope frame names a group or
	// key ID the node holds no key for.
	ErrNoGroupKey = errors.New("mind: no group key for this frame")
	// ErrZeroCAK is returned when deriving a key from an all-zero CAK,
	// which means "no key".
	ErrZeroCAK = errors.New("mind: CAK is all zero")
)

// GroupKey is one group's MIND key, ready to seal and open frames. A
// *GroupKey prints redacted under every fmt verb and as JSON, so passing
// one to a logger or an error leaks nothing. The key material sits behind
// a pointer, so a GroupKey value (a dereferenced key, or a struct holding
// one) prints only that pointer's address, never the key or the cipher's
// key schedule.
type GroupKey struct {
	mat   *keyMaterial
	group meshgroup.GroupID
	id    uint8
}

// keyMaterial is the secret part of a GroupKey.
type keyMaterial struct {
	aead cipher.AEAD
	key  [KeyLen]byte
}

// DeriveGroupKey derives the group key for the group gid from its CAK:
// HKDF-SHA256(ikm = CAK, salt = "openmanet-mind-v1",
// info = "mind" || group ID, 32 bytes), following espgroup.HelloKey. The
// group ID is its 2 raw bytes. The key ID carried in the frame header is
// the first byte of SHA-256 of the derived key.
func DeriveGroupKey(cak meshgroup.CAK, gid meshgroup.GroupID) (*GroupKey, error) {
	if cak.IsZero() {
		return nil, ErrZeroCAK
	}

	if gid.IsZero() {
		return nil, ErrZeroGroup
	}

	ikm := cak.Bytes()
	defer clear(ikm)

	info := make([]byte, 0, len(keyInfo)+meshgroup.IDLen)
	info = append(info, keyInfo...)
	info = append(info, gid[:]...)

	raw, err := hkdf.Key(sha256.New, ikm, []byte(keySalt), string(info), KeyLen)
	if err != nil {
		return nil, fmt.Errorf("mind: derive group key: %w", err)
	}
	defer clear(raw)

	return newGroupKey(raw, gid)
}

func newGroupKey(raw []byte, gid meshgroup.GroupID) (*GroupKey, error) {
	mat := &keyMaterial{}
	copy(mat.key[:], raw)

	aead, err := chacha20poly1305.NewX(mat.key[:])
	if err != nil {
		return nil, fmt.Errorf("mind: group cipher: %w", err)
	}

	mat.aead = aead
	sum := sha256.Sum256(mat.key[:])

	return &GroupKey{mat: mat, group: gid, id: sum[0]}, nil
}

// ID returns the key ID: the first byte of SHA-256 of the key.
func (k *GroupKey) ID() uint8 { return k.id }

// Group returns the ID of the group the key belongs to.
func (k *GroupKey) Group() meshgroup.GroupID { return k.group }

// Equal reports, in constant time, whether two keys hold the same material
// for the same group.
func (k *GroupKey) Equal(o *GroupKey) bool {
	if k == nil || o == nil {
		return k == o
	}

	return k.group == o.group && subtle.ConstantTimeCompare(k.mat.key[:], o.mat.key[:]) == 1
}

// String hides the key material.
func (*GroupKey) String() string { return redactedKey }

// GoString hides the key material from %#v.
func (*GroupKey) GoString() string { return redactedKey }

// Format hides the key material from every fmt verb.
func (*GroupKey) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, redactedKey) // fmt.State writes to a buffer; nothing to report
}

// MarshalJSON writes the redacted placeholder, never the key.
func (*GroupKey) MarshalJSON() ([]byte, error) {
	return []byte(`"` + redactedKey + `"`), nil
}

// Keyring holds the node's current group key and, for PreviousKeyLifetime
// after a change, the previous one. An empty keyring means the node has no
// group and speaks only mesh scope. It is safe for concurrent use.
type Keyring struct { //nolint:govet // fieldalignment: mu sits directly above the fields it guards (concurrency rule)
	mu        sync.Mutex // protects the fields below
	current   *GroupKey
	previous  *GroupKey
	prevUntil time.Time
}

// Set makes k the current key at now (a monotonic time.Now reading). The
// old current key, if different, becomes the previous key until
// now + PreviousKeyLifetime. Setting the current key again changes
// nothing. A nil k clears the group: the old key is still kept as the
// previous key, but the node no longer has a group.
func (r *Keyring) Set(k *GroupKey, now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.setLocked(k, now)
}

// setLocked is Set with r.mu held; it reports whether the current key
// changed.
func (r *Keyring) setLocked(k *GroupKey, now time.Time) bool {
	if r.current.Equal(k) {
		return false
	}

	if r.current != nil {
		r.previous = r.current
		r.prevUntil = now.Add(PreviousKeyLifetime)
	}

	r.current = k

	return true
}

// Current returns the current key, or nil when the node has no group.
func (r *Keyring) Current() *GroupKey {
	r.mu.Lock()
	defer r.mu.Unlock()

	return r.current
}

// Group returns the current key's group ID, or 0 when the node has no
// group.
func (r *Keyring) Group() meshgroup.GroupID {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.current == nil {
		return meshgroup.GroupID{}
	}

	return r.current.group
}

// Lookup returns the keys that may open a frame for group gid with key ID
// id at now: the current key and the unexpired previous key, each only if
// its group and key ID match. Two keys can share a key ID (1 in 256), so
// up to two are returned, current first. It returns ErrNoGroupKey when
// none match.
func (r *Keyring) Lookup(gid meshgroup.GroupID, id uint8, now time.Time) ([]*GroupKey, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	var keys []*GroupKey

	if r.current != nil && r.current.group == gid && r.current.id == id {
		keys = append(keys, r.current)
	}

	if r.previous != nil {
		switch {
		case !now.Before(r.prevUntil):
			r.previous = nil // expired: let the GC have it
		case r.previous.group == gid && r.previous.id == id:
			keys = append(keys, r.previous)
		}
	}

	if len(keys) == 0 {
		return nil, ErrNoGroupKey
	}

	return keys, nil
}

// GroupLoader reads the stored group and the one it replaced
// (*meshgroup.Store).
type GroupLoader interface {
	Load() (meshgroup.Record, error)
	LoadPrevious(now time.Time, maxAge time.Duration) (meshgroup.Record, time.Time, error)
}

// LoadKeyring builds the node's keyring from the group store, at now (a
// time.Now reading, with its wall clock). With no group stored, or a stored
// group that is not enabled (a MACsec-era record switched off), the node
// has no current key and speaks mesh scope, the mesh-wide default. A store
// that cannot be read or holds an unusable group is an error: the node was
// put in a group it cannot key, and falling back to mesh scope would quietly
// take it out of that group, so the caller does not start MIND. The store's
// errors never quote the key (meshgroup.ErrCorrupt), so they are safe to
// log.
//
// A group change while openmanetd runs reaches the keyring through Reload.
// For the spec's previous-key window to survive a restart, the
// store keeps the record a change replaced (`openmanetd group clear`,
// meshgroup.Store.Delete) with the time it was replaced. If that was less
// than PreviousKeyLifetime ago (wall clock), its key is loaded as the
// previous key until the rest of the window has passed, so frames from
// members still on the old CAK keep opening during a rolling change. A
// replacement time in the future (the clock went back) gets the whole
// window. The previous record is optional: a missing, expired, corrupt,
// disabled or unkeyable one is skipped rather than stopping MIND, since the
// node can still speak its current group.
func LoadKeyring(store GroupLoader, now time.Time) (*Keyring, error) {
	current, err := currentKey(store)
	if err != nil {
		return nil, err
	}

	ring := &Keyring{current: current}

	prev, until, ok := previousKey(store, now)
	if ok && !prev.Equal(current) {
		ring.previous = prev
		ring.prevUntil = until
	}

	return ring, nil
}

// Reload re-reads the stored group and makes its key current at now (a
// time.Now reading), as Set does: a changed group or CAK becomes current
// and the old key stays as the previous key for PreviousKeyLifetime. A
// deleted or disabled group clears the current key (mesh scope). It
// reports whether the current key changed. A store that cannot be read or
// holds an unusable group is an error and leaves the keyring as it was:
// the node keeps speaking the group it has rather than dropping to mesh
// scope.
func (r *Keyring) Reload(store GroupLoader, now time.Time) (bool, error) {
	k, err := currentKey(store)
	if err != nil {
		return false, err
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	return r.setLocked(k, now), nil
}

// currentKey derives the stored group's key: nil with no group or a
// disabled one.
func currentKey(store GroupLoader) (*GroupKey, error) {
	rec, err := store.Load()
	if errors.Is(err, meshgroup.ErrNotFound) {
		return nil, nil //nolint:nilnil // no group is mesh scope, not an error
	}

	if err != nil {
		return nil, fmt.Errorf("mind: load group: %w", err)
	}

	defer func() { rec.CAK = meshgroup.CAK{} }()

	if !rec.Enabled {
		return nil, nil //nolint:nilnil // a disabled group is mesh scope, not an error
	}

	gid, err := rec.ID()
	if err != nil {
		return nil, fmt.Errorf("mind: group ID: %w", err)
	}

	return DeriveGroupKey(rec.CAK, gid)
}

// previousKey derives the replaced group's key and the monotonic time its
// window ends, or false when there is none to keep.
func previousKey(store GroupLoader, now time.Time) (*GroupKey, time.Time, bool) {
	rec, retiredAt, err := store.LoadPrevious(now, PreviousKeyLifetime)
	if err != nil {
		return nil, time.Time{}, false
	}

	defer func() { rec.CAK = meshgroup.CAK{} }()

	if !rec.Enabled {
		return nil, time.Time{}, false
	}

	gid, err := rec.ID()
	if err != nil {
		return nil, time.Time{}, false
	}

	key, err := DeriveGroupKey(rec.CAK, gid)
	if err != nil {
		return nil, time.Time{}, false
	}

	left := PreviousKeyLifetime - now.Sub(retiredAt) // wall clock: retiredAt has no monotonic reading
	left = min(left, PreviousKeyLifetime)

	return key, now.Add(left), true
}
