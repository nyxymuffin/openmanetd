package mind

import (
	"errors"
	"sync"
	"time"

	"github.com/openmanet/openmanetd/internal/meshgroup"
)

const (
	// SeenPerSource is the most request nonces the seen-set keeps for one
	// source MAC.
	SeenPerSource = 512
	// SeenTotal is the most request nonces the seen-set keeps in all.
	SeenTotal = 65536
	// SeenLifetime is how long the seen-set keeps a nonce after receipt.
	SeenLifetime = 1260 * time.Second

	// aadReplyLen is the associated data of a group-scope reply: the
	// headers, then the request's nonce.
	aadReplyLen = BodyOffset + NonceLen
)

var (
	// ErrOpen is returned when a group-scope body fails to authenticate
	// under every candidate key. The frame is dropped, never answered.
	ErrOpen = errors.New("mind: frame failed to open")
	// ErrKeyScope is returned when a key is given for a mesh-scope frame or
	// none for a group-scope one.
	ErrKeyScope = errors.New("mind: key does not match key scope")
)

// EncodeFrame builds a frame from h and the plaintext body.
//
// Mesh scope (key nil): the header's key ID and group ID are sent as 0 and
// the body follows the header as is. A mesh-scope reply carries its
// request's nonce in h.Nonce; reqNonce is ignored.
//
// Group scope (key set): the key ID and group ID come from key, h.Nonce is
// the XChaCha20-Poly1305 nonce (fresh from crypto/rand for every frame),
// and the body is sealed with bytes 0-53 of the frame as associated data.
// For a reply, reqNonce is the request's nonce and is appended to the
// associated data, which binds the reply to that one request.
func EncodeFrame(h Header, body []byte, key *GroupKey, reqNonce *Nonce) ([]byte, error) {
	if len(body) > MaxBodyLen {
		return nil, ErrLongFrame
	}

	switch h.Scope {
	case ScopeMesh:
		if key != nil {
			return nil, ErrKeyScope
		}

		h.KeyID = 0
		h.Group = meshgroup.GroupID{}
		frame := make([]byte, 0, BodyOffset+len(body))
		frame = AppendHeader(frame, &h)

		return append(frame, body...), nil
	case ScopeGroup:
		if key == nil {
			return nil, ErrKeyScope
		}

		h.KeyID = key.id
		h.Group = key.group
		frame := make([]byte, 0, BodyOffset+len(body)+TagLen)
		frame = AppendHeader(frame, &h)

		var aadBuf [aadReplyLen]byte

		aad := groupAAD(&aadBuf, frame[:BodyOffset], reqNonce)

		return key.mat.aead.Seal(frame, h.Nonce[:], body, aad), nil
	default:
		return nil, ErrScope
	}
}

// OpenFrame returns the plaintext body of a frame already checked by
// ParseHeader, which returned h and body.
//
// Mesh scope: body is returned as is (it aliases the frame) and keys must
// be empty. Group scope: body is opened with each key in turn (normally
// from Keyring.Lookup) and the key that opened it is returned with a fresh
// plaintext slice. reqNonce is the nonce of the request this frame answers,
// or nil for a request.
func OpenFrame(frame []byte, h *Header, body []byte, keys []*GroupKey, reqNonce *Nonce) ([]byte, *GroupKey, error) {
	switch h.Scope {
	case ScopeMesh:
		if len(keys) != 0 {
			return nil, nil, ErrKeyScope
		}

		return body, nil, nil
	case ScopeGroup:
		if len(keys) == 0 {
			return nil, nil, ErrNoGroupKey
		}

		if len(frame) < BodyOffset {
			return nil, nil, ErrShortFrame
		}

		var aadBuf [aadReplyLen]byte

		aad := groupAAD(&aadBuf, frame[:BodyOffset], reqNonce)

		for _, k := range keys {
			if k.group != h.Group || k.id != h.KeyID {
				continue
			}

			plain, err := k.mat.aead.Open(nil, h.Nonce[:], body, aad)
			if err == nil {
				return plain, k, nil
			}
		}

		return nil, nil, ErrOpen
	default:
		return nil, nil, ErrScope
	}
}

func groupAAD(buf *[aadReplyLen]byte, headers []byte, reqNonce *Nonce) []byte {
	n := copy(buf[:], headers)
	if reqNonce != nil {
		n += copy(buf[n:], reqNonce[:])
	}

	return buf[:n]
}

// SeenSet remembers the (source MAC, nonce) pairs of group-scope requests
// so a replayed request is dropped. It keeps at most SeenPerSource nonces
// per source and SeenTotal in all, each for SeenLifetime after receipt,
// dropping the oldest first when a limit is reached. Times are local
// monotonic readings (time.Now, or a fake clock in tests), never the wall
// clock, which a node without GPS may have wrong by days.
//
// Only frames that have opened should be recorded, so a node without the
// key cannot fill the set. It is safe for concurrent use.
type SeenSet struct { //nolint:govet // fieldalignment: mu sits directly above the fields it guards (concurrency rule)
	mu      sync.Mutex // protects the fields below
	sources map[MAC][]seenEntry
	total   int
}

type seenEntry struct {
	at    time.Time
	nonce Nonce
}

// NewSeenSet returns an empty seen-set.
func NewSeenSet() *SeenSet {
	return &SeenSet{sources: make(map[MAC][]seenEntry)}
}

// Add records the nonce from src at now and reports whether it was new.
// It returns false, recording nothing, for a nonce already held for src.
func (s *SeenSet) Add(src MAC, n Nonce, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	entries := s.prune(src, now)

	// Linear scan: at most SeenPerSource 32-byte entries, and the
	// responder admits at most 10 requests a second per source.
	for i := range entries {
		if entries[i].nonce == n {
			return false
		}
	}

	if len(entries) >= SeenPerSource {
		copy(entries, entries[1:])
		entries = entries[:len(entries)-1]
		s.total--
	}

	if s.total >= SeenTotal {
		s.evictOldest(src)

		entries = s.sources[src]
	}

	s.sources[src] = append(entries, seenEntry{at: now, nonce: n})
	s.total++

	return true
}

// Len returns how many nonces the set holds.
func (s *SeenSet) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.total
}

// Prune drops every nonce older than SeenLifetime at now. The manager calls
// it periodically; Add prunes the source it touches.
func (s *SeenSet) Prune(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()

	var empty []MAC

	for src := range s.sources {
		if len(s.prune(src, now)) == 0 {
			empty = append(empty, src)
		}
	}

	for _, src := range empty {
		delete(s.sources, src)
	}
}

// prune drops src's expired entries and returns what is left. The caller
// holds mu.
func (s *SeenSet) prune(src MAC, now time.Time) []seenEntry {
	entries := s.sources[src]

	k := 0
	for k < len(entries) && now.Sub(entries[k].at) >= SeenLifetime {
		k++
	}

	if k == 0 {
		return entries
	}

	s.total -= k
	entries = append(entries[:0], entries[k:]...)
	s.sources[src] = entries

	return entries
}

// evictOldest drops the oldest entry in the whole set. It runs only when
// the set is full, and scans one entry per source. The caller holds mu.
func (s *SeenSet) evictOldest(keep MAC) {
	var (
		oldest MAC
		at     time.Time
		found  bool
	)

	for src, entries := range s.sources {
		if len(entries) == 0 {
			continue
		}

		if !found || entries[0].at.Before(at) {
			oldest, at, found = src, entries[0].at, true
		}
	}

	if !found {
		return
	}

	entries := s.sources[oldest]
	copy(entries, entries[1:])
	entries = entries[:len(entries)-1]
	s.total--

	if len(entries) == 0 && oldest != keep {
		delete(s.sources, oldest)

		return
	}

	s.sources[oldest] = entries
}
