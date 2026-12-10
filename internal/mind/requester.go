package mind

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	mindv1 "github.com/openmanet/openmanetd/internal/api/openmanet/mind/v1"
)

const (
	// RequestTimeout is how long a requester waits for a reply to one try.
	RequestTimeout = 2 * time.Second
	// RequestTries is how many times a request is sent before the target
	// counts as silent: about 6 s, plus jitter where the caller adds it.
	RequestTries = 3
)

var (
	// ErrNoReply is returned when a request got no valid reply after
	// RequestTries tries. The target is unreachable, not out of group.
	ErrNoReply = errors.New("mind: no reply")
	// ErrGroupMismatch is returned when the target answered
	// GROUP_MISMATCH: it is not in this node's group (or this node has no
	// group and the target has one).
	ErrGroupMismatch = errors.New("mind: target is in another group")
	// ErrNoTransport is returned when no socket is open to send on.
	ErrNoTransport = errors.New("mind: no transport")
	// ErrBadTarget is returned for a destination that is this node, zero
	// or multicast.
	ErrBadTarget = errors.New("mind: invalid request target")
)

// Response is a reply matched to a request.
type Response struct {
	// Body is the decoded reply body; *mindv1.GroupMismatch when the
	// request failed with ErrGroupMismatch.
	Body   Message
	Header Header
}

// RequesterConfig builds a Requester.
type RequesterConfig struct {
	// Keys is the node's group keyring; an empty one means no group.
	Keys *Keyring
	// Codec decodes and encodes bodies; nil makes a new one.
	Codec *BodyCodec
	// Rand supplies nonces; nil means crypto/rand.
	Rand io.Reader
	// Clock times out tries; nil means SystemClock.
	Clock Clock
	// Observe, if set, sees the header of every reply Deliver accepts: one
	// that matched a pending request and, in group scope, opened. It runs
	// on Deliver's goroutine and must not block. The claimant uses it to
	// notice a rendezvous node's boot ID changing.
	Observe func(h Header)
	// Self is this node's bat0 MAC.
	Self MAC
	// Boot is this node's boot ID.
	Boot BootID
}

// Requester sends MIND requests and matches their replies. Frames are
// written to the transport set with SetTransport; replies reach it through
// Deliver, which the manager passes to Responder.Serve as its ReplySink.
// It is safe for concurrent use.
type Requester struct { //nolint:govet // fieldalignment: mu sits directly above the fields it guards (concurrency rule)
	keys    *Keyring
	codec   *BodyCodec
	rand    io.Reader
	clock   Clock
	observe func(h Header)
	self    MAC
	boot    BootID
	seq     atomic.Uint32

	unmatched atomic.Uint64

	mu        sync.Mutex // protects the fields below
	transport Transport
	pending   map[pendingKey]*waiter
}

type pendingKey struct {
	dst MAC
	seq uint16
}

// waiter is one outstanding request. nonces is guarded by Requester.mu.
type waiter struct {
	ch      chan Response // buffered 1: Deliver never blocks, the first valid reply wins
	nonces  []Nonce
	reqType MessageType
	scope   KeyScope
}

// NewRequester builds a requester from cfg.
func NewRequester(cfg RequesterConfig) (*Requester, error) {
	if cfg.Self.IsZero() || cfg.Self.IsMulticast() {
		return nil, fmt.Errorf("mind: requester: %w", ErrSourceMAC)
	}

	if cfg.Keys == nil {
		return nil, errors.New("mind: requester: nil keyring")
	}

	r := &Requester{
		keys:    cfg.Keys,
		codec:   cfg.Codec,
		rand:    cfg.Rand,
		clock:   cfg.Clock,
		self:    cfg.Self,
		boot:    cfg.Boot,
		observe: cfg.Observe,
		pending: make(map[pendingKey]*waiter),
	}

	if r.codec == nil {
		codec, err := NewBodyCodec()
		if err != nil {
			return nil, err
		}

		r.codec = codec
	}

	if r.rand == nil {
		r.rand = rand.Reader
	}

	if r.clock == nil {
		r.clock = SystemClock{}
	}

	return r, nil
}

// SetTransport sets the transport requests are written to; nil means none
// is open, and Do fails with ErrNoTransport.
func (r *Requester) SetTransport(t Transport) {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.transport = t
}

// Unmatched counts frames Deliver dropped: replies to nothing pending,
// from the wrong node, of the wrong type or scope, or failing to open.
func (r *Requester) Unmatched() uint64 { return r.unmatched.Load() }

// Do sends a request of type t with body to dst and waits for its reply.
// Gateway and node requests go in group scope under the current group key,
// or mesh scope when the node has no group; claim and link requests always
// go in mesh scope. Each of the RequestTries tries gets a fresh nonce and
// the same sequence number, and waits RequestTimeout; a reply to any of
// the tries is accepted.
//
// It returns ErrGroupMismatch (with the response) when the target answered
// GROUP_MISMATCH, ErrNoReply when every try timed out, and ctx's error
// when ctx ends first.
func (r *Requester) Do(ctx context.Context, dst MAC, t MessageType, body Message) (Response, error) {
	return r.do(ctx, dst, t, body, RequestTries)
}

// DoOnce is Do with a single try. Node info pulls are not retried, since
// the next viewer round covers a miss (spec section 3, Node info pull); it
// returns ErrNoReply after one RequestTimeout without a reply.
func (r *Requester) DoOnce(ctx context.Context, dst MAC, t MessageType, body Message) (Response, error) {
	return r.do(ctx, dst, t, body, 1)
}

func (r *Requester) do(ctx context.Context, dst MAC, t MessageType, body Message, tries int) (Response, error) {
	if !t.IsRequest() {
		return Response{}, fmt.Errorf("mind: request %s: %w", t, ErrBodyType)
	}

	if dst == r.self || dst.IsZero() || dst.IsMulticast() {
		return Response{}, ErrBadTarget
	}

	plain, err := r.codec.Encode(t, body)
	if err != nil {
		return Response{}, err
	}

	scope := ScopeMesh

	var key *GroupKey

	if t.AllowsScope(ScopeGroup) {
		if key = r.keys.Current(); key != nil {
			scope = ScopeGroup
		}
	}

	seq := uint16(r.seq.Add(1)) //nolint:gosec // the sequence wraps at 16 bits by design
	pk := pendingKey{dst: dst, seq: seq}
	w := &waiter{reqType: t, scope: scope, ch: make(chan Response, 1)}

	r.mu.Lock()
	r.pending[pk] = w
	r.mu.Unlock()

	defer func() {
		r.mu.Lock()
		delete(r.pending, pk)
		r.mu.Unlock()
	}()

	for range tries {
		resp, done, tryErr := r.try(ctx, w, Header{Dst: dst, Src: r.self, Type: t, Scope: scope, Seq: seq, Boot: r.boot}, plain, key)
		if done {
			return resp, tryErr
		}
	}

	return Response{}, ErrNoReply
}

// try sends one try and waits for a reply. done is false when it timed out.
func (r *Requester) try(ctx context.Context, w *waiter, h Header, plain []byte, key *GroupKey) (Response, bool, error) {
	nonce, err := NewNonce(r.rand)
	if err != nil {
		return Response{}, true, err
	}

	h.Nonce = nonce

	frame, err := EncodeFrame(h, plain, key, nil)
	if err != nil {
		return Response{}, true, err
	}

	r.mu.Lock()

	w.nonces = append(w.nonces, nonce)
	t := r.transport

	r.mu.Unlock()

	if t == nil {
		return Response{}, true, ErrNoTransport
	}

	if err := t.WriteFrame(frame); err != nil {
		return Response{}, true, fmt.Errorf("mind: send %s: %w", h.Type, err)
	}

	timer := r.clock.NewTimer(RequestTimeout)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return Response{}, true, fmt.Errorf("mind: %s: %w", h.Type, ctx.Err())
	case resp := <-w.ch:
		if resp.Header.Type == TypeGroupMismatch {
			return resp, true, ErrGroupMismatch
		}

		return resp, true, nil
	case <-timer.C():
		return Response{}, false, nil
	}
}

// Notify sends a CLAIM_NOTICE to dst: one mesh-scope frame with its own
// sequence number and a fresh nonce, never answered and never retried.
func (r *Requester) Notify(dst MAC, n *mindv1.ClaimNotice) error {
	if dst == r.self || dst.IsZero() || dst.IsMulticast() {
		return ErrBadTarget
	}

	plain, err := r.codec.Encode(TypeClaimNotice, n)
	if err != nil {
		return err
	}

	nonce, err := NewNonce(r.rand)
	if err != nil {
		return err
	}

	h := Header{
		Dst: dst, Src: r.self, Type: TypeClaimNotice, Scope: ScopeMesh, Boot: r.boot, Nonce: nonce,
		Seq: uint16(r.seq.Add(1)), //nolint:gosec // the sequence wraps at 16 bits by design
	}

	frame, err := EncodeFrame(h, plain, nil, nil)
	if err != nil {
		return err
	}

	r.mu.Lock()
	t := r.transport
	r.mu.Unlock()

	if t == nil {
		return ErrNoTransport
	}

	if err := t.WriteFrame(frame); err != nil {
		return fmt.Errorf("mind: send %s: %w", TypeClaimNotice, err)
	}

	return nil
}

// Deliver matches a reply frame, already checked by ParseHeader and
// addressed to this node, to its pending request. It is a ReplySink: it
// never blocks, and frames that match nothing are dropped and counted.
//
// A reply is accepted only from the node the request went to, with its
// sequence number and a type that answers it. GROUP_MISMATCH and mesh
// scope replies must echo one of the request's nonces; a group-scope reply
// must open under a held key with one of the request's nonces in its
// associated data. A mesh-scope reply other than GROUP_MISMATCH to a
// group-scope request is dropped, so a group answer cannot be downgraded.
func (r *Requester) Deliver(h Header, frame []byte) {
	r.mu.Lock()
	w := r.pending[pendingKey{dst: h.Src, seq: h.Seq}]

	var nonces []Nonce

	if w != nil {
		nonces = slices.Clone(w.nonces)
	}
	r.mu.Unlock()

	if w == nil || !w.reqType.IsReply(h.Type) || len(frame) < BodyOffset {
		r.unmatched.Add(1)

		return
	}

	body := frame[BodyOffset:]

	var plain []byte

	switch {
	case h.Type == TypeGroupMismatch || h.Scope == ScopeMesh:
		if (h.Type != TypeGroupMismatch && w.scope != ScopeMesh) || !slices.Contains(nonces, h.Nonce) {
			r.unmatched.Add(1)

			return
		}

		plain = body
	default:
		plain = r.open(frame, &h, body, nonces)
		if plain == nil {
			r.unmatched.Add(1)

			return
		}
	}

	msg, err := r.codec.DecodeReceived(&h, plain)
	if err != nil {
		r.unmatched.Add(1)

		return
	}

	if r.observe != nil {
		r.observe(h)
	}

	select {
	case w.ch <- Response{Header: h, Body: msg}:
	default: // a reply to an earlier try already won
	}
}

// open opens a group-scope reply with each nonce the request was sent
// with, returning nil when none opens it.
func (r *Requester) open(frame []byte, h *Header, body []byte, nonces []Nonce) []byte {
	keys, err := r.keys.Lookup(h.Group, h.KeyID, r.clock.Now())
	if err != nil {
		return nil
	}

	for i := range nonces {
		plain, _, openErr := OpenFrame(frame, h, body, keys, &nonces[i])
		if openErr == nil {
			return plain
		}
	}

	return nil
}
