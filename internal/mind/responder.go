package mind

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// PerSourceRate is the most requests a responder answers per second
	// from one source MAC.
	PerSourceRate = 10
	// TotalRate is the most requests a responder answers per second in all.
	TotalRate = 100
	// ServeWorkers is the most requests Serve hands to handlers at once.
	// A request that arrives while all are busy is dropped (Stats.Busy)
	// rather than queued, so a slow handler never holds up reception of
	// the replies this node's own requests are waiting for; the requester
	// retries.
	ServeWorkers = 4

	// rateWindow is the sliding window the rates are counted over.
	rateWindow = time.Second
	// rateSourcesPrune is the number of tracked sources above which idle
	// sources are forgotten. Sources are only tracked once admitted, and at
	// most TotalRate are admitted a second, so the map stays near this.
	rateSourcesPrune = 256
)

var (
	// ErrNotForUs is returned for a frame addressed to another node, or
	// sent by this node.
	ErrNotForUs = errors.New("mind: frame not addressed to this node")
	// ErrNotRequest is returned by Handle for a frame that is not a
	// request (a reply or a notice); Serve passes those to its reply sink.
	ErrNotRequest = errors.New("mind: frame is not a request")
	// ErrRateLimited is returned for a request over the rate limits.
	ErrRateLimited = errors.New("mind: request rate limited")
	// ErrReplay is returned for a group-scope request whose nonce the
	// seen-set already holds.
	ErrReplay = errors.New("mind: replayed request")
	// ErrNoHandler is returned for a request type nothing answers yet.
	ErrNoHandler = errors.New("mind: no handler for request type")
	// ErrBadReply is returned when a handler answers with a type that does
	// not answer the request.
	ErrBadReply = errors.New("mind: handler reply type does not answer the request")
)

// Request is an authenticated, decoded request handed to a handler.
type Request struct {
	Body   Message
	Header Header
}

// Reply is a handler's answer. A Reply with a nil Body sends nothing.
type Reply struct {
	Body Message
	Type MessageType
}

// HandlerFunc answers one request type. Returning an error or a zero Reply
// sends nothing.
//
// Serve runs handlers on up to ServeWorkers goroutines at once, so a
// handler must be safe for concurrent use, should answer from a snapshot
// its manager keeps fresh rather than doing slow I/O (batctl, netlink, the
// database) per request, and must return promptly once ctx is done. A
// requester gives up after 2 s, so an answer that takes longer is wasted.
type HandlerFunc func(ctx context.Context, req Request) (Reply, error)

// Transport sends and receives whole MIND frames. *Socket satisfies it;
// tests fake it.
type Transport interface {
	ReadFrame(buf []byte) (int, error)
	WriteFrame(frame []byte) error
	Close() error
}

// ResponderConfig builds a Responder.
type ResponderConfig struct {
	// Keys is the node's group keyring; an empty one means no group.
	Keys *Keyring
	// Seen is the group-scope replay set; nil makes a new one.
	Seen *SeenSet
	// Codec decodes and encodes bodies; nil makes a new one.
	Codec *BodyCodec
	// Rand supplies nonces; nil means crypto/rand.
	Rand io.Reader
	// Now returns the local monotonic time; nil means time.Now.
	Now func() time.Time
	// Handlers answer requests by type. Only request types are allowed;
	// GROUP_MISMATCH is the responder's own.
	Handlers map[MessageType]HandlerFunc
	// Observe, if set, sees the header of every request that passed the
	// rate limit and, in group scope, opened and was not a replay, just
	// before it is dispatched; it runs on a Serve worker and must not
	// block. Replies are the requester's to observe (RequesterConfig.
	// Observe), once matched. The claimant uses it to notice a rendezvous
	// node's boot ID changing; observing unauthenticated, unlimited frames
	// would let a forged header drive re-claims.
	Observe func(h Header)
	// Self is this node's bat0 MAC.
	Self MAC
	// Boot is this node's boot ID.
	Boot BootID
}

// Stats counts what a responder did with the frames it saw.
type Stats struct {
	// Answered is the number of replies sent, group mismatches included.
	Answered uint64
	// Mismatches is the number of GROUP_MISMATCH replies.
	Mismatches uint64
	// Malformed counts frames that failed ParseHeader or body decoding.
	Malformed uint64
	// RateLimited counts requests dropped by the rate limits.
	RateLimited uint64
	// OpenFailed counts group-scope frames with no matching key or a body
	// that failed to open.
	OpenFailed uint64
	// Replayed counts group-scope requests already in the seen-set.
	Replayed uint64
	// Busy counts requests Serve dropped because ServeWorkers handlers
	// were already running.
	Busy uint64
}

// Responder answers MIND requests: it checks each frame, answers group
// requests for another group with GROUP_MISMATCH, rate-limits, opens
// group-scope bodies, drops replays and passes the rest to the handler for
// the type. A frame that fails any check is dropped and counted, never
// answered, so a node cannot be used to reflect traffic. It is safe for
// concurrent use.
type Responder struct {
	keys     *Keyring
	seen     *SeenSet
	codec    *BodyCodec
	limiter  *rateLimiter
	notices  *rateLimiter
	rand     io.Reader
	now      func() time.Time
	handlers map[MessageType]HandlerFunc
	observe  func(h Header)
	self     MAC
	boot     BootID

	answered    atomic.Uint64
	mismatches  atomic.Uint64
	malformed   atomic.Uint64
	rateLimited atomic.Uint64
	openFailed  atomic.Uint64
	replayed    atomic.Uint64
	busy        atomic.Uint64
}

// NewResponder builds a responder from cfg.
func NewResponder(cfg ResponderConfig) (*Responder, error) {
	if cfg.Self.IsZero() || cfg.Self.IsMulticast() {
		return nil, fmt.Errorf("mind: responder: %w", ErrSourceMAC)
	}

	if cfg.Keys == nil {
		return nil, errors.New("mind: responder: nil keyring")
	}

	handlers := make(map[MessageType]HandlerFunc, len(cfg.Handlers))

	for t, fn := range cfg.Handlers {
		if !t.IsRequest() || fn == nil {
			return nil, fmt.Errorf("mind: responder: no handler can answer %s", t)
		}

		handlers[t] = fn
	}

	r := &Responder{
		self:     cfg.Self,
		boot:     cfg.Boot,
		keys:     cfg.Keys,
		seen:     cfg.Seen,
		codec:    cfg.Codec,
		rand:     cfg.Rand,
		now:      cfg.Now,
		handlers: handlers,
		observe:  cfg.Observe,
		limiter:  &rateLimiter{sources: make(map[MAC]*slidingWindow)},
		notices:  &rateLimiter{sources: make(map[MAC]*slidingWindow)},
	}

	if r.seen == nil {
		r.seen = NewSeenSet()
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

	if r.now == nil {
		r.now = time.Now
	}

	return r, nil
}

// Stats returns the responder's counters.
func (r *Responder) Stats() Stats {
	return Stats{
		Answered:    r.answered.Load(),
		Mismatches:  r.mismatches.Load(),
		Malformed:   r.malformed.Load(),
		RateLimited: r.rateLimited.Load(),
		OpenFailed:  r.openFailed.Load(),
		Replayed:    r.replayed.Load(),
		Busy:        r.busy.Load(),
	}
}

// Handle checks one received frame and returns the reply frame to send, or
// nil and the reason the frame was dropped. ErrNotRequest marks a reply or
// notice addressed to this node, which is the requester's to match; a nil
// frame with a nil error means a handler chose not to answer.
//
// CLAIM_NOTICE frames pass through their own sliding windows, PerSourceRate
// per source and TotalRate in all (kept apart from the request windows so
// notices and requests do not spend each other's budget), and are dropped
// with ErrRateLimited above them. A notice makes the claimant re-claim at
// two rendezvous nodes, so without the limit a forged-notice flood would
// turn into twice as many CLAIM frames on the air. The claimant should
// still coalesce re-claims (at most one per rendezvous node per claim
// check). Replies are not limited: the requester matches them against its
// own pending requests, so an unsolicited reply costs a lookup.
func (r *Responder) Handle(ctx context.Context, frame []byte) ([]byte, error) {
	h, body, err := ParseHeader(frame)
	if err != nil {
		r.malformed.Add(1)

		return nil, err
	}

	if h.Dst != r.self || h.Src == r.self {
		return nil, ErrNotForUs
	}

	now := r.now()

	if !h.Type.IsRequest() {
		if h.Type == TypeClaimNotice && !r.notices.allow(h.Src, now) {
			r.rateLimited.Add(1)

			return nil, ErrRateLimited
		}

		return nil, ErrNotRequest
	}

	// Rate limits come before any crypto, so a flood costs a map lookup.
	if !r.limiter.allow(h.Src, now) {
		r.rateLimited.Add(1)

		return nil, ErrRateLimited
	}

	if r.isMismatch(&h) {
		return r.mismatch(&h)
	}

	var (
		key   *GroupKey
		plain = body
	)

	if h.Scope == ScopeGroup {
		keys, lookupErr := r.keys.Lookup(h.Group, h.KeyID, now)
		if lookupErr != nil {
			r.openFailed.Add(1)

			return nil, lookupErr
		}

		plain, key, err = OpenFrame(frame, &h, body, keys, nil)
		if err != nil {
			r.openFailed.Add(1)

			return nil, err
		}

		// Recorded only once opened, so nobody without the key can fill
		// the set.
		if !r.seen.Add(h.Src, h.Nonce, now) {
			r.replayed.Add(1)

			return nil, ErrReplay
		}
	}

	if r.observe != nil {
		r.observe(h)
	}

	return r.dispatch(ctx, &h, plain, key)
}

// isMismatch reports whether a gateway or node request is for a group this
// node is not in. A mesh-scope request comes from a node with no group, so
// a node in a group answers it with a mismatch too, and a node with no
// group answers every group-scope request with one.
func (r *Responder) isMismatch(h *Header) bool {
	if h.Type != TypeGatewayRequest && h.Type != TypeNodeRequest {
		return false
	}

	mine := r.keys.Group()
	if h.Scope == ScopeMesh {
		return !mine.IsZero()
	}

	return h.Group != mine
}

func (r *Responder) dispatch(ctx context.Context, h *Header, plain []byte, key *GroupKey) ([]byte, error) {
	fn, ok := r.handlers[h.Type]
	if !ok {
		return nil, ErrNoHandler
	}

	msg, err := r.codec.DecodeReceived(h, plain)
	if err != nil {
		r.malformed.Add(1)

		return nil, err
	}

	reply, err := fn(ctx, Request{Header: *h, Body: msg})
	if err != nil {
		return nil, fmt.Errorf("mind: %s handler: %w", h.Type, err)
	}

	if reply.Body == nil {
		return nil, nil
	}

	if !h.Type.IsReply(reply.Type) || reply.Type == TypeGroupMismatch {
		return nil, ErrBadReply
	}

	out, err := r.codec.Encode(reply.Type, reply.Body)
	if err != nil {
		return nil, err
	}

	rh := r.replyHeader(h, reply.Type)

	var reqNonce *Nonce

	if h.Scope == ScopeGroup {
		// Answer with the key that opened the request, so a requester still
		// on the previous key can read it; the request's nonce goes in the
		// associated data, and the reply gets a fresh AEAD nonce.
		nonce, nonceErr := NewNonce(r.rand)
		if nonceErr != nil {
			return nil, nonceErr
		}

		rh.Nonce = nonce
		reqNonce = &h.Nonce
	}

	frame, err := EncodeFrame(rh, out, key, reqNonce)
	if err != nil {
		return nil, err
	}

	r.answered.Add(1)

	return frame, nil
}

// mismatch answers GROUP_MISMATCH, in mesh scope so any mesh member can
// read it, copying the request's nonce as the request ID.
func (r *Responder) mismatch(h *Header) ([]byte, error) {
	rh := r.replyHeader(h, TypeGroupMismatch)
	rh.Scope = ScopeMesh

	frame, err := EncodeFrame(rh, nil, nil, nil) // GroupMismatch has no fields: an empty body
	if err != nil {
		return nil, err
	}

	r.mismatches.Add(1)
	r.answered.Add(1)

	return frame, nil
}

// replyHeader starts a reply to h: back to its sender, same scope and
// sequence, the request's nonce as the mesh-scope request ID.
func (r *Responder) replyHeader(h *Header, t MessageType) Header {
	return Header{
		Dst:   h.Src,
		Src:   r.self,
		Type:  t,
		Scope: h.Scope,
		Seq:   h.Seq,
		Boot:  r.boot,
		Nonce: h.Nonce,
	}
}

// ReplySink receives frames addressed to this node that are not requests:
// replies and notices, for the requester to match. The frame is a copy the
// sink may keep. Serve calls it on its read goroutine, so it must not
// block: hand the frame over (a buffered channel, a map of waiters) and
// return.
type ReplySink func(h Header, frame []byte)

// Serve reads frames from t and answers them until ctx is canceled or t
// fails. It owns t and closes it on return. Replies and notices for this
// node go to sink, which may be nil, on the read goroutine. Requests go to
// up to ServeWorkers goroutines, so a slow handler does not stop reception;
// Serve waits for them before it returns.
//
// Serve returns an error when t does, and never re-opens it: that is the
// caller's job. With a *Socket, the caller (the MIND manager) must re-open
// the socket with backoff after an error, and must also notice when
// br-ahwlan is recreated under a new ifindex (a netifd reload, the setup
// wizard's handover), because a packet socket bound to the old ifindex
// then reads nothing and returns no error, so Serve blocks silently. Watch
// netlink link events for the bridge, or compare Socket.Index with
// net.InterfaceByName periodically, and re-listen when they differ.
func (r *Responder) Serve(ctx context.Context, t Transport, sink ReplySink) error {
	ctx, cancel := context.WithCancel(ctx)

	var wg sync.WaitGroup

	wg.Go(func() {
		<-ctx.Done()

		_ = t.Close() // unblocks ReadFrame; a close error has nobody to report to
	})

	defer wg.Wait()
	defer cancel()

	buf := make([]byte, MaxFrameLen+1)
	workers := make(chan struct{}, ServeWorkers) // one token per running handler

	for {
		n, err := t.ReadFrame(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil //nolint:nilerr // the read failed because ctx closed the transport
			}

			return fmt.Errorf("mind: serve: %w", err)
		}

		frame := buf[:n]

		h, _, parseErr := ParseHeader(frame)
		if parseErr != nil || !h.Type.IsRequest() || h.Dst != r.self || h.Src == r.self {
			// Cheap on the read goroutine: Handle only counts a malformed
			// frame, drops one for another node, or rate-limits a notice.
			if _, handleErr := r.Handle(ctx, frame); errors.Is(handleErr, ErrNotRequest) && sink != nil {
				sink(h, append([]byte(nil), frame...))
			}

			continue
		}

		select {
		case workers <- struct{}{}:
		default:
			r.busy.Add(1)

			continue
		}

		req := append([]byte(nil), frame...) // buf is reused by the next read

		wg.Go(func() {
			defer func() { <-workers }()

			r.answer(ctx, t, req)
		})
	}
}

// answer handles one request on a Serve worker and sends the reply. A
// failed send is not reported: the requester retries, and once ctx is done
// the transport is closed anyway.
func (r *Responder) answer(ctx context.Context, t Transport, frame []byte) {
	reply, err := r.Handle(ctx, frame)
	if err != nil || reply == nil {
		return
	}

	_ = t.WriteFrame(reply) // see above: nothing useful to do with the error
}

// rateLimiter admits at most PerSourceRate requests per source and
// TotalRate in all within any sliding one-second window. Only admitted
// requests count.
type rateLimiter struct { //nolint:govet // fieldalignment: mu sits directly above the fields it guards (concurrency rule)
	mu      sync.Mutex // protects the fields below
	sources map[MAC]*slidingWindow
	total   slidingWindow
}

func (l *rateLimiter) allow(src MAC, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	w := l.sources[src]
	if w != nil && !w.allow(now, PerSourceRate) {
		return false
	}

	if !l.total.allow(now, TotalRate) {
		return false
	}

	if w == nil {
		if len(l.sources) >= rateSourcesPrune {
			l.pruneIdle(now)
		}

		w = &slidingWindow{}
		l.sources[src] = w
	}

	w.record(now, PerSourceRate)
	l.total.record(now, TotalRate)

	return true
}

// pruneIdle forgets sources with nothing in the window. The caller holds mu.
func (l *rateLimiter) pruneIdle(now time.Time) {
	var idle []MAC

	for src, w := range l.sources {
		if now.Sub(w.newest()) >= rateWindow {
			idle = append(idle, src)
		}
	}

	for _, src := range idle {
		delete(l.sources, src)
	}
}

// slidingWindow holds the times of the last admitted requests in a ring.
type slidingWindow struct {
	times []time.Time
	next  int
}

// allow reports whether one more request fits under limit at now: fewer
// than limit admitted so far, or the oldest of the last limit is a full
// window old.
func (w *slidingWindow) allow(now time.Time, limit int) bool {
	if len(w.times) < limit {
		return true
	}

	return now.Sub(w.times[w.next]) >= rateWindow
}

func (w *slidingWindow) record(now time.Time, limit int) {
	if len(w.times) < limit {
		w.times = append(w.times, now)

		return
	}

	w.times[w.next] = now
	w.next = (w.next + 1) % limit
}

func (w *slidingWindow) newest() time.Time {
	if len(w.times) == 0 {
		return time.Time{}
	}

	if w.next == 0 {
		return w.times[len(w.times)-1]
	}

	return w.times[w.next-1]
}
