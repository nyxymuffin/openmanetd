package mind_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	mindv1 "github.com/openmanet/openmanetd/internal/api/openmanet/mind/v1"
	"github.com/openmanet/openmanetd/internal/meshgroup"
	"github.com/openmanet/openmanetd/internal/mind"
)

type requesterFixture struct {
	req   *mind.Requester
	resp  *mind.Responder
	tr    *fakeTransport
	clock *fakeClock
	obs   *fakeObserver
	self  mind.MAC
	gw    mind.MAC
}

// newRequesterFixture builds a requester (self) and a responder (gw) that
// answers GW_REQ. myKey and theirKey set the two nodes' groups.
func newRequesterFixture(t *testing.T, myKey, theirKey *mind.GroupKey) *requesterFixture {
	t.Helper()

	f := &requesterFixture{
		tr:    newFakeTransport(),
		clock: newFakeClock(),
		obs:   &fakeObserver{},
		self:  mustMAC(t, "02:00:00:00:00:0a"),
		gw:    mustMAC(t, "02:00:00:00:00:0b"),
	}

	mine := &mind.Keyring{}
	if myKey != nil {
		mine.Set(myKey, f.clock.Now())
	}

	theirs := &mind.Keyring{}
	if theirKey != nil {
		theirs.Set(theirKey, f.clock.Now())
	}

	var err error

	f.req, err = mind.NewRequester(mind.RequesterConfig{
		Keys: mine, Rand: &counterReader{n: 1}, Clock: f.clock, Self: f.self, Boot: mind.BootID{9},
		Observe: f.obs.Observe,
	})
	require.NoError(t, err)
	f.req.SetTransport(f.tr)

	f.resp, err = mind.NewResponder(mind.ResponderConfig{
		Keys: theirs, Rand: &counterReader{n: 0x90}, Now: f.clock.Now, Self: f.gw, Boot: mind.BootID{7},
		Handlers: map[mind.MessageType]mind.HandlerFunc{
			mind.TypeGatewayRequest: func(context.Context, mind.Request) (mind.Reply, error) {
				return mind.Reply{Type: mind.TypeGatewayResponse, Body: &mindv1.GatewayResponse{
					Hostname: "gw", Ipv4: []byte{10, 41, 0, 1},
				}}, nil
			},
		},
	})
	require.NoError(t, err)

	return f
}

type doResult struct {
	err  error
	resp mind.Response
}

// start runs Do in the background; the result arrives on the channel.
func (f *requesterFixture) start(t *testing.T, ctx context.Context) <-chan doResult {
	t.Helper()

	out := make(chan doResult, 1) // one result per Do

	go func() {
		resp, err := f.req.Do(ctx, f.gw, mind.TypeGatewayRequest, &mindv1.GatewayRequest{})
		out <- doResult{resp: resp, err: err}
	}()

	return out
}

// nextFrame waits for the requester's next written frame.
func (f *requesterFixture) nextFrame(t *testing.T) []byte {
	t.Helper()

	select {
	case <-f.tr.wrote:
	case <-time.After(5 * time.Second): // safety net
		t.Fatal("no frame written")
	}

	w := f.tr.Written()

	return w[len(w)-1]
}

// answer runs a request frame through the responder and delivers the
// reply to the requester.
func (f *requesterFixture) answer(t *testing.T, frame []byte) {
	t.Helper()

	reply, err := f.resp.Handle(context.Background(), frame)
	require.NoError(t, err)
	require.NotNil(t, reply)

	f.deliver(t, reply)
}

func (f *requesterFixture) deliver(t *testing.T, frame []byte) {
	t.Helper()

	h, _, err := mind.ParseHeader(frame)
	require.NoError(t, err)
	f.req.Deliver(h, frame)
}

func wait(t *testing.T, ch <-chan doResult) doResult {
	t.Helper()

	select {
	case r := <-ch:
		return r
	case <-time.After(5 * time.Second): // safety net
		t.Fatal("Do did not return")

		return doResult{}
	}
}

func TestRequester_meshRoundTrip(t *testing.T) {
	f := newRequesterFixture(t, nil, nil)
	done := f.start(t, t.Context())

	frame := f.nextFrame(t)
	h, _, err := mind.ParseHeader(frame)
	require.NoError(t, err)
	assert.Equal(t, mind.ScopeMesh, h.Scope)
	assert.Equal(t, f.gw, h.Dst)
	assert.Equal(t, f.self, h.Src)

	f.answer(t, frame)

	r := wait(t, done)
	require.NoError(t, r.err)

	body, ok := r.resp.Body.(*mindv1.GatewayResponse)
	require.True(t, ok)
	assert.Equal(t, "gw", body.GetHostname())
	assert.Equal(t, f.gw, r.resp.Header.Src)

	obs := f.obs.Headers()
	require.Len(t, obs, 1, "an accepted reply is observed")
	assert.Equal(t, f.gw, obs[0].Src)
	assert.Equal(t, mind.BootID{7}, obs[0].Boot)
}

func TestRequester_groupRoundTrip(t *testing.T) {
	gid := meshgroup.GroupID{0x12, 0x34}
	f := newRequesterFixture(t, mustKey(t, 1, gid), mustKey(t, 1, gid))
	done := f.start(t, t.Context())

	frame := f.nextFrame(t)
	h, _, err := mind.ParseHeader(frame)
	require.NoError(t, err)
	assert.Equal(t, mind.ScopeGroup, h.Scope)
	assert.Equal(t, gid, h.Group)

	f.answer(t, frame)

	r := wait(t, done)
	require.NoError(t, r.err)
	assert.Equal(t, mind.ScopeGroup, r.resp.Header.Scope)
}

func TestRequester_groupMismatch(t *testing.T) {
	f := newRequesterFixture(t, mustKey(t, 1, meshgroup.GroupID{0x12, 0x34}), mustKey(t, 2, meshgroup.GroupID{0x56, 0x78}))
	done := f.start(t, t.Context())

	f.answer(t, f.nextFrame(t))

	r := wait(t, done)
	require.ErrorIs(t, r.err, mind.ErrGroupMismatch)
	assert.Equal(t, mind.TypeGroupMismatch, r.resp.Header.Type)
}

func TestRequester_ungroupedAskingGroupedGateway(t *testing.T) {
	f := newRequesterFixture(t, nil, mustKey(t, 2, meshgroup.GroupID{0x56, 0x78}))
	done := f.start(t, t.Context())

	f.answer(t, f.nextFrame(t))

	assert.ErrorIs(t, wait(t, done).err, mind.ErrGroupMismatch)
}

func TestRequester_retriesThenNoReply(t *testing.T) {
	f := newRequesterFixture(t, nil, nil)
	done := f.start(t, t.Context())

	for range mind.RequestTries {
		f.nextFrame(t)
		f.clock.BlockUntil(t, 1)
		f.clock.Advance(mind.RequestTimeout)
	}

	require.ErrorIs(t, wait(t, done).err, mind.ErrNoReply)

	frames := f.tr.Written()
	require.Len(t, frames, mind.RequestTries)

	first, _, err := mind.ParseHeader(frames[0])
	require.NoError(t, err)

	for _, fr := range frames[1:] {
		h, _, parseErr := mind.ParseHeader(fr)
		require.NoError(t, parseErr)
		assert.Equal(t, first.Seq, h.Seq, "every try repeats the sequence number")
		assert.NotEqual(t, first.Nonce, h.Nonce, "every try gets a fresh nonce")
	}

	assert.Equal(t, 0, f.clock.Pending(), "no timer left armed")
}

func TestRequester_acceptsReplyToEarlierTry(t *testing.T) {
	gid := meshgroup.GroupID{0x12, 0x34}
	f := newRequesterFixture(t, mustKey(t, 1, gid), mustKey(t, 1, gid))
	done := f.start(t, t.Context())

	first := f.nextFrame(t)
	f.clock.BlockUntil(t, 1)
	f.clock.Advance(mind.RequestTimeout)
	f.nextFrame(t)

	f.answer(t, first)

	require.NoError(t, wait(t, done).err)
}

func TestRequester_dropsUnmatchedReplies(t *testing.T) {
	gid := meshgroup.GroupID{0x12, 0x34}
	f := newRequesterFixture(t, mustKey(t, 1, gid), mustKey(t, 1, gid))

	ctx, cancel := context.WithCancel(t.Context())
	done := f.start(t, ctx)

	frame := f.nextFrame(t)
	reqHdr, _, err := mind.ParseHeader(frame)
	require.NoError(t, err)

	reply, err := f.resp.Handle(context.Background(), frame)
	require.NoError(t, err)

	other := mustMAC(t, "02:00:00:00:00:0c")

	// From another node: same frame, other source.
	wrongSrc := append([]byte(nil), reply...)
	copy(wrongSrc[mind.MACLen:], other[:])
	f.deliver(t, wrongSrc)

	// Tampered body: fails to open.
	tampered := append([]byte(nil), reply...)
	tampered[len(tampered)-1] ^= 1
	f.deliver(t, tampered)

	// Mesh-scope GW_RESP to a group-scope request: a downgrade.
	downgrade, err := mind.EncodeFrame(mind.Header{
		Dst: f.self, Src: f.gw, Type: mind.TypeGatewayResponse, Scope: mind.ScopeMesh, Seq: reqHdr.Seq, Nonce: reqHdr.Nonce,
	}, nil, nil, nil)
	require.NoError(t, err)
	f.deliver(t, downgrade)

	// GROUP_MISMATCH that does not echo the request's nonce.
	badNonce := reqHdr.Nonce
	badNonce[0] ^= 0xff
	mismatch, err := mind.EncodeFrame(mind.Header{
		Dst: f.self, Src: f.gw, Type: mind.TypeGroupMismatch, Scope: mind.ScopeMesh, Seq: reqHdr.Seq, Nonce: badNonce,
	}, nil, nil, nil)
	require.NoError(t, err)
	f.deliver(t, mismatch)

	// Wrong sequence.
	wrongSeq, err := mind.EncodeFrame(mind.Header{
		Dst: f.self, Src: f.gw, Type: mind.TypeGroupMismatch, Scope: mind.ScopeMesh, Seq: reqHdr.Seq + 1, Nonce: reqHdr.Nonce,
	}, nil, nil, nil)
	require.NoError(t, err)
	f.deliver(t, wrongSeq)

	assert.Equal(t, uint64(5), f.req.Unmatched())
	assert.Empty(t, f.obs.Headers(), "unmatched replies are not observed")

	cancel()
	require.ErrorIs(t, wait(t, done).err, context.Canceled)
}

func TestRequester_errors(t *testing.T) {
	f := newRequesterFixture(t, nil, nil)
	ctx := t.Context()

	_, err := f.req.Do(ctx, f.self, mind.TypeGatewayRequest, &mindv1.GatewayRequest{})
	require.ErrorIs(t, err, mind.ErrBadTarget)

	_, err = f.req.Do(ctx, f.gw, mind.TypeGatewayResponse, &mindv1.GatewayResponse{})
	require.Error(t, err)

	_, err = f.req.Do(ctx, f.gw, mind.TypeGatewayRequest, &mindv1.LinkRequest{})
	require.ErrorIs(t, err, mind.ErrBodyType)

	f.req.SetTransport(nil)
	_, err = f.req.Do(ctx, f.gw, mind.TypeGatewayRequest, &mindv1.GatewayRequest{})
	require.ErrorIs(t, err, mind.ErrNoTransport)

	_, err = mind.NewRequester(mind.RequesterConfig{Keys: &mind.Keyring{}})
	require.ErrorIs(t, err, mind.ErrSourceMAC)

	_, err = mind.NewRequester(mind.RequesterConfig{Self: f.self})
	require.Error(t, err)
}

func TestRequester_doOnceSendsOneTry(t *testing.T) {
	f := newRequesterFixture(t, nil, nil)

	out := make(chan doResult, 1) // one result

	go func() {
		resp, err := f.req.DoOnce(t.Context(), f.gw, mind.TypeLinkRequest, &mindv1.LinkRequest{})
		out <- doResult{resp: resp, err: err}
	}()

	f.nextFrame(t)
	f.clock.BlockUntil(t, 1)
	f.clock.Advance(mind.RequestTimeout)

	require.ErrorIs(t, wait(t, out).err, mind.ErrNoReply)
	assert.Len(t, f.tr.Written(), 1, "node pulls are not retried")
}
