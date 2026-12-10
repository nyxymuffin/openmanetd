package mind_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	mindv1 "github.com/openmanet/openmanetd/internal/api/openmanet/mind/v1"
	"github.com/openmanet/openmanetd/internal/meshgroup"
	"github.com/openmanet/openmanetd/internal/mind"
)

// counterReader yields 0, 1, 2, ... so every nonce differs and tests are
// deterministic.
type counterReader struct {
	mu sync.Mutex
	n  byte
}

func (r *counterReader) Read(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	for i := range p {
		p[i] = r.n
		r.n++
	}

	return len(p), nil
}

type responderFixture struct {
	r     *mind.Responder
	clock *fakeClock
	keys  *mind.Keyring
	codec *mind.BodyCodec
	self  mind.MAC
	peer  mind.MAC
	boot  mind.BootID

	mu    sync.Mutex // protects calls
	calls int

	seq   uint16
	nonce byte
}

func (f *responderFixture) Calls() int {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.calls
}

func linkHandler(f *responderFixture) mind.HandlerFunc {
	return func(_ context.Context, req mind.Request) (mind.Reply, error) {
		f.mu.Lock()
		f.calls++
		f.mu.Unlock()

		if _, ok := req.Body.(*mindv1.LinkRequest); !ok {
			return mind.Reply{}, errors.New("wrong body type")
		}

		return mind.Reply{Type: mind.TypeLinkResponse, Body: &mindv1.LinkResponse{Omitted: 3}}, nil
	}
}

func gatewayHandler(f *responderFixture) mind.HandlerFunc {
	return func(_ context.Context, _ mind.Request) (mind.Reply, error) {
		f.mu.Lock()
		f.calls++
		f.mu.Unlock()

		return mind.Reply{Type: mind.TypeGatewayResponse, Body: &mindv1.GatewayResponse{
			Hostname: "gw", Ipv4: []byte{10, 41, 0, 1},
		}}, nil
	}
}

func newResponderFixture(t *testing.T, group *mind.GroupKey, handlers func(f *responderFixture) map[mind.MessageType]mind.HandlerFunc) *responderFixture {
	t.Helper()

	f := &responderFixture{
		clock: newFakeClock(),
		keys:  &mind.Keyring{},
		codec: newCodec(t),
		self:  mustMAC(t, "02:00:00:00:00:01"),
		peer:  mustMAC(t, "02:00:00:00:00:02"),
		boot:  mind.BootID{1, 2, 3, 4, 5, 6, 7, 8},
	}

	if group != nil {
		f.keys.Set(group, f.clock.Now())
	}

	if handlers == nil {
		handlers = func(f *responderFixture) map[mind.MessageType]mind.HandlerFunc {
			return map[mind.MessageType]mind.HandlerFunc{
				mind.TypeLinkRequest:    linkHandler(f),
				mind.TypeGatewayRequest: gatewayHandler(f),
			}
		}
	}

	r, err := mind.NewResponder(mind.ResponderConfig{
		Self:     f.self,
		Boot:     f.boot,
		Keys:     f.keys,
		Codec:    f.codec,
		Rand:     &counterReader{n: 0x80},
		Now:      f.clock.Now,
		Handlers: handlers(f),
	})
	require.NoError(t, err)

	f.r = r

	return f
}

// request builds a request frame from src to the fixture's node, with a
// fresh nonce and sequence number.
func (f *responderFixture) request(t *testing.T, src mind.MAC, typ mind.MessageType, body mind.Message, key *mind.GroupKey) ([]byte, mind.Header) {
	t.Helper()

	f.seq++
	f.nonce++

	h := mind.Header{Dst: f.self, Src: src, Type: typ, Scope: mind.ScopeMesh, Seq: f.seq}
	h.Nonce[0] = f.nonce
	h.Nonce[1] = byte(f.seq)

	if key != nil {
		h.Scope = mind.ScopeGroup
	}

	b, err := f.codec.Encode(typ, body)
	require.NoError(t, err)

	frame, err := mind.EncodeFrame(h, b, key, nil)
	require.NoError(t, err)

	parsed, _, err := mind.ParseHeader(frame)
	require.NoError(t, err)

	return frame, parsed
}

func TestResponder_meshRequest(t *testing.T) {
	f := newResponderFixture(t, nil, nil)
	frame, req := f.request(t, f.peer, mind.TypeLinkRequest, &mindv1.LinkRequest{}, nil)

	reply, err := f.r.Handle(t.Context(), frame)
	require.NoError(t, err)
	require.NotNil(t, reply)

	h, body, err := mind.ParseHeader(reply)
	require.NoError(t, err)
	assert.Equal(t, f.peer, h.Dst)
	assert.Equal(t, f.self, h.Src)
	assert.Equal(t, mind.TypeLinkResponse, h.Type)
	assert.Equal(t, mind.ScopeMesh, h.Scope)
	assert.Equal(t, req.Seq, h.Seq, "a reply repeats the sequence")
	assert.Equal(t, req.Nonce, h.Nonce, "a mesh reply copies the request ID")
	assert.Equal(t, f.boot, h.Boot)

	msg, err := f.codec.Decode(mind.TypeLinkResponse, body)
	require.NoError(t, err)
	assert.Equal(t, uint32(3), msg.(*mindv1.LinkResponse).GetOmitted())
	assert.Equal(t, uint64(1), f.r.Stats().Answered)
}

func TestResponder_groupRequest(t *testing.T) {
	k := mustKey(t, 0, vectorGroup())
	f := newResponderFixture(t, k, nil)
	frame, req := f.request(t, f.peer, mind.TypeGatewayRequest, &mindv1.GatewayRequest{}, k)

	reply, err := f.r.Handle(t.Context(), frame)
	require.NoError(t, err)

	h, body, err := mind.ParseHeader(reply)
	require.NoError(t, err)
	assert.Equal(t, mind.ScopeGroup, h.Scope)
	assert.Equal(t, mind.TypeGatewayResponse, h.Type)
	assert.Equal(t, vectorGroup(), h.Group)
	assert.Equal(t, k.ID(), h.KeyID)
	assert.NotEqual(t, req.Nonce, h.Nonce, "a group reply has its own AEAD nonce")

	plain, _, err := mind.OpenFrame(reply, &h, body, []*mind.GroupKey{k}, &req.Nonce)
	require.NoError(t, err, "the reply opens bound to the request's nonce")

	msg, err := f.codec.Decode(mind.TypeGatewayResponse, plain)
	require.NoError(t, err)
	assert.Equal(t, "gw", msg.(*mindv1.GatewayResponse).GetHostname())
}

func TestResponder_previousKeyAnswersWithPreviousKey(t *testing.T) {
	old := mustKey(t, 0, vectorGroup())
	f := newResponderFixture(t, old, nil)
	f.keys.Set(mustKey(t, 1, vectorGroup()), f.clock.Now())

	frame, req := f.request(t, f.peer, mind.TypeGatewayRequest, &mindv1.GatewayRequest{}, old)

	reply, err := f.r.Handle(t.Context(), frame)
	require.NoError(t, err)

	h, body, err := mind.ParseHeader(reply)
	require.NoError(t, err)
	assert.Equal(t, old.ID(), h.KeyID)

	_, _, err = mind.OpenFrame(reply, &h, body, []*mind.GroupKey{old}, &req.Nonce)
	require.NoError(t, err)
}

func TestResponder_previousKeySharingKeyID(t *testing.T) {
	old := mustKey(t, sharedIDStartA, vectorGroup())
	next := mustKey(t, sharedIDStartB, vectorGroup())
	f := newResponderFixture(t, old, nil)
	f.keys.Set(next, f.clock.Now())

	frame, req := f.request(t, f.peer, mind.TypeGatewayRequest, &mindv1.GatewayRequest{}, old)

	reply, err := f.r.Handle(t.Context(), frame)
	require.NoError(t, err, "the current key fails, the previous key with the same ID opens it")

	h, body, err := mind.ParseHeader(reply)
	require.NoError(t, err)
	assert.Equal(t, old.ID(), h.KeyID)

	_, _, err = mind.OpenFrame(reply, &h, body, []*mind.GroupKey{next}, &req.Nonce)
	require.ErrorIs(t, err, mind.ErrOpen, "the reply is not sealed with the current key")

	_, used, err := mind.OpenFrame(reply, &h, body, []*mind.GroupKey{old}, &req.Nonce)
	require.NoError(t, err, "the reply is sealed with the key that opened the request")
	assert.True(t, used.Equal(old))
}

func nodeHandler(f *responderFixture) mind.HandlerFunc {
	return func(_ context.Context, _ mind.Request) (mind.Reply, error) {
		f.mu.Lock()
		f.calls++
		f.mu.Unlock()

		return mind.Reply{Type: mind.TypeNodeResponse, Body: &mindv1.NodeResponse{}}, nil
	}
}

func TestResponder_groupMismatch(t *testing.T) {
	mine := mustKey(t, 0, vectorGroup())
	theirs := mustKey(t, 0, meshgroup.GroupID{0x56, 0x78})

	cases := []struct {
		name  string
		group *mind.GroupKey
		key   *mind.GroupKey
	}{
		{"group request for another group", mine, theirs},
		{"group request to a node with no group", nil, theirs},
		{"mesh request from an ungrouped node to a grouped one", mine, nil},
	}

	types := []struct {
		typ  mind.MessageType
		body mind.Message
	}{
		{mind.TypeGatewayRequest, &mindv1.GatewayRequest{}},
		{mind.TypeNodeRequest, &mindv1.NodeRequest{}},
	}

	type test struct {
		name  string
		group *mind.GroupKey
		key   *mind.GroupKey
		typ   mind.MessageType
		body  mind.Message
	}

	var tests []test

	for _, ty := range types {
		for _, c := range cases {
			tests = append(tests, test{ty.typ.String() + " " + c.name, c.group, c.key, ty.typ, ty.body})
		}
	}

	handlers := func(f *responderFixture) map[mind.MessageType]mind.HandlerFunc {
		return map[mind.MessageType]mind.HandlerFunc{
			mind.TypeGatewayRequest: gatewayHandler(f),
			mind.TypeNodeRequest:    nodeHandler(f),
		}
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newResponderFixture(t, tc.group, handlers)
			frame, req := f.request(t, f.peer, tc.typ, tc.body, tc.key)

			reply, err := f.r.Handle(t.Context(), frame)
			require.NoError(t, err)

			h, body, err := mind.ParseHeader(reply)
			require.NoError(t, err)
			assert.Equal(t, mind.TypeGroupMismatch, h.Type)
			assert.Equal(t, mind.ScopeMesh, h.Scope, "every mesh member can read a mismatch")
			assert.Equal(t, req.Nonce, h.Nonce)
			assert.Equal(t, req.Seq, h.Seq)
			assert.Equal(t, f.peer, h.Dst)
			assert.Empty(t, body)
			assert.True(t, tc.typ.IsReply(h.Type))
			assert.Zero(t, f.Calls(), "the handler is not consulted")
			assert.Equal(t, uint64(1), f.r.Stats().Mismatches)
		})
	}
}

func TestResponder_ungroupedMeshGatewayRequest(t *testing.T) {
	f := newResponderFixture(t, nil, nil)
	frame, _ := f.request(t, f.peer, mind.TypeGatewayRequest, &mindv1.GatewayRequest{}, nil)

	reply, err := f.r.Handle(t.Context(), frame)
	require.NoError(t, err)

	h, _, err := mind.ParseHeader(reply)
	require.NoError(t, err)
	assert.Equal(t, mind.TypeGatewayResponse, h.Type)
	assert.Equal(t, mind.ScopeMesh, h.Scope)
}

func TestResponder_meshTypesIgnoreGroup(t *testing.T) {
	f := newResponderFixture(t, mustKey(t, 0, vectorGroup()), nil)
	frame, _ := f.request(t, f.peer, mind.TypeLinkRequest, &mindv1.LinkRequest{}, nil)

	reply, err := f.r.Handle(t.Context(), frame)
	require.NoError(t, err)

	h, _, err := mind.ParseHeader(reply)
	require.NoError(t, err)
	assert.Equal(t, mind.TypeLinkResponse, h.Type, "every node answers LINK_REQ")
}

func TestResponder_dropsUnopenable(t *testing.T) {
	k := mustKey(t, 0, vectorGroup())
	f := newResponderFixture(t, k, nil)

	// Same group, unknown key ID.
	frame, _ := f.request(t, f.peer, mind.TypeGatewayRequest, &mindv1.GatewayRequest{}, k)
	frame[17]++

	reply, err := f.r.Handle(t.Context(), frame)
	require.ErrorIs(t, err, mind.ErrNoGroupKey)
	assert.Nil(t, reply)

	// Same group and key ID, another CAK (as a removed member's forgery
	// after a key change would look).
	other := mustKey(t, sharedIDStartB, vectorGroup())
	require.Equal(t, k.ID(), other.ID(), "precondition: the keys share a key ID")

	frame, _ = f.request(t, f.peer, mind.TypeGatewayRequest, &mindv1.GatewayRequest{}, other)

	reply, err = f.r.Handle(t.Context(), frame)
	require.ErrorIs(t, err, mind.ErrOpen)
	assert.Nil(t, reply)

	// Plain corruption.
	frame, _ = f.request(t, f.peer, mind.TypeGatewayRequest, &mindv1.GatewayRequest{}, k)
	frame[len(frame)-1] ^= 1

	reply, err = f.r.Handle(t.Context(), frame)
	require.ErrorIs(t, err, mind.ErrOpen)
	assert.Nil(t, reply)

	assert.Equal(t, uint64(3), f.r.Stats().OpenFailed)
	assert.Zero(t, f.r.Stats().Answered, "a frame that fails to open is never answered")
	assert.Zero(t, f.r.Stats().Mismatches, "a request for this node's own group is never a mismatch")
	assert.Zero(t, f.Calls())
}

func TestResponder_paddedMeshRequest(t *testing.T) {
	f := newResponderFixture(t, nil, nil)
	frame, _ := f.request(t, f.peer, mind.TypeLinkRequest, &mindv1.LinkRequest{}, nil)
	require.Len(t, frame, mind.BodyOffset, "an empty-body request is under the Ethernet minimum")

	padded := append(append([]byte(nil), frame...), make([]byte, mind.MinFrameLen-len(frame))...)

	reply, err := f.r.Handle(t.Context(), padded)
	require.NoError(t, err, "zero padding to 60 bytes is tolerated")
	require.NotNil(t, reply)
	assert.Equal(t, 1, f.Calls())
}

func TestResponder_noticeRateLimit(t *testing.T) {
	f := newResponderFixture(t, nil, nil)
	notice := func(src mind.MAC) []byte {
		frame, _ := f.request(t, src, mind.TypeClaimNotice, &mindv1.ClaimNotice{
			Space: mindv1.SlotSpace_SLOT_SPACE_NODE, WinnerMac: src[:],
		}, nil)

		return frame
	}

	for i := range mind.PerSourceRate {
		_, err := f.r.Handle(t.Context(), notice(f.peer))
		require.ErrorIs(t, err, mind.ErrNotRequest, "notice %d goes to the sink", i)
	}

	_, err := f.r.Handle(t.Context(), notice(f.peer))
	require.ErrorIs(t, err, mind.ErrRateLimited, "the 11th notice from one source inside a second")
	assert.Equal(t, uint64(1), f.r.Stats().RateLimited)

	frame, _ := f.request(t, f.peer, mind.TypeLinkRequest, &mindv1.LinkRequest{}, nil)
	_, err = f.r.Handle(t.Context(), frame)
	require.NoError(t, err, "notices do not spend the request budget")

	for i := range mind.PerSourceRate {
		reply, _ := f.request(t, f.peer, mind.TypeLinkResponse, &mindv1.LinkResponse{}, nil)
		_, err = f.r.Handle(t.Context(), reply)
		require.ErrorIs(t, err, mind.ErrNotRequest, "reply %d is not limited", i)
	}

	for i := range mind.TotalRate - mind.PerSourceRate {
		_, err = f.r.Handle(t.Context(), notice(mind.MAC{0x02, 0, 0, 1, 0, byte(i)}))
		require.ErrorIs(t, err, mind.ErrNotRequest, "notice %d", i)
	}

	_, err = f.r.Handle(t.Context(), notice(mind.MAC{0x02, 0, 0, 2, 0, 0}))
	require.ErrorIs(t, err, mind.ErrRateLimited, "the 101st notice in one second")

	f.clock.Advance(time.Second)
	_, err = f.r.Handle(t.Context(), notice(f.peer))
	require.ErrorIs(t, err, mind.ErrNotRequest, "the window slides")
}

func TestResponder_dropsReplay(t *testing.T) {
	k := mustKey(t, 0, vectorGroup())
	f := newResponderFixture(t, k, nil)
	frame, _ := f.request(t, f.peer, mind.TypeGatewayRequest, &mindv1.GatewayRequest{}, k)

	_, err := f.r.Handle(t.Context(), frame)
	require.NoError(t, err)

	reply, err := f.r.Handle(t.Context(), frame)
	require.ErrorIs(t, err, mind.ErrReplay)
	assert.Nil(t, reply)
	assert.Equal(t, uint64(1), f.r.Stats().Replayed)
	assert.Equal(t, 1, f.Calls())
}

func TestResponder_perSourceRateLimit(t *testing.T) {
	f := newResponderFixture(t, nil, nil)

	for i := range mind.PerSourceRate {
		frame, _ := f.request(t, f.peer, mind.TypeLinkRequest, &mindv1.LinkRequest{}, nil)
		reply, err := f.r.Handle(t.Context(), frame)
		require.NoError(t, err, "request %d", i)
		require.NotNil(t, reply)
		f.clock.Advance(10 * time.Millisecond)
	}

	frame, _ := f.request(t, f.peer, mind.TypeLinkRequest, &mindv1.LinkRequest{}, nil)
	reply, err := f.r.Handle(t.Context(), frame)
	require.ErrorIs(t, err, mind.ErrRateLimited, "the 11th inside one second")
	assert.Nil(t, reply)

	other := mustMAC(t, "02:00:00:00:00:03")
	frame, _ = f.request(t, other, mind.TypeLinkRequest, &mindv1.LinkRequest{}, nil)
	_, err = f.r.Handle(t.Context(), frame)
	require.NoError(t, err, "another source has its own budget")

	// The first request was at t0; a second after it, one slot frees.
	f.clock.Advance(time.Second - 100*time.Millisecond)
	frame, _ = f.request(t, f.peer, mind.TypeLinkRequest, &mindv1.LinkRequest{}, nil)
	_, err = f.r.Handle(t.Context(), frame)
	require.NoError(t, err)

	frame, _ = f.request(t, f.peer, mind.TypeLinkRequest, &mindv1.LinkRequest{}, nil)
	_, err = f.r.Handle(t.Context(), frame)
	require.ErrorIs(t, err, mind.ErrRateLimited, "the sliding window still holds nine")

	assert.Equal(t, uint64(2), f.r.Stats().RateLimited)
}

func TestResponder_totalRateLimit(t *testing.T) {
	f := newResponderFixture(t, nil, nil)

	for i := range mind.TotalRate {
		src := mind.MAC{0x02, 0, 0, 1, 0, byte(i)}
		frame, _ := f.request(t, src, mind.TypeLinkRequest, &mindv1.LinkRequest{}, nil)
		_, err := f.r.Handle(t.Context(), frame)
		require.NoError(t, err, "request %d", i)
	}

	frame, _ := f.request(t, mind.MAC{0x02, 0, 0, 2, 0, 0}, mind.TypeLinkRequest, &mindv1.LinkRequest{}, nil)
	_, err := f.r.Handle(t.Context(), frame)
	require.ErrorIs(t, err, mind.ErrRateLimited, "the 101st in one second")

	f.clock.Advance(time.Second)
	frame, _ = f.request(t, mind.MAC{0x02, 0, 0, 2, 0, 0}, mind.TypeLinkRequest, &mindv1.LinkRequest{}, nil)
	_, err = f.r.Handle(t.Context(), frame)
	require.NoError(t, err)
}

func TestResponder_rateLimitBeforeCrypto(t *testing.T) {
	k := mustKey(t, 0, vectorGroup())
	f := newResponderFixture(t, k, nil)

	for range mind.PerSourceRate {
		frame, _ := f.request(t, f.peer, mind.TypeGatewayRequest, &mindv1.GatewayRequest{}, k)
		frame[len(frame)-1] ^= 1
		_, err := f.r.Handle(t.Context(), frame)
		require.ErrorIs(t, err, mind.ErrOpen)
	}

	frame, _ := f.request(t, f.peer, mind.TypeGatewayRequest, &mindv1.GatewayRequest{}, k)
	_, err := f.r.Handle(t.Context(), frame)
	require.ErrorIs(t, err, mind.ErrRateLimited, "forged frames spend the source's budget")
}

func TestResponder_otherDrops(t *testing.T) {
	f := newResponderFixture(t, nil, func(f *responderFixture) map[mind.MessageType]mind.HandlerFunc {
		return map[mind.MessageType]mind.HandlerFunc{
			mind.TypeLinkRequest: linkHandler(f),
			mind.TypeClaim: func(context.Context, mind.Request) (mind.Reply, error) {
				return mind.Reply{Type: mind.TypeLinkResponse, Body: &mindv1.LinkResponse{}}, nil // wrong reply type
			},
			mind.TypeGatewayRequest: func(context.Context, mind.Request) (mind.Reply, error) {
				return mind.Reply{}, nil // chooses not to answer
			},
		}
	})

	t.Run("malformed", func(t *testing.T) {
		_, err := f.r.Handle(t.Context(), []byte{1, 2, 3})
		require.ErrorIs(t, err, mind.ErrShortFrame)
		assert.Equal(t, uint64(1), f.r.Stats().Malformed)
	})

	t.Run("addressed to another node", func(t *testing.T) {
		frame, _ := f.request(t, f.peer, mind.TypeLinkRequest, &mindv1.LinkRequest{}, nil)
		frame[5] = 0x77
		_, err := f.r.Handle(t.Context(), frame)
		require.ErrorIs(t, err, mind.ErrNotForUs)
	})

	t.Run("from this node", func(t *testing.T) {
		frame, _ := f.request(t, f.self, mind.TypeLinkRequest, &mindv1.LinkRequest{}, nil)
		_, err := f.r.Handle(t.Context(), frame)
		require.ErrorIs(t, err, mind.ErrNotForUs)
	})

	t.Run("a reply", func(t *testing.T) {
		frame, _ := f.request(t, f.peer, mind.TypeLinkResponse, &mindv1.LinkResponse{}, nil)
		_, err := f.r.Handle(t.Context(), frame)
		require.ErrorIs(t, err, mind.ErrNotRequest)
	})

	t.Run("a notice", func(t *testing.T) {
		frame, _ := f.request(t, f.peer, mind.TypeClaimNotice, &mindv1.ClaimNotice{
			Space: mindv1.SlotSpace_SLOT_SPACE_NODE, WinnerMac: f.peer[:],
		}, nil)
		_, err := f.r.Handle(t.Context(), frame)
		require.ErrorIs(t, err, mind.ErrNotRequest, "a notice is never answered")
	})

	t.Run("no handler", func(t *testing.T) {
		frame, _ := f.request(t, f.peer, mind.TypeNodeRequest, &mindv1.NodeRequest{}, nil)
		_, err := f.r.Handle(t.Context(), frame)
		require.ErrorIs(t, err, mind.ErrNoHandler)
	})

	t.Run("wrong reply type", func(t *testing.T) {
		frame, _ := f.request(t, f.peer, mind.TypeClaim, &mindv1.Claim{
			Space: mindv1.SlotSpace_SLOT_SPACE_NODE, Ipv4: []byte{10, 41, 1, 1},
		}, nil)
		_, err := f.r.Handle(t.Context(), frame)
		require.ErrorIs(t, err, mind.ErrBadReply)
	})

	t.Run("invalid body", func(t *testing.T) {
		h := mind.Header{Dst: f.self, Src: f.peer, Type: mind.TypeClaim, Scope: mind.ScopeMesh}
		raw, err := (&mindv1.Claim{Space: mindv1.SlotSpace_SLOT_SPACE_NODE, Slot: 9999}).MarshalVT()
		require.NoError(t, err)
		frame, err := mind.EncodeFrame(h, raw, nil, nil)
		require.NoError(t, err)

		before := f.r.Stats().Malformed
		_, err = f.r.Handle(t.Context(), frame)
		require.Error(t, err)
		assert.Equal(t, before+1, f.r.Stats().Malformed)
	})

	t.Run("handler declines", func(t *testing.T) {
		frame, _ := f.request(t, f.peer, mind.TypeGatewayRequest, &mindv1.GatewayRequest{}, nil)
		reply, err := f.r.Handle(t.Context(), frame)
		require.NoError(t, err)
		assert.Nil(t, reply)
	})
}

func TestNewResponder_config(t *testing.T) {
	keys := &mind.Keyring{}
	self := mustMAC(t, "02:00:00:00:00:01")

	_, err := mind.NewResponder(mind.ResponderConfig{Keys: keys})
	require.ErrorIs(t, err, mind.ErrSourceMAC)

	_, err = mind.NewResponder(mind.ResponderConfig{Self: self})
	require.Error(t, err, "nil keyring")

	_, err = mind.NewResponder(mind.ResponderConfig{Self: self, Keys: keys, Handlers: map[mind.MessageType]mind.HandlerFunc{
		mind.TypeGroupMismatch: func(context.Context, mind.Request) (mind.Reply, error) { return mind.Reply{}, nil },
	}})
	require.Error(t, err, "GROUP_MISMATCH is the responder's own")

	_, err = mind.NewResponder(mind.ResponderConfig{Self: self, Keys: keys, Handlers: map[mind.MessageType]mind.HandlerFunc{
		mind.TypeLinkRequest: nil,
	}})
	require.Error(t, err, "nil handler")

	r, err := mind.NewResponder(mind.ResponderConfig{Self: self, Keys: keys})
	require.NoError(t, err, "defaults fill in codec, seen-set, rand and clock")
	assert.NotNil(t, r)
}

func TestResponder_serve(t *testing.T) {
	f := newResponderFixture(t, nil, nil)
	tr := newFakeTransport()

	request, _ := f.request(t, f.peer, mind.TypeLinkRequest, &mindv1.LinkRequest{}, nil)
	replyFrame, _ := f.request(t, f.peer, mind.TypeLinkResponse, &mindv1.LinkResponse{}, nil)

	sunk := make(chan mind.Header, 1) // one reply frame is queued
	sink := func(h mind.Header, frame []byte) {
		assert.Equal(t, replyFrame, frame)

		sunk <- h
	}

	tr.in <- replyFrame

	tr.in <- request

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1) // Serve's result

	go func() { done <- f.r.Serve(ctx, tr, sink) }()

	t.Cleanup(func() {
		cancel()
		<-done
	})

	h := <-sunk
	assert.Equal(t, mind.TypeLinkResponse, h.Type)

	<-tr.wrote
	written := tr.Written()
	require.Len(t, written, 1)

	wh, _, err := mind.ParseHeader(written[0])
	require.NoError(t, err)
	assert.Equal(t, mind.TypeLinkResponse, wh.Type)
	assert.Equal(t, f.peer, wh.Dst)

	cancel()
	require.NoError(t, <-done, "cancellation is a clean stop")

	done <- nil // let the cleanup's receive return

	assert.Equal(t, 1, tr.CloseCalls(), "Serve closes the transport")
}

func TestResponder_serveTransportError(t *testing.T) {
	f := newResponderFixture(t, nil, nil)
	tr := newFakeTransport()
	require.NoError(t, tr.Close()) // ReadFrame fails at once

	err := f.r.Serve(t.Context(), tr, nil)
	require.Error(t, err)
}

// blockingFixture is a responder whose LINK_REQ handler blocks until the
// test releases it, signaling each start.
func blockingFixture(t *testing.T) (*responderFixture, chan struct{}, chan struct{}) {
	t.Helper()

	started := make(chan struct{}, mind.ServeWorkers+1) // one signal per handler start
	release := make(chan struct{})

	f := newResponderFixture(t, nil, func(f *responderFixture) map[mind.MessageType]mind.HandlerFunc {
		link := linkHandler(f)

		return map[mind.MessageType]mind.HandlerFunc{
			mind.TypeLinkRequest: func(ctx context.Context, req mind.Request) (mind.Reply, error) {
				started <- struct{}{}

				select {
				case <-release:
				case <-ctx.Done():
					return mind.Reply{}, ctx.Err()
				}

				return link(ctx, req)
			},
		}
	})

	return f, started, release
}

func startServe(t *testing.T, f *responderFixture, tr *fakeTransport, sink mind.ReplySink) context.CancelFunc {
	t.Helper()

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1) // Serve's result

	go func() { done <- f.r.Serve(ctx, tr, sink) }()

	t.Cleanup(func() {
		cancel()
		assert.NoError(t, <-done)
	})

	return cancel
}

func TestResponder_serveSlowHandlerDoesNotBlockReplies(t *testing.T) {
	f, started, release := blockingFixture(t)
	tr := newFakeTransport()

	request, _ := f.request(t, f.peer, mind.TypeLinkRequest, &mindv1.LinkRequest{}, nil)
	replyFrame, _ := f.request(t, f.peer, mind.TypeLinkResponse, &mindv1.LinkResponse{}, nil)

	sunk := make(chan mind.Header, 1) // one reply frame is queued

	tr.in <- request

	tr.in <- replyFrame

	startServe(t, f, tr, func(h mind.Header, _ []byte) { sunk <- h })

	<-started

	h := <-sunk // arrives while the handler is still blocked
	assert.Equal(t, mind.TypeLinkResponse, h.Type)
	assert.Empty(t, tr.Written(), "the request is not answered yet")

	close(release)
	<-tr.wrote

	written := tr.Written()
	require.Len(t, written, 1)

	wh, _, err := mind.ParseHeader(written[0])
	require.NoError(t, err)
	assert.Equal(t, mind.TypeLinkResponse, wh.Type)
}

func TestResponder_serveDropsWhenWorkersBusy(t *testing.T) {
	f, started, release := blockingFixture(t)
	tr := newFakeTransport()

	for range mind.ServeWorkers + 1 {
		request, _ := f.request(t, f.peer, mind.TypeLinkRequest, &mindv1.LinkRequest{}, nil)
		tr.in <- request
	}

	marker, _ := f.request(t, f.peer, mind.TypeLinkResponse, &mindv1.LinkResponse{}, nil)
	tr.in <- marker

	sunk := make(chan struct{}, 1) // the marker frame

	startServe(t, f, tr, func(mind.Header, []byte) { sunk <- struct{}{} })

	for range mind.ServeWorkers {
		<-started
	}

	<-sunk // the read loop has passed every request

	assert.Equal(t, uint64(1), f.r.Stats().Busy, "the request over ServeWorkers is dropped, not queued")

	close(release)

	for range mind.ServeWorkers {
		<-tr.wrote
	}

	assert.Len(t, tr.Written(), mind.ServeWorkers)
	assert.Equal(t, mind.ServeWorkers, f.Calls())
}

func TestResponder_serveObservesAdmittedRequestsOnly(t *testing.T) {
	f := newResponderFixture(t, nil, nil)

	seen := make(chan mind.Header, 4) // one per frame queued below

	r, err := mind.NewResponder(mind.ResponderConfig{
		Self: f.self, Keys: f.keys, Codec: f.codec, Now: f.clock.Now,
		Observe: func(h mind.Header) { seen <- h },
	})
	require.NoError(t, err)

	f.r = r
	tr := newFakeTransport()

	reply, _ := f.request(t, f.peer, mind.TypeLinkResponse, &mindv1.LinkResponse{}, nil)
	request, _ := f.request(t, f.peer, mind.TypeLinkRequest, &mindv1.LinkRequest{}, nil)
	other, _ := f.request(t, f.peer, mind.TypeLinkRequest, &mindv1.LinkRequest{}, nil)
	other[0] ^= 0x02 // addressed to another node

	tr.in <- other

	tr.in <- reply

	tr.in <- request

	startServe(t, f, tr, nil)

	// The reply and the frame for another node are handled on the read
	// goroutine before the request reaches a worker, so they would be
	// observed first.
	assert.Equal(t, mind.TypeLinkRequest, (<-seen).Type, "requests are observed even with no handler")
	assert.Empty(t, seen, "replies (the requester's to observe) and frames for another node are not")
}

// TestResponder_observeAfterRateLimitAndOpen covers the boot-change
// re-claim's input: a request over the rate limit, or a group frame that
// does not open or is replayed, is never observed.
func TestResponder_observeAfterRateLimitAndOpen(t *testing.T) {
	gid := meshgroup.GroupID{0x12, 0x34}
	key := mustKey(t, 1, gid)
	f := newResponderFixture(t, key, nil)
	obs := &fakeObserver{}

	r, err := mind.NewResponder(mind.ResponderConfig{
		Self: f.self, Keys: f.keys, Codec: f.codec, Now: f.clock.Now, Observe: obs.Observe,
		Handlers: map[mind.MessageType]mind.HandlerFunc{mind.TypeGatewayRequest: gatewayHandler(f)},
	})
	require.NoError(t, err)

	frame, _ := f.request(t, f.peer, mind.TypeGatewayRequest, &mindv1.GatewayRequest{}, key)
	_, err = r.Handle(t.Context(), frame)
	require.NoError(t, err)
	assert.Len(t, obs.Headers(), 1, "an opened request is observed")

	_, err = r.Handle(t.Context(), frame)
	require.ErrorIs(t, err, mind.ErrReplay)

	tampered, _ := f.request(t, f.peer, mind.TypeGatewayRequest, &mindv1.GatewayRequest{}, key)
	tampered[len(tampered)-1] ^= 1
	_, err = r.Handle(t.Context(), tampered)
	require.Error(t, err)
	assert.Len(t, obs.Headers(), 1, "a replay or a frame that fails to open is not")

	for range mind.PerSourceRate {
		next, _ := f.request(t, f.peer, mind.TypeGatewayRequest, &mindv1.GatewayRequest{}, key)
		_, err = r.Handle(t.Context(), next)
	}

	// The replay and the tampered frame spent two of the window's
	// PerSourceRate admissions, so the last two of the loop are limited.
	require.ErrorIs(t, err, mind.ErrRateLimited)
	assert.Len(t, obs.Headers(), mind.PerSourceRate-2, "a request over the rate limit is not")
}
