package mind_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/openmanet/openmanetd/internal/meshgroup"
	"github.com/openmanet/openmanetd/internal/mind"
)

func groupHeader(t *testing.T, typ mind.MessageType) mind.Header {
	t.Helper()

	h := sampleHeader(t)
	h.Type = typ
	h.Scope = mind.ScopeGroup

	return h
}

func TestEncodeFrame_meshPlain(t *testing.T) {
	h := sampleHeader(t)
	h.KeyID = 7                          // forced to 0 in mesh scope
	h.Group = meshgroup.GroupID{0x01, 0} // forced to 0 in mesh scope

	frame, err := mind.EncodeFrame(h, []byte{1, 2, 3}, nil, nil)
	require.NoError(t, err)
	assert.Len(t, frame, mind.BodyOffset+3, "40-byte header in mesh scope")

	got, body, err := mind.ParseHeader(frame)
	require.NoError(t, err)
	assert.Zero(t, got.KeyID)
	assert.True(t, got.Group.IsZero())

	plain, key, err := mind.OpenFrame(frame, &got, body, nil, nil)
	require.NoError(t, err)
	assert.Nil(t, key)
	assert.Equal(t, []byte{1, 2, 3}, plain)
}

func TestEncodeFrame_scopeAndSize(t *testing.T) {
	k := mustKey(t, 0, vectorGroup())

	_, err := mind.EncodeFrame(sampleHeader(t), nil, k, nil)
	require.ErrorIs(t, err, mind.ErrKeyScope, "a key for mesh scope")

	_, err = mind.EncodeFrame(groupHeader(t, mind.TypeGatewayRequest), nil, nil, nil)
	require.ErrorIs(t, err, mind.ErrKeyScope, "no key for group scope")

	_, err = mind.EncodeFrame(sampleHeader(t), make([]byte, mind.MaxBodyLen+1), nil, nil)
	require.ErrorIs(t, err, mind.ErrLongFrame)

	h := sampleHeader(t)
	h.Scope = 0
	_, err = mind.EncodeFrame(h, nil, nil, nil)
	require.ErrorIs(t, err, mind.ErrScope)
}

func TestSealOpen_groupRequest(t *testing.T) {
	k := mustKey(t, 0, vectorGroup())

	frame, err := mind.EncodeFrame(groupHeader(t, mind.TypeNodeRequest), []byte("hello"), k, nil)
	require.NoError(t, err)
	assert.Len(t, frame, mind.BodyOffset+5+mind.TagLen, "56 bytes of overhead after Ethernet in group scope")

	h, body, err := mind.ParseHeader(frame)
	require.NoError(t, err)
	assert.Equal(t, k.ID(), h.KeyID)
	assert.Equal(t, vectorGroup(), h.Group)
	assert.NotContains(t, string(body), "hello", "the body is sealed")

	plain, used, err := mind.OpenFrame(frame, &h, body, []*mind.GroupKey{k}, nil)
	require.NoError(t, err)
	assert.Equal(t, []byte("hello"), plain)
	assert.True(t, used.Equal(k))

	_, _, err = mind.OpenFrame(frame, &h, body, []*mind.GroupKey{mustKey(t, 1, vectorGroup())}, nil)
	require.ErrorIs(t, err, mind.ErrOpen, "another CAK")

	_, _, err = mind.OpenFrame(frame, &h, body, nil, nil)
	require.ErrorIs(t, err, mind.ErrNoGroupKey)
}

func TestSealOpen_headerIsAuthenticated(t *testing.T) {
	k := mustKey(t, 0, vectorGroup())

	frame, err := mind.EncodeFrame(groupHeader(t, mind.TypeNodeRequest), []byte("hello"), k, nil)
	require.NoError(t, err)

	// Every header byte that ParseHeader still accepts after a flip must
	// make the frame fail to open.
	for _, off := range []int{0, 5, 6, 11, 15, 20, 21, 22, 29, 30, 53} {
		tampered := append([]byte(nil), frame...)
		if off == 15 {
			tampered[off] = byte(mind.TypeGatewayRequest)
		} else {
			tampered[off] ^= 0x02
		}

		h, body, parseErr := mind.ParseHeader(tampered)
		require.NoError(t, parseErr, "offset %d", off)

		_, _, err := mind.OpenFrame(tampered, &h, body, []*mind.GroupKey{k}, nil)
		require.ErrorIs(t, err, mind.ErrOpen, "offset %d", off)
	}

	tampered := append([]byte(nil), frame...)
	tampered[len(tampered)-1] ^= 1
	h, body, err := mind.ParseHeader(tampered)
	require.NoError(t, err)
	_, _, err = mind.OpenFrame(tampered, &h, body, []*mind.GroupKey{k}, nil)
	require.ErrorIs(t, err, mind.ErrOpen, "tag")
}

func TestSealOpen_replyBoundToRequestNonce(t *testing.T) {
	k := mustKey(t, 0, vectorGroup())

	var reqNonce, otherNonce mind.Nonce
	copy(reqNonce[:], seqBytes(mind.NonceLen, 0x80))
	copy(otherNonce[:], seqBytes(mind.NonceLen, 0x90))

	frame, err := mind.EncodeFrame(groupHeader(t, mind.TypeNodeResponse), []byte("answer"), k, &reqNonce)
	require.NoError(t, err)

	h, body, err := mind.ParseHeader(frame)
	require.NoError(t, err)

	plain, _, err := mind.OpenFrame(frame, &h, body, []*mind.GroupKey{k}, &reqNonce)
	require.NoError(t, err)
	assert.Equal(t, []byte("answer"), plain)

	_, _, err = mind.OpenFrame(frame, &h, body, []*mind.GroupKey{k}, &otherNonce)
	require.ErrorIs(t, err, mind.ErrOpen, "a reply to another request")

	_, _, err = mind.OpenFrame(frame, &h, body, []*mind.GroupKey{k}, nil)
	require.ErrorIs(t, err, mind.ErrOpen, "a reply replayed as a request")
}

func TestSeenSet_dropsReplays(t *testing.T) {
	clk := newFakeClock()
	s := mind.NewSeenSet()
	src := mustMAC(t, "02:00:00:00:00:09")
	other := mustMAC(t, "02:00:00:00:00:0a")

	var n mind.Nonce
	copy(n[:], seqBytes(mind.NonceLen, 1))

	assert.True(t, s.Add(src, n, clk.Now()))
	assert.False(t, s.Add(src, n, clk.Now()), "replay")
	assert.True(t, s.Add(other, n, clk.Now()), "the same nonce from another source")
	assert.Equal(t, 2, s.Len())

	clk.Advance(mind.SeenLifetime - time.Second)
	assert.False(t, s.Add(src, n, clk.Now()), "still held just before 1,260 s")

	clk.Advance(time.Second)
	assert.True(t, s.Add(src, n, clk.Now()), "pruned 1,260 s after receipt")

	s.Prune(clk.Now().Add(mind.SeenLifetime))
	assert.Zero(t, s.Len())
}

func TestSeenSet_perSourceLimit(t *testing.T) {
	clk := newFakeClock()
	s := mind.NewSeenSet()
	src := mustMAC(t, "02:00:00:00:00:09")

	nonce := func(i int) mind.Nonce {
		var n mind.Nonce

		n[0], n[1] = byte(i>>8), byte(i)

		return n
	}

	for i := range mind.SeenPerSource + 1 {
		require.True(t, s.Add(src, nonce(i), clk.Now()))
		clk.Advance(time.Millisecond)
	}

	assert.Equal(t, mind.SeenPerSource, s.Len(), "512 nonces per source")
	assert.True(t, s.Add(src, nonce(0), clk.Now()), "the oldest was dropped")
	assert.False(t, s.Add(src, nonce(mind.SeenPerSource), clk.Now()), "the newest is kept")
}

func TestSeenSet_totalLimit(t *testing.T) {
	clk := newFakeClock()
	s := mind.NewSeenSet()

	var n mind.Nonce

	sources := mind.SeenTotal/mind.SeenPerSource + 1
	first := mind.MAC{0x02, 0, 0, 0, 0, 0}

	for i := range sources {
		src := mind.MAC{0x02, 0, 0, 0, byte(i >> 8), byte(i)}

		for j := range mind.SeenPerSource {
			n[0], n[1] = byte(j>>8), byte(j)
			s.Add(src, n, clk.Now())
		}

		clk.Advance(time.Millisecond)
	}

	assert.Equal(t, mind.SeenTotal, s.Len(), "65,536 nonces in total")

	n[0], n[1] = 0, 0
	assert.True(t, s.Add(first, n, clk.Now()), "the oldest source's oldest nonce was evicted")
}
