package timesync_test

import (
	"context"
	"encoding/binary"
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/openmanet/openmanetd/internal/timesync"
)

// fakeNTPD answers mode 6 requests from canned responses keyed by
// (opcode, association). Responses longer than fragSize are split into
// fragments, sent in reverse order to exercise reassembly.
type fakeNTPD struct {
	responses map[[2]uint16][]byte
	errorOp   byte
	fragSize  int
}

func (f *fakeNTPD) serve(t *testing.T) string {
	t.Helper()

	var lc net.ListenConfig

	pc, err := lc.ListenPacket(context.Background(), "udp", "127.0.0.1:0")
	require.NoError(t, err)

	done := make(chan struct{})

	go func() {
		defer close(done)

		buf := make([]byte, 512)

		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}

			f.reply(pc, addr, buf[:n])
		}
	}()

	t.Cleanup(func() {
		_ = pc.Close()

		<-done
	})

	return pc.LocalAddr().String()
}

func (f *fakeNTPD) reply(pc net.PacketConn, addr net.Addr, req []byte) {
	if len(req) < 12 || req[0]&0x07 != 6 {
		return
	}

	op := req[1] & 0x1f
	seq := binary.BigEndian.Uint16(req[2:])
	assoc := binary.BigEndian.Uint16(req[6:])

	if op == f.errorOp {
		_, _ = pc.WriteTo(header(op|0x80|0x40, seq, assoc, 0, 0), addr)

		return
	}

	data := f.responses[[2]uint16{uint16(op), assoc}]
	size := f.fragSize

	if size <= 0 {
		size = 468
	}

	var frags [][]byte

	for off := 0; off < len(data) || off == 0; off += size {
		end := min(off+size, len(data))
		flags := op | 0x80

		if end < len(data) {
			flags |= 0x20
		}

		frags = append(frags, append(header(flags, seq, assoc, off, end-off), data[off:end]...))

		if end == len(data) {
			break
		}
	}

	for i := len(frags) - 1; i >= 0; i-- {
		_, _ = pc.WriteTo(frags[i], addr)
	}
}

func header(flags byte, seq, assoc uint16, offset, count int) []byte {
	h := make([]byte, 12)
	h[0] = 2<<3 | 6
	h[1] = flags
	binary.BigEndian.PutUint16(h[2:], seq)
	binary.BigEndian.PutUint16(h[6:], assoc)
	binary.BigEndian.PutUint16(h[8:], uint16(offset)) //nolint:gosec // G115: test sizes are small
	binary.BigEndian.PutUint16(h[10:], uint16(count)) //nolint:gosec // G115: test sizes are small

	return h
}

func readStat(entries ...[2]uint16) []byte {
	out := make([]byte, 0, 4*len(entries))
	for _, e := range entries {
		out = binary.BigEndian.AppendUint16(out, e[0])
		out = binary.BigEndian.AppendUint16(out, e[1])
	}

	return out
}

// A broadcast client synced to a GPS node, as ntpd 4.2.8 reports it.
func meshClientNTPD() *fakeNTPD {
	return &fakeNTPD{
		fragSize: 40,
		responses: map[[2]uint16][]byte{
			{2, 0}: []byte("leap=00, stratum=2, refid=10.41.0.1, offset=-1.286040,\r\nsys_jitter=0.912, rootdisp=12.345, peer=40123\r\n"),
			// Peer status high byte: 0x08 broadcast, sel 0 (the unsynced broadcast
			// listener); 0x3e = authentic|reach|broadcast, sel 6 (system peer).
			{1, 0}:     readStat([2]uint16{40122, 0x0811}, [2]uint16{40123, 0x3e14}),
			{2, 40122}: []byte(`srcadr=10.41.255.255, stratum=16, refid="INIT", reach=0x0, offset=0.000000, jitter=0.000000`),
			{2, 40123}: []byte("srcadr=10.41.0.1, dstadr=10.41.0.4, stratum=1, refid=PPS, reach=0x3e, offset=-1.286040, jitter=0.954"),
		},
	}
}

func TestQueryControl_meshClient(t *testing.T) {
	addr := meshClientNTPD().serve(t)

	st, err := timesync.QueryControl(context.Background(), addr)
	require.NoError(t, err)

	assert.True(t, st.Sys.Synced())
	assert.Equal(t, 2, st.Sys.Stratum)
	assert.Equal(t, "10.41.0.1", st.Sys.RefID)
	assert.InDelta(t, -1.28604, st.Sys.OffsetMS, 1e-9)
	assert.InDelta(t, 0.912, st.Sys.JitterMS, 1e-9)
	assert.InDelta(t, 12.345, st.Sys.RootDispMS, 1e-9)
	assert.Equal(t, uint16(40123), st.Sys.SysPeer)

	require.Len(t, st.Peers, 2)
	assert.Equal(t, "10.41.255.255", st.Peers[0].SrcAddr)
	assert.Equal(t, "INIT", st.Peers[0].RefID)
	assert.Equal(t, timesync.SelectionReject, st.Peers[0].Selection)

	p := st.Peers[1]
	assert.Equal(t, "10.41.0.1", p.SrcAddr)
	assert.Equal(t, "10.41.0.4", p.DstAddr)
	assert.Empty(t, st.Peers[0].DstAddr, "missing dstadr stays empty")
	assert.Equal(t, 1, p.Stratum)
	assert.Equal(t, uint8(0o76), p.Reach)
	assert.Equal(t, timesync.SelectionSysPeer, p.Selection)
	assert.True(t, p.Authentic)
	assert.True(t, p.Reachable)
	assert.True(t, p.Broadcast)

	src, from := timesync.ClassifySource(st)
	assert.Equal(t, timesync.SourceMesh, src)
	assert.Equal(t, "10.41.0.1", from)
}

func TestQueryControl_errorResponse(t *testing.T) {
	f := meshClientNTPD()
	f.errorOp = 2

	_, err := timesync.QueryControl(context.Background(), f.serve(t))
	require.ErrorIs(t, err, timesync.ErrControl)
}

func TestQueryControl_noAnswer(t *testing.T) {
	var lc net.ListenConfig

	pc, err := lc.ListenPacket(context.Background(), "udp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = pc.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), timeoutShort/4)
	t.Cleanup(cancel)

	_, err = timesync.QueryControl(ctx, pc.LocalAddr().String())
	require.Error(t, err)
}

func TestClassifySource(t *testing.T) {
	gpsPeers := []timesync.PeerVars{
		{AssocID: 1, SrcAddr: "127.127.28.0", Selection: timesync.SelectionOutlier},
		{AssocID: 2, SrcAddr: "127.127.28.1", Selection: timesync.SelectionPPSPeer},
	}

	tests := []struct {
		name     string
		st       timesync.ControlStatus
		want     timesync.Source
		wantAddr string
	}{
		{name: "unsynced", st: timesync.ControlStatus{Sys: timesync.SysVars{Leap: 3, Stratum: 16}}, want: timesync.SourceNone},
		{name: "orphan", st: timesync.ControlStatus{Sys: timesync.SysVars{Leap: 0, Stratum: 10, RefID: "127.0.0.1"}}, want: timesync.SourceOrphan},
		{name: "orphan child", st: timesync.ControlStatus{Sys: timesync.SysVars{Leap: 0, Stratum: 11}}, want: timesync.SourceOrphan},
		{name: "anchor itself", st: timesync.ControlStatus{Sys: timesync.SysVars{Leap: 0, Stratum: 8, RefID: "127.0.0.1"}}, want: timesync.SourceOrphan},
		{
			name: "following an anchor",
			st: timesync.ControlStatus{
				Sys:   timesync.SysVars{Stratum: 9, SysPeer: 4},
				Peers: []timesync.PeerVars{{AssocID: 4, SrcAddr: "10.41.0.7", Stratum: 8}},
			},
			want:     timesync.SourceOrphan,
			wantAddr: "10.41.0.7",
		},
		{name: "pinned anchor itself", st: timesync.ControlStatus{Sys: timesync.SysVars{Leap: 0, Stratum: 7, RefID: "127.0.0.1"}}, want: timesync.SourceOrphan},
		{
			name: "stratum 6 from the mesh is still mesh",
			st: timesync.ControlStatus{
				Sys:   timesync.SysVars{Stratum: 6, SysPeer: 4},
				Peers: []timesync.PeerVars{{AssocID: 4, SrcAddr: "10.41.0.9", Stratum: 5, Authentic: true}},
			},
			want:     timesync.SourceMesh,
			wantAddr: "10.41.0.9",
		},
		{
			name: "gateway on an unauthenticated internet server",
			st: timesync.ControlStatus{
				Sys:   timesync.SysVars{Stratum: 2, SysPeer: 5},
				Peers: []timesync.PeerVars{{AssocID: 5, SrcAddr: "192.0.2.10", Stratum: 1}},
			},
			want:     timesync.SourceInternet,
			wantAddr: "192.0.2.10",
		},
		{name: "pps by selection", st: timesync.ControlStatus{Sys: timesync.SysVars{Stratum: 1}, Peers: gpsPeers}, want: timesync.SourcePPS},
		{
			name: "nmea by sys peer id",
			st: timesync.ControlStatus{
				Sys:   timesync.SysVars{Stratum: 1, SysPeer: 1},
				Peers: []timesync.PeerVars{{AssocID: 1, SrcAddr: "127.127.28.0"}},
			},
			want: timesync.SourceGPS,
		},
		{name: "synced without peer list", st: timesync.ControlStatus{Sys: timesync.SysVars{Stratum: 3}}, want: timesync.SourceMesh},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, addr := timesync.ClassifySource(tc.st)
			assert.Equal(t, tc.want, got)
			assert.Equal(t, tc.wantAddr, addr)
		})
	}

	for s, name := range map[timesync.Source]string{
		timesync.SourceNone: "none", timesync.SourceGPS: "gps", timesync.SourcePPS: "pps",
		timesync.SourceMesh: "mesh", timesync.SourceOrphan: "orphan", timesync.SourceInternet: "internet",
		timesync.Source(42): "unknown",
	} {
		assert.Equal(t, name, s.String())
	}
}
