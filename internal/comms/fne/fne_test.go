package fne

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/openmanet/openmanetd/internal/comms/p25crypt"
)

// vectors reads testdata/fnecore_wire.txt into kind → lines of fields.
func vectors(t *testing.T) map[string][][]string {
	t.Helper()

	f, err := os.Open("testdata/fnecore_wire.txt")
	require.NoError(t, err)
	t.Cleanup(func() { _ = f.Close() })

	out := map[string][][]string{}
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 1<<16)

	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) > 0 && fields[0] != "#" {
			out[fields[0]] = append(out[fields[0]], fields[1:])
		}
	}

	require.NoError(t, sc.Err())

	return out
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()

	b, err := hex.DecodeString(s)
	require.NoError(t, err)

	return b
}

func TestCRC16_matchesFnecore(t *testing.T) {
	for _, v := range vectors(t)["crc"] {
		want, err := hex.DecodeString(v[1])
		require.NoError(t, err)
		assert.Equal(t, binary.BigEndian.Uint16(want), crc16(unhex(t, v[0])), "message %s", v[0][:16])
	}
}

func TestAppendFrame_matchesFnecore(t *testing.T) {
	want := unhex(t, vectors(t)["frame"][0][0])
	msg := want[frameOverhead:]

	got := appendFrame(nil, header{function: funcRPTL, subfunc: subfuncNOP, seq: 0x1234, streamID: 0xDEADBEEF, peerID: 1234567},
		1234567, 0, msg)

	require.Len(t, got, len(want))
	copy(got[4:8], want[4:8]) // fnecore's timestamp comes from the clock
	assert.Equal(t, want, got)

	h, m, err := parseFrame(want)
	require.NoError(t, err)
	assert.Equal(t, header{function: funcRPTL, subfunc: subfuncNOP, seq: 0x1234, streamID: 0xDEADBEEF, peerID: 1234567}, h)
	assert.Equal(t, msg, m)
}

func TestParseFrame_rejects(t *testing.T) {
	good := appendFrame(nil, header{function: funcPing}, 1, 0, []byte{1, 2, 3})

	badCRC := append([]byte(nil), good...)
	badCRC[len(badCRC)-1] ^= 1

	badLen := append([]byte(nil), good...)
	binary.BigEndian.PutUint32(badLen[28:], 99)

	noExt := append([]byte(nil), good...)
	noExt[0] = 0x80

	for name, b := range map[string][]byte{
		"short": good[:20], "CRC": badCRC, "length": badLen, "no extension": noExt,
	} {
		_, _, err := parseFrame(b)
		assert.ErrorIs(t, err, errFrame, name)
	}

	// Link-crypto padding after the message is ignored.
	_, msg, err := parseFrame(append(good, 0, 0, 0))
	require.NoError(t, err)
	assert.Equal(t, []byte{1, 2, 3}, msg)
}

func TestLinkCrypt_opensFnecore(t *testing.T) {
	v := vectors(t)["link"][0]
	lc, err := newLinkCrypt(unhex(t, v[0]))
	require.NoError(t, err)

	wire := append(append([]byte{0xC0, 0xFE}, unhex(t, v[2])...), unhex(t, v[3])...)
	plain, err := lc.open(wire)
	require.NoError(t, err)

	want := unhex(t, v[1])
	assert.Equal(t, want, plain[:len(want)])
	assert.Equal(t, make([]byte, len(plain)-len(want)), plain[len(want):], "zero padding")
}

func TestLinkCrypt_roundTrip(t *testing.T) {
	lc, err := newLinkCrypt(make([]byte, PresharedKeyLen))
	require.NoError(t, err)

	for _, n := range []int{1, 16, 37} {
		plain := make([]byte, n)
		for i := range plain {
			plain[i] = byte(i + 1)
		}

		wire, err := lc.seal(plain)
		require.NoError(t, err)
		assert.Zero(t, (len(wire)-linkOverhead)%16)

		got, err := lc.open(wire)
		require.NoError(t, err)
		assert.Equal(t, plain, got[:n])
	}

	_, err = lc.open([]byte{0xC0, 0xFE, 1, 2})
	assert.ErrorIs(t, err, errLinkCrypt)

	_, err = lc.open(make([]byte, linkOverhead+16))
	assert.ErrorIs(t, err, errLinkCrypt, "missing magic")

	_, err = newLinkCrypt(make([]byte, 16))
	assert.Error(t, err)
}

func testLDU(second, encrypted bool) LDU {
	l := LDU{Src: 0x123456, Dst: 0x00ABCD, AlgID: p25crypt.AlgIDClear, Second: second}
	for i := range l.Frames {
		for j := range l.Frames[i] {
			l.Frames[i][j] = byte(0x10*i + j)
		}
	}

	if encrypted {
		l.AlgID, l.KeyID, l.MI = p25crypt.AlgIDAES256, 0x1234, p25crypt.MI{1, 2, 3, 4, 5, 6, 7, 8}
	}

	return l
}

// TestEncodeLDU1_layout checks the DFSI layout at the offsets DVMProject
// receivers test (dvmconsole checks the type bytes at these positions).
func TestEncodeLDU1_layout(t *testing.T) {
	l := testLDU(false, true)

	var b [p25MsgLen]byte

	encodeLDU(b[:], &l)

	assert.Equal(t, "P25D", string(b[:4]))
	assert.Equal(t, []byte{0x12, 0x34, 0x56}, b[5:8], "source")
	assert.Equal(t, []byte{0x00, 0xAB, 0xCD}, b[8:11], "talk group")
	assert.Equal(t, byte(0x05), b[22], "DUID")
	assert.Equal(t, byte(178), b[23], "length")
	assert.Equal(t, byte(0x08), b[14]&0x08)
	assert.Equal(t, []byte{0x01, 0x84, 0x12, 0x34}, b[180:184])
	assert.Equal(t, l.MI[:], b[184:193], "LDU1 header MI is the current superframe's")

	d := b[24:]
	imbeAt := []int{10, 1, 5, 5, 5, 5, 5, 5, 4}

	for i, off := range []int{0, 22, 36, 53, 70, 87, 104, 121, 138} {
		assert.Equal(t, byte(0x62+i), d[off], "frame %d type", i)
		assert.Equal(t, l.Frames[i][:], d[off+imbeAt[i]:off+imbeAt[i]+11], "frame %d codeword", i)
	}

	assert.Equal(t, byte(0x44), d[36+3], "service options: protected, priority 4")
	assert.Equal(t, []byte{0x00, 0xAB, 0xCD}, d[53+1:53+4])
	assert.Equal(t, []byte{0x12, 0x34, 0x56}, d[70+1:70+4])
}

func TestEncodeLDU2_layout(t *testing.T) {
	l := testLDU(true, true)
	next := p25crypt.NextMI(l.MI)

	var b [p25MsgLen]byte

	encodeLDU(b[:], &l)

	assert.Equal(t, byte(0x0A), b[22])
	assert.Equal(t, next[:], b[184:193], "LDU2 header carries the next MI")

	d := b[24:]
	for i, off := range []int{0, 22, 36, 53, 70, 87, 104, 121, 138} {
		assert.Equal(t, byte(0x6B+i), d[off], "frame %d type", i)
	}

	got := append(append(append([]byte{}, d[37:40]...), d[54:57]...), d[71:74]...)
	assert.Equal(t, next[:], got, "encryption sync MI")
	assert.Equal(t, []byte{0x84, 0x12, 0x34}, d[88:91], "algorithm and key ID")
}

func TestDecodeP25_roundTrip(t *testing.T) {
	for _, tc := range []struct {
		name              string
		second, encrypted bool
	}{
		{"clear LDU1", false, false}, {"clear LDU2", true, false},
		{"encrypted LDU1", false, true}, {"encrypted LDU2", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := testLDU(tc.second, tc.encrypted)

			var b [p25MsgLen]byte

			encodeLDU(b[:], &l)

			var m P25Message
			require.NoError(t, decodeP25(b[:], &m))
			assert.Equal(t, P25Voice, m.Kind)
			assert.Equal(t, l.Frames, m.LDU.Frames)
			assert.Equal(t, l.Src, m.LDU.Src)
			assert.Equal(t, l.Dst, m.LDU.Dst)
			assert.Equal(t, l.AlgID, m.LDU.AlgID)
			assert.Equal(t, tc.second, m.LDU.Second)

			switch {
			case tc.encrypted && tc.second:
				assert.False(t, m.HasMI)
				assert.Equal(t, p25crypt.NextMI(l.MI), m.NextMI)
				assert.Equal(t, l.KeyID, m.LDU.KeyID)
			case tc.encrypted:
				assert.True(t, m.HasMI)
				assert.Equal(t, l.MI, m.LDU.MI)
				assert.Equal(t, l.KeyID, m.LDU.KeyID)
			default:
				assert.False(t, m.HasMI)
			}
		})
	}
}

func TestDecodeP25_TDUAndJunk(t *testing.T) {
	var b [p25MsgLen]byte

	encodeTDU(b[:], 7, 9)

	var m P25Message
	require.NoError(t, decodeP25(b[:], &m))
	assert.Equal(t, P25End, m.Kind)
	assert.Equal(t, uint32(9), m.LDU.Dst)

	l := testLDU(false, false)
	encodeLDU(b[:], &l)
	b[24+53] = 0 // corrupt a DFSI type byte
	assert.ErrorIs(t, decodeP25(b[:], &m), errFrame)
	assert.ErrorIs(t, decodeP25([]byte("nope"), &m), errFrame)
}

// fakeMaster is a minimal FNE master on loopback: it runs the login
// handshake, answers pings, and records P25 messages.
type fakeMaster struct {
	details  map[string]any
	conn     *net.UDPConn
	link     *linkCrypt
	peer     *net.UDPAddr
	t        *testing.T
	password string
	affils   [][]byte
	p25      [][]byte
	pings    int
	mu       sync.Mutex
	salt     [4]byte
	authOK   bool
	nakNext  bool
}

func newFakeMaster(t *testing.T, password string, key []byte) *fakeMaster {
	t.Helper()

	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)

	m := &fakeMaster{t: t, conn: conn, password: password, salt: [4]byte{1, 2, 3, 4}}

	if key != nil {
		m.link, err = newLinkCrypt(key)
		require.NoError(t, err)
	}

	done := make(chan struct{})

	go func() {
		defer close(done)

		m.serve()
	}()

	t.Cleanup(func() {
		_ = conn.Close()

		<-done
	})

	return m
}

func (m *fakeMaster) addr() string { return m.conn.LocalAddr().String() }

func (m *fakeMaster) serve() {
	buf := make([]byte, 2048)

	for {
		n, from, err := m.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}

		b := buf[:n]
		if m.link != nil {
			if b, err = m.link.open(b); err != nil {
				continue
			}
		}

		h, msg, err := parseFrame(b)
		if err != nil {
			continue
		}

		m.mu.Lock()
		m.peer = from
		m.mu.Unlock()
		m.handle(h, msg)
	}
}

func (m *fakeMaster) handle(h header, msg []byte) {
	ack := func() {
		out := append([]byte("RPTACK"), m.salt[:]...)
		m.send(header{function: funcACK, subfunc: subfuncNOP, peerID: h.peerID}, out)
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	switch h.function {
	case funcRPTL:
		if m.nakNext {
			m.nakNext = false
			m.send(header{function: funcNAK, peerID: h.peerID}, make([]byte, 12))

			return
		}

		ack()
	case funcRPTK:
		want := sha256Salted(m.salt[:], m.password)
		m.authOK = string(msg[8:]) == string(want)

		if m.authOK {
			ack()
		}
	case funcRPTC:
		m.details = map[string]any{}
		_ = json.Unmarshal(msg[8:], &m.details)

		ack()
	case funcPing:
		m.pings++
		m.send(header{function: funcPong, peerID: h.peerID}, []byte{0})
	case funcProtocol:
		m.p25 = append(m.p25, append([]byte(nil), msg...))
	case funcAnnounce:
		m.affils = append(m.affils, append([]byte(nil), msg...))
	}
}

// send must be called with mu held.
func (m *fakeMaster) send(h header, msg []byte) {
	b := appendFrame(nil, h, 1, 0, msg)

	if m.link != nil {
		var err error

		b, err = m.link.seal(b)
		require.NoError(m.t, err)
	}

	_, _ = m.conn.WriteToUDP(b, m.peer)
}

func (m *fakeMaster) sendP25(streamID uint32, msg []byte) {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.send(header{function: funcProtocol, subfunc: subfuncP25, streamID: streamID}, msg)
}

func startPeer(t *testing.T, cfg Config) *Peer {
	t.Helper()

	cfg.Log = zerolog.Nop()
	p, err := NewPeer(cfg)
	require.NoError(t, err)
	p.SetPingIntervalForTest(20 * time.Millisecond)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})

	go func() {
		defer close(done)

		_ = p.Run(ctx)
	}()

	t.Cleanup(func() {
		cancel()
		<-done
	})

	return p
}

func TestLoginHash_matchesFnecore(t *testing.T) {
	v := vectors(t)["auth"][0]
	assert.Equal(t, unhex(t, v[2]), sha256Salted(unhex(t, v[0]), v[1]))
}

func TestPeer_loginAndVoice(t *testing.T) {
	for _, tc := range []struct {
		name string
		key  []byte
	}{{name: "plain UDP"}, {name: "preshared key", key: make([]byte, PresharedKeyLen)}} {
		t.Run(tc.name, func(t *testing.T) {
			master := newFakeMaster(t, "s3cret", tc.key)
			connected := make(chan struct{}, 4)
			got := make(chan P25Message, 4)

			p := startPeer(t, Config{
				Address: master.addr(), Password: "s3cret", PeerID: 1234567, Identity: "MESH-GW",
				PresharedKey: tc.key,
				OnConnected:  func() { connected <- struct{}{} },
				OnP25:        func(_ uint32, m *P25Message) { got <- *m },
			})

			select {
			case <-connected:
			case <-time.After(5 * time.Second):
				t.Fatal("never logged in")
			}

			assert.True(t, p.Stats.Connected.Load())

			master.mu.Lock()
			assert.True(t, master.authOK)
			assert.Equal(t, "MESH-GW", master.details["identity"])
			assert.EqualValues(t, peerClassConsole, master.details["peerClass"])
			master.mu.Unlock()

			l := testLDU(false, true)
			require.NoError(t, p.SendLDU(42, 0, &l))
			require.NoError(t, p.Affiliate(0x123456, 0xABCD))
			require.NoError(t, p.SendTDU(42, 0x123456, 0xABCD))

			require.Eventually(t, func() bool {
				master.mu.Lock()
				defer master.mu.Unlock()

				return len(master.p25) == 5 && len(master.affils) == 1 && master.pings > 0
			}, 5*time.Second, 5*time.Millisecond)

			var b [p25MsgLen]byte

			encodeLDU(b[:], &l)
			master.sendP25(77, b[:])

			select {
			case m := <-got:
				assert.Equal(t, l.Frames, m.LDU.Frames)
				assert.Equal(t, l.MI, m.LDU.MI)
			case <-time.After(5 * time.Second):
				t.Fatal("P25 from master never arrived")
			}
		})
	}
}

func TestPeer_reloginAfterNAK(t *testing.T) {
	master := newFakeMaster(t, "pw", nil)
	master.mu.Lock()
	master.nakNext = true
	master.mu.Unlock()

	connected := make(chan struct{}, 1)

	startPeer(t, Config{Address: master.addr(), Password: "pw", PeerID: 9, OnConnected: func() { connected <- struct{}{} }})

	select {
	case <-connected:
	case <-time.After(5 * time.Second):
		t.Fatal("never logged in after a NAK")
	}
}

func TestPeer_sendWhileDisconnected(t *testing.T) {
	p, err := NewPeer(Config{Address: "127.0.0.1:1", Password: "x", PeerID: 1})
	require.NoError(t, err)

	l := testLDU(false, false)
	assert.ErrorIs(t, p.SendLDU(1, 0, &l), errNotConnected)
}

func TestNewPeer_validates(t *testing.T) {
	_, err := NewPeer(Config{Address: "a:1", Password: "x"})
	require.Error(t, err)

	_, err = NewPeer(Config{Address: "a:1", Password: "x", PeerID: 1, PresharedKey: []byte{1}})
	require.Error(t, err)
}
