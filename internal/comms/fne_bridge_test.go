package comms

import (
	"context"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	pionrtp "github.com/pion/rtp"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/openmanet/openmanetd/internal/comms/fne"
	"github.com/openmanet/openmanetd/internal/comms/p25crypt"
	"github.com/openmanet/openmanetd/internal/comms/rtp"
	"github.com/openmanet/openmanetd/internal/config"
)

const (
	testTGID   = 31337
	testGWRID  = 0x0A0B0C
	testFNESrc = 0x445566
)

// fakeFNELink records what the bridge sends to the FNE.
type fakeFNELink struct {
	stats fne.Stats

	mu     sync.Mutex // protects the fields below
	ldus   []fne.LDU
	tdus   int
	affils [][2]uint32
}

func (f *fakeFNELink) Run(ctx context.Context) error {
	<-ctx.Done()

	return nil
}

func (f *fakeFNELink) SendLDU(_ uint32, _ uint16, l *fne.LDU) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.ldus = append(f.ldus, *l)

	return nil
}

func (f *fakeFNELink) SendTDU(_, _, _ uint32) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.tdus++

	return nil
}

func (f *fakeFNELink) Affiliate(src, dst uint32) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.affils = append(f.affils, [2]uint32{src, dst})

	return nil
}

func (f *fakeFNELink) Counters() *fne.Stats { return &f.stats }

// captureWriter collects the datagrams an rtp.Session writes.
type captureWriter struct {
	mu   sync.Mutex // protects pkts
	pkts [][]byte
}

func (w *captureWriter) Write(b []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()

	w.pkts = append(w.pkts, append([]byte(nil), b...))

	return len(b), nil
}

func (w *captureWriter) packets(t *testing.T) []pionrtp.Packet {
	t.Helper()

	w.mu.Lock()
	defer w.mu.Unlock()

	out := make([]pionrtp.Packet, len(w.pkts))
	for i, b := range w.pkts {
		require.NoError(t, rtp.ParseIncomingInto(b, &out[i]))
	}

	return out
}

// newTestBridge bridges talk group 1 to testTGID. keyHex encrypts the mesh
// talk group (strict mode) when not empty.
func newTestBridge(t *testing.T, keyHex string) (*fneBridge, *fneBridgePort, *fakeFNELink, *captureWriter) {
	t.Helper()

	link := &fakeFNELink{}
	b := &fneBridge{
		log: zerolog.Nop(), peer: link, rid: testGWRID, ownRx: 0xAAAA,
		byTGID: map[uint32]*fneBridgePort{},
		meshIn: make(chan meshFrame, fneInBuffer), fneIn: make(chan fneMsg, fneInBuffer),
	}

	pc, _ := newCryptPort(t, 1, keyHex)
	w := &captureWriter{}

	sess, err := rtp.NewSession(0xF0F0, w, &captureWriter{}, zerolog.Nop())
	require.NoError(t, err)
	t.Cleanup(func() { _ = sess.Close() })

	bp := &fneBridgePort{bridge: b, pc: pc, sess: sess, tgid: testTGID, ssrc: 0xF0F0, queue: make([]queuedFrame, 0, fneQueueFrames)}
	b.ports = []*fneBridgePort{bp}
	b.byTGID[testTGID] = bp
	pc.fne = bp

	return b, bp, link, w
}

func plainSeq(n int) [][]byte {
	out := make([][]byte, n)
	for i := range out {
		out[i] = plainFrame(byte(i * 3))
	}

	return out
}

func TestFNEBridge_upEncryptedPassesCiphertext(t *testing.T) {
	b, bp, link, _ := newTestBridge(t, "")
	talker, _ := newCryptPort(t, 1, testKeyHex) // a mesh node holding the key

	now := time.Unix(1000, 0)
	plain := plainSeq(2 * p25crypt.FramesPerSuperframe)

	for i, pt := range plain {
		frame, sync, err := talker.sealTxFrame(pt, now)
		require.NoError(t, err)

		f := meshFrame{port: bp, rid: 0x112233, ssrc: 77, seq: uint16(500 + i), hasSync: true}
		copy(f.payload[:], frame)
		copy(f.sync[:], sync)
		b.onMesh(&f, now)

		now = now.Add(20 * time.Millisecond)
	}

	require.Len(t, link.ldus, 4)

	key, err := hex.DecodeString(testKeyHex)
	require.NoError(t, err)

	c, err := p25crypt.New(key)
	require.NoError(t, err)

	for n, l := range link.ldus {
		assert.Equal(t, uint32(0x112233), l.Src, "the talker's radio ID")
		assert.Equal(t, uint32(testTGID), l.Dst)
		assert.Equal(t, p25crypt.AlgIDAES256, l.AlgID)
		assert.Equal(t, uint16(testKeyID), l.KeyID)
		assert.Equal(t, n%2 == 1, l.Second)

		for slot := range l.Frames {
			cw := l.Frames[slot]

			idx := slot
			if l.Second {
				idx += fne.FramesPerLDU
			}

			require.NoError(t, c.XORFrame(l.MI, idx, cw[:]))
			assert.Equal(t, plain[n*fne.FramesPerLDU+slot], cw[:], "LDU %d slot %d decrypts with its MI", n, slot)
		}
	}

	assert.Equal(t, p25crypt.NextMI(link.ldus[0].MI), link.ldus[2].MI, "superframe 2 MI")

	b.onTick(now.Add(newCallGap + time.Millisecond))
	assert.Equal(t, 1, link.tdus, "the call ends after silence")
	assert.False(t, bp.up.active)
	assert.Equal(t, int64(1), b.stats.UpCalls.Load())
}

func TestFNEBridge_upClearFillsGapsAndFlushes(t *testing.T) {
	b, bp, link, _ := newTestBridge(t, "")
	now := time.Unix(1000, 0)

	send := func(seq uint16, seed byte) {
		f := meshFrame{port: bp, ssrc: 5, seq: seq}
		copy(f.payload[:], plainFrame(seed))
		b.onMesh(&f, now)
		now = now.Add(20 * time.Millisecond)
	}

	for i := range 9 {
		if i != 3 {
			send(uint16(100+i), byte(i*16))
		}
	}

	require.Len(t, link.ldus, 1)
	l := link.ldus[0]
	assert.Equal(t, uint32(testGWRID), l.Src, "no radio ID from the talker: the gateway's")
	assert.Equal(t, p25crypt.AlgIDClear, l.AlgID)
	assert.False(t, l.Second)
	assert.Equal(t, plainFrame(2*16), l.Frames[3][:], "a lost frame repeats the one before")

	send(109, 0xA0) // LDU2 slot 0
	send(110, 0xB0)
	b.onTick(now.Add(lduFlushAfter + time.Millisecond))

	require.Len(t, link.ldus, 2, "a partial LDU is flushed after a short silence")
	assert.True(t, link.ldus[1].Second)
	assert.Equal(t, plainFrame(0xB0), link.ldus[1].Frames[8][:])
	assert.Zero(t, link.tdus)
}

func TestFNEBridge_upSecondTalkerIsACollision(t *testing.T) {
	b, bp, link, _ := newTestBridge(t, "")
	now := time.Unix(1000, 0)

	for i, ssrc := range []uint32{1, 2} {
		f := meshFrame{port: bp, ssrc: ssrc, seq: uint16(i)}
		b.onMesh(&f, now)
	}

	assert.Equal(t, int64(1), b.stats.Collisions.Load())
	assert.Equal(t, uint32(1), bp.up.ssrc)
	assert.Empty(t, link.ldus)
}

// fneCall builds the P25 messages an FNE talker sends for n superframes of
// plain, encrypted with key from mi0 (nil key: clear). withHeaderMI puts the
// sync in LDU1 headers.
func fneCall(t *testing.T, key []byte, mi0 p25crypt.MI, plain [][]byte, withHeaderMI bool) []fne.P25Message {
	t.Helper()

	var c *p25crypt.Cipher

	if key != nil {
		var err error

		c, err = p25crypt.New(key)
		require.NoError(t, err)
	}

	msgs := make([]fne.P25Message, 0, len(plain)/fne.FramesPerLDU)
	mi := mi0

	for start := 0; start < len(plain); start += fne.FramesPerLDU {
		idx0 := start % p25crypt.FramesPerSuperframe
		m := fne.P25Message{Kind: fne.P25Voice}
		m.LDU = fne.LDU{Src: testFNESrc, Dst: testTGID, AlgID: p25crypt.AlgIDClear, Second: idx0 != 0}

		for i := range fne.FramesPerLDU {
			copy(m.LDU.Frames[i][:], plain[start+i])

			if c != nil {
				require.NoError(t, c.XORFrame(mi, idx0+i, m.LDU.Frames[i][:]))
			}
		}

		if c != nil {
			m.LDU.AlgID, m.LDU.KeyID = p25crypt.AlgIDAES256, testKeyID

			if m.LDU.Second {
				m.NextMI = p25crypt.NextMI(mi)
				mi = m.NextMI
			} else if withHeaderMI {
				m.LDU.MI, m.HasMI = mi, true
			}
		}

		msgs = append(msgs, m)
	}

	return msgs
}

func drainDown(b *fneBridge, now time.Time) {
	for range 4 * fne.FramesPerLDU {
		b.onTick(now)
	}
}

func TestFNEBridge_downEncryptedDecryptsOnMesh(t *testing.T) {
	b, _, _, w := newTestBridge(t, "")
	listener, _ := newCryptPort(t, 1, testKeyHex) // a mesh node holding the key

	key, err := hex.DecodeString(testKeyHex)
	require.NoError(t, err)

	plain := plainSeq(2 * p25crypt.FramesPerSuperframe)
	now := time.Unix(1000, 0)

	// The second LDU1 has no header sync: its MI comes from the LDU2 before.
	msgs := fneCall(t, key, p25crypt.MI{9, 8, 7, 6, 5, 4, 3, 2}, plain, true)
	msgs[2].HasMI = false

	for i := range msgs {
		b.onFNE(&fneMsg{streamID: 42, m: msgs[i]}, now)
		drainDown(b, now)
	}

	pkts := w.packets(t)
	require.Len(t, pkts, len(plain))

	for i := range pkts {
		assert.Equal(t, uint32(testFNESrc), rtp.SourceRID(&pkts[i]), "frame %d carries the FNE talker's radio ID", i)

		sync := pkts[i].GetExtension(rtp.CryptExtensionID)
		require.Len(t, sync, cryptSyncLen)
		assert.Equal(t, byte(i%p25crypt.FramesPerSuperframe), sync[cryptSyncLen-1])

		payload := append([]byte(nil), pkts[i].Payload...)
		require.True(t, listener.admitRxFrame(payload, sync), "frame %d admitted", i)
		assert.Equal(t, plain[i], payload, "frame %d decrypts on the mesh", i)
	}

	assert.Equal(t, int64(1), b.stats.DownCalls.Load())
}

func TestFNEBridge_downLateEntryWaitsForSync(t *testing.T) {
	b, _, _, w := newTestBridge(t, "")
	key, err := hex.DecodeString(testKeyHex)
	require.NoError(t, err)

	plain := plainSeq(2 * p25crypt.FramesPerSuperframe)
	msgs := fneCall(t, key, p25crypt.MI{1}, plain, false) // no header sync at all
	now := time.Unix(1000, 0)

	for i := range msgs {
		b.onFNE(&fneMsg{streamID: 42, m: msgs[i]}, now)
		drainDown(b, now)
	}

	// Superframe 1 (LDU1+LDU2) is dropped; superframe 2 plays from the
	// first LDU2's sync.
	assert.Equal(t, int64(2), b.stats.DownNoSync.Load())
	assert.Len(t, w.packets(t), p25crypt.FramesPerSuperframe)
}

func TestFNEBridge_downClear(t *testing.T) {
	t.Run("clear talk group plays it", func(t *testing.T) {
		b, _, _, w := newTestBridge(t, "")
		msgs := fneCall(t, nil, p25crypt.MI{}, plainSeq(fne.FramesPerLDU), false)

		b.onFNE(&fneMsg{streamID: 1, m: msgs[0]}, time.Unix(1, 0))
		drainDown(b, time.Unix(1, 0))

		pkts := w.packets(t)
		require.Len(t, pkts, fne.FramesPerLDU)
		assert.Nil(t, pkts[0].GetExtension(rtp.CryptExtensionID))
		assert.Equal(t, plainFrame(0), pkts[0].Payload)
	})

	t.Run("encrypted talk group refuses it", func(t *testing.T) {
		b, _, _, w := newTestBridge(t, testKeyHex)
		msgs := fneCall(t, nil, p25crypt.MI{}, plainSeq(fne.FramesPerLDU), false)

		b.onFNE(&fneMsg{streamID: 1, m: msgs[0]}, time.Unix(1, 0))
		drainDown(b, time.Unix(1, 0))

		assert.Empty(t, w.packets(t))
		assert.Equal(t, int64(fne.FramesPerLDU), b.stats.DownClearDenied.Load())
	})
}

func TestFNEBridge_halfDuplexBetweenDirections(t *testing.T) {
	b, bp, link, w := newTestBridge(t, "")
	now := time.Unix(1000, 0)

	f := meshFrame{port: bp, ssrc: 3}
	b.onMesh(&f, now)

	msgs := fneCall(t, nil, p25crypt.MI{}, plainSeq(fne.FramesPerLDU), false)
	b.onFNE(&fneMsg{streamID: 1, m: msgs[0]}, now)
	drainDown(b, now)

	assert.Empty(t, w.packets(t), "the FNE cannot talk over a mesh talker")
	assert.Equal(t, int64(1), b.stats.Collisions.Load())

	b.onTick(now.Add(newCallGap + time.Millisecond)) // the mesh call ends
	require.Equal(t, 1, link.tdus)

	b.onFNE(&fneMsg{streamID: 1, m: msgs[0]}, now.Add(time.Second))

	f.ssrc = 4
	b.onMesh(&f, now.Add(time.Second))
	assert.Equal(t, int64(2), b.stats.Collisions.Load(), "nor a mesh talker over the FNE")
}

func TestFNEBridge_tapsIgnoreOwnFNETraffic(t *testing.T) {
	b, bp, _, _ := newTestBridge(t, "")

	pkt := pionrtp.Packet{Header: pionrtp.Header{SSRC: bp.ssrc}, Payload: make([]byte, p25crypt.FrameLen)}
	bp.tapMesh(&pkt)
	assert.Empty(t, b.meshIn)

	pkt.SSRC = 99
	bp.tapMesh(&pkt)
	require.Len(t, b.meshIn, 1)

	bp.tapTx(make([]byte, p25crypt.FrameLen), nil)
	require.Len(t, b.meshIn, 2)
	<-b.meshIn
	own := <-b.meshIn
	assert.Equal(t, uint32(testGWRID), own.rid, "the gateway's own talk carries its radio ID")
}

func TestFNEBridge_affiliatesMappedTalkGroups(t *testing.T) {
	b, _, link, _ := newTestBridge(t, "")

	b.affiliate()

	assert.Equal(t, [][2]uint32{{testGWRID, testTGID}}, link.affils)
}

func TestReadFNESecrets(t *testing.T) {
	pw, psk, err := readFNESecrets(strings.NewReader("# fne\npassword  pass phrase \npresharedKey " + testKeyHex + "\n"))
	require.NoError(t, err)
	assert.Equal(t, "pass phrase", pw)
	assert.Len(t, psk, fne.PresharedKeyLen)

	pw, psk, err = readFNESecrets(strings.NewReader("password x"))
	require.NoError(t, err)
	assert.Equal(t, "x", pw)
	assert.Nil(t, psk)

	for name, body := range map[string]string{
		"no password": "presharedKey " + testKeyHex,
		"short key":   "password x\npresharedKey " + testKeyHex[:60],
		"unknown":     "password x\nsecret y",
	} {
		_, _, err := readFNESecrets(strings.NewReader(body))
		require.Error(t, err, name)
		assert.NotContains(t, err.Error(), testKeyHex[:20], "%s: error leaks the key", name)
	}
}

func TestParseFNETalkGroups(t *testing.T) {
	got, err := ParseFNETalkGroups(map[string]any{"1": 31337, "2": "0x10"})
	require.NoError(t, err)
	assert.Equal(t, map[int]uint32{1: 31337, 2: 16}, got)

	for name, raw := range map[string]map[string]any{
		"talk group 0":   {"0": 1},
		"TGID 0":         {"1": 0},
		"TGID too big":   {"1": 0x1000000},
		"TGID not a num": {"1": true},
		"duplicate TGID": {"1": 5, "2": 5},
	} {
		_, err := ParseFNETalkGroups(raw)
		assert.ErrorIs(t, err, errFNEConfig, name)
	}
}

func TestValidateFNE(t *testing.T) {
	ok := config.CommsFNE{Enable: true, Address: "fne:62031", PeerID: 9000, TalkGroups: map[string]any{"1": 31337}}

	assert.NoError(t, (&CommsConfig{RadioID: 1, FNE: ok}).validateFNE())
	assert.NoError(t, (&CommsConfig{}).validateFNE(), "FNE off needs nothing")

	for name, cfg := range map[string]CommsConfig{
		"radio ID too big": {RadioID: rtp.MaxRID + 1},
		"no gateway RID":   {FNE: ok},
		"bad address":      {RadioID: 1, FNE: config.CommsFNE{Enable: true, Address: "fne", PeerID: 1, TalkGroups: ok.TalkGroups}},
		"no peer ID":       {RadioID: 1, FNE: config.CommsFNE{Enable: true, Address: "fne:1", TalkGroups: ok.TalkGroups}},
		"no talk groups":   {RadioID: 1, FNE: config.CommsFNE{Enable: true, Address: "fne:1", PeerID: 1}},
	} {
		assert.ErrorIs(t, cfg.validateFNE(), errFNEConfig, name)
	}
}

func TestBuildFNEBridge(t *testing.T) {
	secret := filepath.Join(t.TempDir(), "fne")
	require.NoError(t, os.WriteFile(secret, []byte("password pw\n"), 0o600))

	newPort := func(tg int, send bool) *PortChannel {
		pc := &PortChannel{cfg: McastPortConfig{Port: tgPort(t, tg)}}
		if send {
			pc.Sender = rtp.NewSwappableSender(&captureWriter{})
			pc.RTCPSend = rtp.NewSwappableSender(&captureWriter{})
		}

		return pc
	}

	cfg := &CommsConfig{Log: zerolog.Nop(), RtpID: "gw", RadioID: testGWRID, FNE: config.CommsFNE{
		Enable: true, Address: "127.0.0.1:62031", PeerID: 9000, SecretFile: secret,
		TalkGroups: map[string]any{"2": testTGID},
	}}

	p1, p2 := newPort(1, true), newPort(2, true)
	b, err := cfg.buildFNEBridge([]*PortChannel{p1, p2})
	require.NoError(t, err)
	require.NotNil(t, b)
	t.Cleanup(b.closeSessions)

	assert.Nil(t, p1.fne, "talk group 1 is not bridged")
	require.NotNil(t, p2.fne)
	assert.Equal(t, uint32(testTGID), p2.fne.tgid)

	var snap FNESnapshot

	b.Snapshot(&snap)
	assert.True(t, snap.Enabled)
	assert.Equal(t, "127.0.0.1:62031", snap.Master)

	t.Run("off", func(t *testing.T) {
		b, err := (&CommsConfig{}).buildFNEBridge(nil)
		require.NoError(t, err)
		assert.Nil(t, b)
	})

	t.Run("no secret file", func(t *testing.T) {
		c := *cfg
		c.FNE.SecretFile = filepath.Join(t.TempDir(), "missing")
		_, err := c.buildFNEBridge([]*PortChannel{newPort(2, true)})
		assert.ErrorIs(t, err, errFNEConfig)
	})

	t.Run("mapped talk group without a sender", func(t *testing.T) {
		_, err := cfg.buildFNEBridge([]*PortChannel{newPort(2, false)})
		assert.ErrorIs(t, err, errFNEConfig)
	})
}

// TestFNEBridge_runWithLiveTaps runs the bridge goroutine while taps fire
// from other goroutines, then cancels mid-traffic (run with -race).
func TestFNEBridge_runWithLiveTaps(t *testing.T) {
	b, bp, link, _ := newTestBridge(t, "")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})

	go func() {
		defer close(done)

		b.Run(ctx)
	}()

	var wg sync.WaitGroup

	for g := range 2 {
		wg.Go(func() {
			pkt := pionrtp.Packet{Header: pionrtp.Header{SSRC: uint32(10 + g)}, Payload: make([]byte, p25crypt.FrameLen)}

			for i := range 200 {
				pkt.SequenceNumber = uint16(i)
				bp.tapMesh(&pkt)
			}
		})
	}

	wg.Wait()

	require.Eventually(t, func() bool {
		link.mu.Lock()
		defer link.mu.Unlock()

		return len(link.ldus) > 0
	}, 5*time.Second, 5*time.Millisecond)

	cancel()
	<-done

	bp.tapTx(make([]byte, p25crypt.FrameLen), nil) // a tap after shutdown is harmless
	assert.NotNil(t, bp.pc.fne)
}
