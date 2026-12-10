package comms

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	pionrtp "github.com/pion/rtp"
	"github.com/rs/zerolog"

	"github.com/openmanet/openmanetd/internal/comms/fne"
	"github.com/openmanet/openmanetd/internal/comms/p25crypt"
	"github.com/openmanet/openmanetd/internal/comms/rtp"
	"github.com/openmanet/openmanetd/internal/config"
)

// An FNE gateway carries mapped mesh talk groups to and from a DVM FNE
// (comms.fne). Voice passes as IMBE codewords in both directions, and
// encrypted voice passes as ciphertext: the gateway needs no traffic keys.
//
// Mesh → FNE: every frame heard on a mapped port (and the gateway's own
// transmissions) is grouped into LDUs and sent to the FNE, one FNE call per
// mesh talker. Encrypted frames are placed by their superframe index;
// clear frames by RTP sequence.
//
// FNE → mesh: LDUs from the FNE are split into frames and paced onto the
// mesh at 20 ms each from a separate RTP session, carrying the FNE talker's
// radio ID and, for encrypted calls, the encryption sync rebuilt from the
// LDUs' MIs.
//
// Run one gateway per mesh: two would echo each other's calls.

const (
	fneTick        = 20 * time.Millisecond  // pacing and timeout granularity
	lduFlushAfter  = 100 * time.Millisecond // flush a partial LDU after this silence
	fneQueueFrames = 4 * fne.FramesPerLDU   // FNE→mesh backlog per port
	fneInBuffer    = 64                     // frames/LDUs queued for the bridge goroutine
)

var errFNEConfig = errors.New("comms: fne config")

// fneSecrets reads the FNE secret file: "password <text>" and optionally
// "presharedKey <64 hex digits>", one per line, # comments allowed. Errors
// never include the secrets.
func readFNESecrets(r io.Reader) (password string, psk []byte, err error) {
	password, psk, err = parseFNESecrets(r)
	if err == nil && password == "" {
		err = errors.New("no password line")
	}

	if err != nil {
		return "", nil, err
	}

	return password, psk, nil
}

// parseFNESecrets reads the secret file's lines; either may be absent.
func parseFNESecrets(r io.Reader) (password string, psk []byte, err error) {
	sc := bufio.NewScanner(r)

	for line := 1; sc.Scan(); line++ {
		text := strings.TrimSpace(sc.Text())
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}

		name, value, _ := strings.Cut(text, " ")
		value = strings.TrimSpace(value)

		switch name {
		case "password":
			password = value
		case "presharedKey":
			psk, err = hex.DecodeString(value)
			if err != nil || len(psk) != fne.PresharedKeyLen {
				return "", nil, fmt.Errorf("line %d: presharedKey is not %d hex digits", line, 2*fne.PresharedKeyLen)
			}
		default:
			return "", nil, fmt.Errorf("line %d: unknown setting %q", line, name)
		}
	}

	if err := sc.Err(); err != nil {
		return "", nil, fmt.Errorf("read: %w", err)
	}

	return password, psk, nil
}

// ParseFNETalkGroups turns comms.fne.talkGroups (mesh talk group → P25
// talk group ID) into a map, rejecting anything malformed.
func ParseFNETalkGroups(raw map[string]any) (map[int]uint32, error) {
	channels := len(config.GetMulticastTalkGroups())
	out := make(map[int]uint32, len(raw))
	seen := make(map[uint32]int, len(raw))

	for k, v := range raw {
		tg, err := strconv.Atoi(k)
		if err != nil || tg < 1 || tg > channels {
			return nil, fmt.Errorf("%w: talk group %q is not 1-%d", errFNEConfig, k, channels)
		}

		id, ok := toInt64(v)
		if !ok || id < 1 || id > rtp.MaxRID {
			return nil, fmt.Errorf("%w: talk group %d: P25 talk group ID must be 1-%d", errFNEConfig, tg, rtp.MaxRID)
		}

		if other, dup := seen[uint32(id)]; dup {
			return nil, fmt.Errorf("%w: talk groups %d and %d both map to %d", errFNEConfig, other, tg, id)
		}

		seen[uint32(id)] = tg
		out[tg] = uint32(id)
	}

	return out, nil
}

func toInt64(v any) (int64, bool) {
	switch n := v.(type) {
	case int:
		return int64(n), true
	case int64:
		return n, true
	case uint64:
		return int64(n), n <= 1<<62 //nolint:gosec // range-checked
	case string:
		i, err := strconv.ParseInt(n, 0, 64)

		return i, err == nil
	default:
		return 0, false
	}
}

// validateFNE checks the radio ID and comms.fne block.
func (cfg *CommsConfig) validateFNE() error {
	if cfg.RadioID < 0 || cfg.RadioID > rtp.MaxRID {
		return fmt.Errorf("%w: radioId must be 0-%d", errFNEConfig, rtp.MaxRID)
	}

	f := cfg.FNE
	if !f.Enable {
		return nil
	}

	switch _, _, err := net.SplitHostPort(f.Address); {
	case err != nil:
		return fmt.Errorf("%w: address %q is not host:port", errFNEConfig, f.Address)
	case f.PeerID < 1 || int64(f.PeerID) > 0xFFFFFFFF:
		return fmt.Errorf("%w: peerId must be set", errFNEConfig)
	case cfg.RadioID == 0:
		return fmt.Errorf("%w: the gateway needs comms.radioId", errFNEConfig)
	}

	groups, err := ParseFNETalkGroups(f.TalkGroups)
	if err == nil && len(groups) == 0 {
		err = fmt.Errorf("%w: talkGroups maps no talk group", errFNEConfig)
	}

	return err
}

// fneStats are the gateway's bridge counters for the snapshot.
type fneStats struct {
	UpCalls         atomic.Int64 // mesh calls carried to the FNE
	UpLDUs          atomic.Int64
	DownCalls       atomic.Int64 // FNE calls carried to the mesh
	DownFrames      atomic.Int64
	Collisions      atomic.Int64 // frames dropped because the talk group was busy the other way
	DownNoSync      atomic.Int64 // encrypted FNE LDUs dropped before their MI was known
	DownClearDenied atomic.Int64 // clear FNE frames refused by an encrypted mesh talk group
	Dropped         atomic.Int64 // frames dropped because a queue was full
}

// meshFrame is one mesh frame on its way to the FNE, copied out of the
// receive buffer.
type meshFrame struct {
	port    *fneBridgePort
	payload [p25crypt.FrameLen]byte
	sync    [cryptSyncLen]byte
	rid     uint32
	ssrc    uint32
	seq     uint16
	hasSync bool
}

type fneMsg struct {
	m        fne.P25Message
	streamID uint32
}

// upCall is a mesh talker being carried to the FNE.
type upCall struct {
	last     time.Time
	half     int // 0 = LDU1, 1 = LDU2 of the LDU being filled
	n        int // frames in ldu
	streamID uint32
	ssrc     uint32
	pktSeq   uint16
	seq0     uint16
	ldu      fne.LDU
	filled   [fne.FramesPerLDU]bool
	active   bool
}

// downCall is an FNE talker being carried to the mesh.
type downCall struct {
	last     time.Time
	streamID uint32
	src      uint32
	kid      uint16
	mi       p25crypt.MI // current superframe's sync
	alg      byte
	active   bool
	miKnown  bool
}

type queuedFrame struct {
	payload [p25crypt.FrameLen]byte
	sync    [cryptSyncLen]byte
	rid     uint32
	hasSync bool
}

// fneBridgePort is one mapped talk group. Everything but tapSeq is owned by
// the bridge goroutine; tapSeq is only touched under CommsRuntime.txMu.
type fneBridgePort struct {
	bridge *fneBridge
	pc     *PortChannel
	sess   *rtp.Session // FNE → mesh sender, its own SSRC
	queue  []queuedFrame
	down   downCall
	up     upCall
	tgid   uint32
	ssrc   uint32
	tapSeq uint16
}

// fneLink is what the bridge needs from an FNE peer; *fne.Peer in
// production.
type fneLink interface {
	Run(ctx context.Context) error
	SendLDU(streamID uint32, seq uint16, l *fne.LDU) error
	SendTDU(streamID, src, dst uint32) error
	Affiliate(src, dst uint32) error
	Counters() *fne.Stats
}

type fneBridge struct {
	log    zerolog.Logger
	peer   fneLink
	byTGID map[uint32]*fneBridgePort
	meshIn chan meshFrame
	fneIn  chan fneMsg
	master string // FNE address, for the snapshot
	ports  []*fneBridgePort
	stats  fneStats
	rid    uint32 // the gateway's radio ID
	ownRx  uint32 // the gateway's own RTP SSRC
}

// newFNEPeer builds the production FNE link.
func newFNEPeer(c fne.Config) (fneLink, error) {
	p, err := fne.NewPeer(c)
	if err != nil {
		return nil, err //nolint:wrapcheck // wrapped by the caller
	}

	return p, nil
}

// buildFNEBridge sets up the gateway on the mapped ports. It returns nil
// when comms.fne is off. A missing secret file or a mapped talk group the
// node does not send on is an error.
func (cfg *CommsConfig) buildFNEBridge(ports []*PortChannel) (*fneBridge, error) {
	if !cfg.FNE.Enable {
		return nil, nil //nolint:nilnil // nil bridge means "not a gateway"
	}

	groups, err := ParseFNETalkGroups(cfg.FNE.TalkGroups)
	if err != nil {
		return nil, err
	}

	f, err := os.Open(cfg.FNE.SecretFile)
	if err != nil {
		return nil, fmt.Errorf("%w: secret file: %w", errFNEConfig, err)
	}

	password, psk, err := readFNESecrets(f)
	_ = f.Close()

	if err != nil {
		return nil, fmt.Errorf("%w: secret file %s: %w", errFNEConfig, cfg.FNE.SecretFile, err)
	}

	b := &fneBridge{
		log:    cfg.Log,
		byTGID: make(map[uint32]*fneBridgePort, len(groups)),
		meshIn: make(chan meshFrame, fneInBuffer),
		fneIn:  make(chan fneMsg, fneInBuffer),
		master: cfg.FNE.Address,
		rid:    uint32(cfg.RadioID), //nolint:gosec // validated 0-MaxRID
		ownRx:  rtp.SSRCFromID(cfg.RtpID),
	}

	for _, pc := range ports {
		tg, tgErr := config.TalkGroupChannel(pc.cfg.Port)
		if tgErr != nil {
			continue
		}

		tgid, ok := groups[tg]
		if !ok {
			continue
		}

		if pc.Sender == nil || pc.RTCPSend == nil {
			b.abandon()

			return nil, fmt.Errorf("%w: talk group %d is mapped but this node does not send on it", errFNEConfig, tg)
		}

		ssrc := rtp.SSRCFromID(cfg.RtpID + "/fne/" + strconv.Itoa(tg))

		sess, sessErr := rtp.NewSession(ssrc, pc.Sender, pc.RTCPSend, cfg.Log)
		if sessErr != nil {
			b.abandon()

			return nil, fmt.Errorf("comms: fne session for talk group %d: %w", tg, sessErr)
		}

		bp := &fneBridgePort{
			bridge: b, pc: pc, sess: sess, tgid: tgid, ssrc: ssrc,
			queue: make([]queuedFrame, 0, fneQueueFrames),
		}
		b.ports = append(b.ports, bp)
		b.byTGID[tgid] = bp
		pc.fne = bp
	}

	peerID := uint32(cfg.FNE.PeerID) //nolint:gosec // validated 1-0xFFFFFFFF

	identity := cfg.FNE.Identity
	if identity == "" {
		identity = cfg.RtpID
	}

	b.peer, err = newFNEPeer(fne.Config{
		Log:          cfg.Log,
		Address:      cfg.FNE.Address,
		PeerID:       peerID,
		Password:     password,
		Identity:     identity,
		PresharedKey: psk,
		OnConnected:  b.affiliate,
		OnP25:        b.fromFNE,
	})
	if err != nil {
		b.abandon()

		return nil, fmt.Errorf("%w: %w", errFNEConfig, err)
	}

	cfg.Log.Info().Str("master", cfg.FNE.Address).Int("talk_groups", len(b.ports)).
		Bool("link_encrypted", psk != nil).Msg("comms: FNE gateway configured")

	return b, nil
}

// closeSessions stops the bridge's RTP sessions. Run calls it on exit, when
// receive loops may still read pc.fne, so it leaves the ports wired; a
// late tap only fills the unread queue and is dropped.
func (b *fneBridge) closeSessions() {
	for _, p := range b.ports {
		_ = p.sess.Close()
	}
}

// abandon undoes a failed build, before any receive loop can see the ports.
func (b *fneBridge) abandon() {
	for _, p := range b.ports {
		p.pc.fne = nil
	}

	b.closeSessions()
}

// Run drives the peer and the bridge until ctx ends.
func (b *fneBridge) Run(ctx context.Context) {
	defer b.closeSessions()

	go func() { _ = b.peer.Run(ctx) }()

	tick := time.NewTicker(fneTick)
	defer tick.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case f := <-b.meshIn:
			b.onMesh(&f, time.Now())
		case m := <-b.fneIn:
			b.onFNE(&m, time.Now())
		case now := <-tick.C:
			b.onTick(now)
		}
	}
}

// affiliate tells the FNE the gateway listens to every mapped talk group.
func (b *fneBridge) affiliate() {
	for _, p := range b.ports {
		if err := b.peer.Affiliate(b.rid, p.tgid); err != nil {
			b.log.Debug().Err(err).Msg("comms: FNE affiliation failed")
		}
	}
}

// sentDown reports whether raw is an RTP packet this node sent onto the mesh
// for an FNE call. Those come back from our own IP but must still be played
// locally, or the gateway node is the one node that never hears the FNE.
func (p *fneBridgePort) sentDown(raw []byte) bool {
	return p != nil && len(raw) >= 12 && binary.BigEndian.Uint32(raw[8:12]) == p.ssrc
}

// tapMesh hands a received mesh packet to the bridge. Called from the
// port's receiveLoop before decryption, so encrypted frames stay ciphertext.
func (p *fneBridgePort) tapMesh(pkt *pionrtp.Packet) {
	if len(pkt.Payload) != p25crypt.FrameLen || pkt.SSRC == p.ssrc {
		return // not IMBE, or our own FNE → mesh traffic looped back
	}

	f := meshFrame{port: p, rid: rtp.SourceRID(pkt), ssrc: pkt.SSRC, seq: pkt.SequenceNumber}
	copy(f.payload[:], pkt.Payload)

	if sync := pkt.GetExtension(rtp.CryptExtensionID); sync != nil {
		if len(sync) != cryptSyncLen {
			return
		}

		copy(f.sync[:], sync)
		f.hasSync = true
	}

	p.bridge.enqueueMesh(&f)
}

// tapTx hands one of the gateway's own transmitted frames to the bridge.
// Called from sendToAllPorts under txMu.
func (p *fneBridgePort) tapTx(frame, sync []byte) {
	f := meshFrame{port: p, rid: p.bridge.rid, ssrc: p.bridge.ownRx, seq: p.tapSeq}
	p.tapSeq++

	copy(f.payload[:], frame)

	if sync != nil {
		copy(f.sync[:], sync)
		f.hasSync = true
	}

	p.bridge.enqueueMesh(&f)
}

func (b *fneBridge) enqueueMesh(f *meshFrame) {
	select {
	case b.meshIn <- *f:
	default:
		b.stats.Dropped.Add(1)
	}
}

// fromFNE runs on the peer's reader goroutine.
func (b *fneBridge) fromFNE(streamID uint32, m *fne.P25Message) {
	if _, mapped := b.byTGID[m.LDU.Dst]; !mapped {
		return
	}

	select {
	case b.fneIn <- fneMsg{streamID: streamID, m: *m}:
	default:
		b.stats.Dropped.Add(1)
	}
}

// ─── Mesh → FNE ──────────────────────────────────────────────────────────────

func (b *fneBridge) onMesh(f *meshFrame, now time.Time) {
	p := f.port
	c := &p.up

	if p.down.active && now.Sub(p.down.last) < newCallGap {
		b.stats.Collisions.Add(1) // the FNE has the talk group; half duplex

		return
	}

	if c.active && f.ssrc != c.ssrc {
		if now.Sub(c.last) < newCallGap {
			b.stats.Collisions.Add(1) // a second mesh talker mid-call

			return
		}

		b.endUp(p)
	}

	if !c.active {
		src := f.rid
		if src == 0 {
			src = b.rid
		}

		*c = upCall{active: true, ssrc: f.ssrc, seq0: f.seq, streamID: fne.NewStreamID()}
		c.ldu.Src, c.ldu.Dst = src, p.tgid

		b.stats.UpCalls.Add(1)
	}

	c.last = now

	alg, kid, mi, idx := p25crypt.AlgIDClear, uint16(0), p25crypt.MI{}, int(f.seq-c.seq0)%p25crypt.FramesPerSuperframe
	if f.hasSync {
		alg, kid = f.sync[0], binary.BigEndian.Uint16(f.sync[1:3])
		copy(mi[:], f.sync[3:3+p25crypt.MILen])
		idx = int(f.sync[cryptSyncLen-1]) % p25crypt.FramesPerSuperframe
	}

	half, slot := idx/fne.FramesPerLDU, idx%fne.FramesPerLDU

	// A frame from another LDU (or a repeat of a filled slot) closes the
	// one being filled.
	if c.n > 0 && (half != c.half || mi != c.ldu.MI || alg != c.ldu.AlgID || c.filled[slot]) {
		b.flushUp(p)
	}

	if c.n == 0 {
		c.half = half
		c.ldu.MI, c.ldu.AlgID, c.ldu.KeyID, c.ldu.Second = mi, alg, kid, half == 1
	}

	c.ldu.Frames[slot] = f.payload
	c.filled[slot] = true
	c.n++

	if slot == fne.FramesPerLDU-1 {
		b.flushUp(p)
	}
}

// flushUp sends the LDU being filled, repeating neighbouring codewords into
// slots that never arrived.
func (b *fneBridge) flushUp(p *fneBridgePort) {
	c := &p.up
	if c.n == 0 {
		return
	}

	first := 0
	for !c.filled[first] {
		first++
	}

	prev := c.ldu.Frames[first]
	for i := range c.ldu.Frames {
		if c.filled[i] {
			prev = c.ldu.Frames[i]
		} else {
			c.ldu.Frames[i] = prev
		}
	}

	if err := b.peer.SendLDU(c.streamID, c.pktSeq, &c.ldu); err == nil {
		b.stats.UpLDUs.Add(1)
	}

	c.pktSeq++
	c.n = 0
	c.filled = [fne.FramesPerLDU]bool{}
}

func (b *fneBridge) endUp(p *fneBridgePort) {
	c := &p.up

	b.flushUp(p)
	_ = b.peer.SendTDU(c.streamID, c.ldu.Src, c.ldu.Dst)
	c.active = false
}

// ─── FNE → mesh ──────────────────────────────────────────────────────────────

func (b *fneBridge) onFNE(msg *fneMsg, now time.Time) {
	m := &msg.m
	p := b.byTGID[m.LDU.Dst]
	d := &p.down

	if m.Kind == fne.P25End {
		if d.active && msg.streamID == d.streamID {
			d.active = false
		}

		return
	}

	if m.Kind != fne.P25Voice {
		return
	}

	if p.up.active && now.Sub(p.up.last) < newCallGap {
		b.stats.Collisions.Add(1) // a mesh talker has the talk group

		return
	}

	if d.active && msg.streamID != d.streamID {
		if now.Sub(d.last) < newCallGap {
			b.stats.Collisions.Add(1)

			return
		}

		d.active = false
	}

	if !d.active {
		*d = downCall{active: true, streamID: msg.streamID, src: m.LDU.Src}

		b.stats.DownCalls.Add(1)
	}

	d.last = now

	if m.LDU.AlgID == p25crypt.AlgIDClear {
		if p.pc.crypt != nil {
			b.stats.DownClearDenied.Add(fne.FramesPerLDU) // strict: an encrypted mesh talk group takes no clear calls

			return
		}

		b.queueDown(p, m, false)

		return
	}

	// LDU1 may carry this superframe's sync in its header; LDU2 carries
	// the next one's, which applies after its own frames.
	if !m.LDU.Second && m.HasMI {
		d.mi, d.alg, d.kid, d.miKnown = m.LDU.MI, m.LDU.AlgID, m.LDU.KeyID, true
	}

	if d.miKnown {
		b.queueDown(p, m, true)
	} else {
		b.stats.DownNoSync.Add(1)
	}

	if m.LDU.Second {
		d.mi, d.alg, d.kid, d.miKnown = m.NextMI, m.LDU.AlgID, m.LDU.KeyID, true
	}
}

func (b *fneBridge) queueDown(p *fneBridgePort, m *fne.P25Message, encrypted bool) {
	base := 0
	if m.LDU.Second {
		base = fne.FramesPerLDU
	}

	for i := range m.LDU.Frames {
		if len(p.queue) >= fneQueueFrames {
			b.stats.Dropped.Add(1)

			continue
		}

		q := queuedFrame{payload: m.LDU.Frames[i], rid: p.down.src}
		if encrypted {
			putCryptSync(q.sync[:], p.down.kid, p.down.mi, base+i)
			q.sync[0] = p.down.alg
			q.hasSync = true
		}

		p.queue = append(p.queue, q)
	}
}

// onTick paces queued FNE frames onto the mesh and closes quiet mesh calls.
func (b *fneBridge) onTick(now time.Time) {
	for _, p := range b.ports {
		if len(p.queue) > 0 {
			q := p.queue[0]
			p.queue = append(p.queue[:0], p.queue[1:]...)

			var sync []byte
			if q.hasSync {
				sync = q.sync[:]
			}

			p.sess.SetSourceRID(q.rid)

			if err := p.sess.Send(q.payload[:], sync); err == nil {
				b.stats.DownFrames.Add(1)
			}
		}

		c := &p.up
		if !c.active {
			continue
		}

		switch quiet := now.Sub(c.last); {
		case quiet > newCallGap:
			b.endUp(p)
		case quiet > lduFlushAfter:
			b.flushUp(p)
		}
	}
}
