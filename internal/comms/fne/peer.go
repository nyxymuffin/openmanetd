package fne

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sync/atomic"
	"time"

	"github.com/rs/zerolog"
)

// Login runs RPTL → ACK(salt) → RPTK(sha256(salt‖password)) → ACK → RPTC
// (JSON peer details) → ACK, after which the peer pings the master every
// PingInterval. maxMissedPings unanswered pings, a NAK or a master-closing
// message drop the session and the peer logs in again.
const (
	// PingInterval is how often the peer pings the master, and how often it
	// retries login while not connected.
	PingInterval   = 5 * time.Second
	maxMissedPings = 5
	// reconnectDelay paces new sockets after a session fails outright.
	reconnectDelay = 5 * time.Second
	readBufLen     = 2048
)

type state int32

const (
	stateLogin state = iota
	stateAuth
	stateConfig
	stateRunning
)

var errSessionLost = errors.New("fne: master stopped answering")

// Config configures a Peer.
type Config struct {
	Log zerolog.Logger
	// OnP25 receives each P25 message from the master, on the peer's
	// reader goroutine. m is reused after OnP25 returns.
	OnP25 func(streamID uint32, m *P25Message)
	// OnConnected runs on the reader goroutine each time login completes.
	OnConnected func()
	// Address is the master's host:port.
	Address  string
	Password string
	// Identity is the peer's name as the FNE shows it.
	Identity string
	// PresharedKey, if set, wraps every datagram in the FNE's AES-256 link
	// encryption. It must match the master's.
	PresharedKey []byte
	PeerID       uint32
}

// Stats are the peer's counters. All fields are read atomically.
type Stats struct {
	Logins    atomic.Int64 // successful logins
	TxMsgs    atomic.Int64 // P25 messages sent
	RxMsgs    atomic.Int64 // P25 messages received
	RxBad     atomic.Int64 // datagrams dropped as malformed or undecryptable
	Naks      atomic.Int64 // NAKs from the master
	Connected atomic.Bool
}

// Peer is an FNE peer connection. Run owns the socket; the Send methods may
// be called from any goroutine.
type Peer struct {
	link         *linkCrypt
	conn         atomic.Pointer[net.UDPConn]
	cfg          Config
	Stats        Stats
	pingInterval time.Duration
	ts           atomic.Uint32
}

// Counters returns the peer's live counters.
func (p *Peer) Counters() *Stats { return &p.Stats }

// NewPeer validates cfg and returns a Peer; call Run to connect.
func NewPeer(cfg Config) (*Peer, error) {
	if cfg.PeerID == 0 || cfg.Address == "" || cfg.Password == "" {
		return nil, errors.New("fne: peer ID, address and password are required")
	}

	p := &Peer{cfg: cfg, pingInterval: PingInterval}

	if cfg.PresharedKey != nil {
		link, err := newLinkCrypt(cfg.PresharedKey)
		if err != nil {
			return nil, err
		}

		p.link = link
	}

	return p, nil
}

// Run keeps a session with the master until ctx ends, reconnecting after
// failures. It returns nil when ctx is canceled.
func (p *Peer) Run(ctx context.Context) error {
	for {
		err := p.session(ctx)
		p.Stats.Connected.Store(false)

		if ctx.Err() != nil {
			return nil
		}

		p.cfg.Log.Warn().Err(err).Str("master", p.cfg.Address).Msg("fne: session ended; reconnecting")

		select {
		case <-ctx.Done():
			return nil
		case <-time.After(reconnectDelay):
		}
	}
}

// session dials the master and runs one login/keepalive session.
func (p *Peer) session(ctx context.Context) error {
	var d net.Dialer

	c, err := d.DialContext(ctx, "udp", p.cfg.Address)
	if err != nil {
		return fmt.Errorf("fne: dial: %w", err)
	}

	conn := c.(*net.UDPConn) //nolint:forcetypeassert // "udp" always yields *net.UDPConn
	p.conn.Store(conn)

	defer func() {
		p.conn.Store(nil)
		_ = conn.Close()
	}()

	s := &session{p: p, conn: conn, streamID: newStreamID()}
	readErr := make(chan error, 1) // the reader's single exit value

	go func() { readErr <- s.read() }()

	s.login()
	err = s.loop(ctx, readErr)

	if s.state.Load() == int32(stateRunning) {
		s.send(header{function: funcRptClosing, subfunc: subfuncNOP, seq: 1, streamID: newStreamID()}, []byte{0})
	}

	_ = conn.Close() // unblocks the reader

	if !errors.Is(err, errReaderDone) {
		p.cfg.Log.Debug().Err(<-readErr).Msg("fne: reader stopped")
	}

	return err
}

// errReaderDone wraps a reader exit so session knows not to wait for it.
var errReaderDone = errors.New("fne: socket closed")

// loop runs the keepalive until ctx ends or the session fails.
func (s *session) loop(ctx context.Context, readErr <-chan error) error {
	tick := time.NewTicker(s.p.pingInterval)
	defer tick.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-readErr:
			return fmt.Errorf("%w: %w", errReaderDone, err)
		case <-tick.C:
			if err := s.keepalive(); err != nil {
				return err
			}
		}
	}
}

// session is one socket's login state. state, pingsSent and pingsAcked are
// shared between the reader and the keepalive ticker.
type session struct {
	p          *Peer
	conn       *net.UDPConn
	state      atomic.Int32
	pingsSent  atomic.Int32
	pingsAcked atomic.Int32
	streamID   uint32
}

func (s *session) login() {
	s.state.Store(int32(stateLogin))
	s.pingsSent.Store(0)
	s.pingsAcked.Store(0)

	msg := make([]byte, 8)
	copy(msg, "RPTL")
	binary.BigEndian.PutUint32(msg[4:], s.p.cfg.PeerID)
	s.send(header{function: funcRPTL, subfunc: subfuncNOP, streamID: s.streamID}, msg)
}

// keepalive runs every PingInterval: retry login, or ping the master.
func (s *session) keepalive() error {
	if state(s.state.Load()) != stateRunning {
		s.login()

		return nil
	}

	if s.pingsSent.Load() > s.pingsAcked.Load()+maxMissedPings {
		return errSessionLost
	}

	s.send(header{function: funcPing, subfunc: subfuncNOP, seq: SeqCallEnd, streamID: s.streamID}, []byte{0})
	s.pingsSent.Add(1)

	return nil
}

// read handles datagrams until the socket closes.
func (s *session) read() error {
	buf := make([]byte, readBufLen)

	var m P25Message

	for {
		n, err := s.conn.Read(buf)
		if err != nil {
			return fmt.Errorf("fne: read: %w", err)
		}

		b := buf[:n]

		if s.p.link != nil {
			if b, err = s.p.link.open(b); err != nil {
				s.p.Stats.RxBad.Add(1)

				continue
			}
		}

		h, msg, err := parseFrame(b)
		if err != nil {
			s.p.Stats.RxBad.Add(1)

			continue
		}

		s.handle(h, msg, &m)
	}
}

func (s *session) handle(h header, msg []byte, m *P25Message) {
	p := s.p

	switch h.function {
	case funcACK:
		s.handleACK(msg)
	case funcNAK:
		p.Stats.Naks.Add(1)

		var reason uint16
		if len(msg) >= 12 {
			reason = binary.BigEndian.Uint16(msg[10:])
		}

		p.cfg.Log.Warn().Uint16("reason", reason).Msg("fne: master refused the peer (NAK); logging in again")
		s.dropToLogin()
	case funcMstClosing:
		p.cfg.Log.Warn().Msg("fne: master is closing; logging in again")
		s.dropToLogin()
	case funcPong:
		s.pingsAcked.Add(1)
	case funcProtocol:
		if h.subfunc != subfuncP25 || state(s.state.Load()) != stateRunning || p.cfg.OnP25 == nil {
			return
		}

		if err := decodeP25(msg, m); err != nil {
			p.Stats.RxBad.Add(1)

			return
		}

		p.Stats.RxMsgs.Add(1)
		p.cfg.OnP25(h.streamID, m)
	}
}

func (s *session) dropToLogin() {
	s.state.Store(int32(stateLogin))
	s.p.Stats.Connected.Store(false)
}

// handleACK advances the login handshake.
func (s *session) handleACK(msg []byte) {
	p := s.p

	switch state(s.state.Load()) {
	case stateLogin:
		if len(msg) < 10 {
			return
		}

		out := make([]byte, 8, 8+sha256.Size)
		copy(out, "RPTK")
		binary.BigEndian.PutUint32(out[4:], p.cfg.PeerID)
		s.send(header{function: funcRPTK, subfunc: subfuncNOP, streamID: s.streamID},
			append(out, sha256Salted(msg[6:10], p.cfg.Password)...))
		s.state.Store(int32(stateAuth))
	case stateAuth:
		out := make([]byte, 8, 512)
		copy(out, "RPTC")
		binary.BigEndian.PutUint32(out[4:], p.cfg.PeerID)
		s.send(header{function: funcRPTC, subfunc: subfuncNOP, streamID: s.streamID}, append(out, peerDetails(p.cfg.Identity)...))
		s.state.Store(int32(stateConfig))
	case stateConfig:
		s.state.Store(int32(stateRunning))
		p.Stats.Logins.Add(1)
		p.Stats.Connected.Store(true)
		p.cfg.Log.Info().Str("master", p.cfg.Address).Uint32("peer_id", p.cfg.PeerID).Msg("fne: logged in")

		if p.cfg.OnConnected != nil {
			p.cfg.OnConnected()
		}
	case stateRunning:
	}
}

// sha256Salted is the login proof: SHA-256 of the master's 4-byte salt
// followed by the password.
func sha256Salted(salt []byte, password string) []byte {
	h := sha256.New()
	h.Write(salt)
	h.Write([]byte(password))

	return h.Sum(nil)
}

// peerDetails is the RPTC configuration JSON. The FNE shows these values;
// a gateway has no RF channel, so the radio fields are zero.
func peerDetails(identity string) []byte {
	type info struct {
		Location  string  `json:"location"`
		Latitude  float64 `json:"latitude"`
		Longitude float64 `json:"longitude"`
		Height    int     `json:"height"`
	}

	type channel struct {
		TxPower        int     `json:"txPower"`
		TxOffsetMhz    float64 `json:"txOffsetMhz"`
		ChBandwidthKhz float64 `json:"chBandwidthKhz"`
		ChannelID      int     `json:"channelId"`
		ChannelNo      int     `json:"channelNo"`
	}

	type rcon struct {
		Password string `json:"password"`
		Port     int    `json:"port"`
	}

	b, _ := json.Marshal(struct {
		Identity         string  `json:"identity"`
		Software         string  `json:"software"`
		Rcon             rcon    `json:"rcon"`
		Info             info    `json:"info"`
		Channel          channel `json:"channel"`
		RxFrequency      int     `json:"rxFrequency"`
		TxFrequency      int     `json:"txFrequency"`
		PeerClass        int     `json:"peerClass"`
		ExternalPeer     bool    `json:"externalPeer"`
		ConventionalPeer bool    `json:"conventionalPeer"`
		SysView          bool    `json:"sysView"`
	}{
		Identity:         identity,
		Software:         "OPENMANETD",
		PeerClass:        peerClassConsole,
		ConventionalPeer: true,
	})

	return b
}

// peerClassConsole is the FNE's console peer class, the one DVMProject
// dispatch consoles log in with.
const peerClassConsole = 4

// send writes one datagram on this session's socket. Errors are dropped:
// UDP is lossy anyway and the keepalive notices a dead link.
func (s *session) send(h header, msg []byte) {
	_ = s.p.write(s.conn, h, msg)
}

func (p *Peer) write(conn *net.UDPConn, h header, msg []byte) error {
	h.peerID = p.cfg.PeerID
	b := appendFrame(make([]byte, 0, frameOverhead+len(msg)), h, p.cfg.PeerID, p.ts.Add(rtpTimestampInc), msg)

	if p.link != nil {
		var err error
		if b, err = p.link.seal(b); err != nil {
			return err
		}
	}

	if _, err := conn.Write(b); err != nil {
		return fmt.Errorf("fne: write: %w", err)
	}

	return nil
}

var errNotConnected = errors.New("fne: not connected")

func (p *Peer) sendRunning(h header, msg []byte) error {
	conn := p.conn.Load()
	if conn == nil || !p.Stats.Connected.Load() {
		return errNotConnected
	}

	return p.write(conn, h, msg)
}

// SendLDU sends one LDU of the call streamID. seq is the call's packet
// sequence: 0 for its first LDU, then +1 per LDU.
func (p *Peer) SendLDU(streamID uint32, seq uint16, l *LDU) error {
	var msg [p25MsgLen]byte

	encodeLDU(msg[:], l)

	err := p.sendRunning(header{function: funcProtocol, subfunc: subfuncP25, seq: seq, streamID: streamID}, msg[:])
	if err == nil {
		p.Stats.TxMsgs.Add(1)
	}

	return err
}

// SendTDU ends the call streamID. Like DVMProject consoles it sends the
// terminator several times, since UDP may drop one.
func (p *Peer) SendTDU(streamID, src, dst uint32) error {
	var msg [p25MsgLen]byte

	encodeTDU(msg[:], src, dst)

	for range 4 {
		if err := p.sendRunning(header{function: funcProtocol, subfunc: subfuncP25, seq: SeqCallEnd, streamID: streamID},
			msg[:]); err != nil {
			return err
		}
	}

	return nil
}

// Affiliate announces that radio src listens to talk group dst, so masters
// that route by affiliation send the talk group to this peer.
func (p *Peer) Affiliate(src, dst uint32) error {
	msg := make([]byte, 6)
	put24(msg, src)
	put24(msg[3:], dst)

	return p.sendRunning(header{function: funcAnnounce, subfunc: subfuncAffil}, msg)
}

// NewStreamID returns a random non-zero stream ID for a new call.
func NewStreamID() uint32 { return newStreamID() }

func newStreamID() uint32 {
	var b [4]byte

	for {
		_, _ = rand.Read(b[:]) // crypto/rand.Read never fails on supported platforms
		if id := binary.BigEndian.Uint32(b[:]); id != 0 {
			return id
		}
	}
}
