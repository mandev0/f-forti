package ike

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"f-forti/internal/ppp"
)

// LinkConfig tunes an established tunnel.
type LinkConfig struct {
	DPD  time.Duration // probe the gateway after this much silence; 0 = off
	Logf func(string, ...any)

	// Lifetimes; new keys are negotiated at 85% of them. The defaults are 12
	// and 24 hours. The gateway may ask for new keys earlier.
	ChildLife, IKELife time.Duration

	retry time.Duration // retransmission interval; retryAfter if zero
}

const (
	natKeepalive = 20 * time.Second
	retryAfter   = 2 * time.Second
	maxTries     = 5
	rekeyRetry   = time.Minute // after a refused rekey
)

var (
	errClosed = errors.New("connection closed")
	errDead   = errors.New("the gateway stopped answering")
	errEnded  = errors.New("the gateway ended the session")
)

// request is our outstanding IKE request; there is at most one.
type request struct {
	sa       *ikeSA
	exchange byte
	id       uint32
	msg      []byte
	tries    int
	sentAt   time.Time
	onReply  func([]payload) // called with mu held
	answered chan struct{}
}

// algPair holds the acceptable algorithms of both phases.
type algPair struct{ p1, p2 algorithms }

// child is a pair of ESP SAs.
type child struct{ in, out *halfSA }

// Link carries IPv4 packets over the child SA, keeps the IKE SA alive and
// renews the keys of both. Its packet methods match ppp.Link.
type Link struct {
	conn     *net.UDPConn
	peer     netip.AddrPort
	tsI, tsR []byte // our and the gateway's traffic selectors
	cfg      LinkConfig
	alg      algPair

	in   chan []byte
	done chan struct{}
	once sync.Once
	err  error

	txMu sync.Mutex // may be taken while holding mu, never the reverse
	tx   *halfSA

	mu       sync.Mutex // guards the IKE state below
	sa       *ikeSA
	old      *ikeSA // replaced by a rekey, not deleted yet
	cur      child
	next     *child // made by the gateway's rekey, not used by it yet
	pending  *request
	rekeying bool
	group    uint16 // DH group that worked last
	closing  bool
	childAt  time.Time
	ikeAt    time.Time

	rx map[uint32]*halfSA // by SPI; used by readLoop only

	heard     atomic.Int64 // unix nanoseconds of the last authentic packet
	rekeySoon atomic.Bool  // sequence numbers are running out

	rxp, txp, rxb, txb, drop atomic.Uint64
}

// Connect dials, signs in and starts the tunnel. ctx covers the sign-in,
// including the wait for an MFA push.
func Connect(ctx context.Context, cfg Config, cr Credentials, lc LinkConfig, event func(string)) (*Link, *Result, error) {
	ictx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	s, err := Dial(ictx, cfg)
	if err != nil {
		return nil, nil, err
	}
	r, err := s.Auth(ctx, cr, event)
	if err == nil {
		var l *Link
		if l, err = s.Start(lc); err == nil {
			return l, r, nil
		}
	}
	cctx, ccancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer ccancel()
	s.Close(cctx)
	return nil, nil, err
}

// Start begins carrying traffic. The Link takes over the Session: close the
// Link, not the Session.
func (s *Session) Start(cfg LinkConfig) (*Link, error) {
	if !s.up || s.childIn == nil {
		return nil, errors.New("ike: no tunnel has been negotiated")
	}
	sa := &ikeSA{spiI: s.spiI, spiR: s.spiR, initiator: true, k: s.k, sendID: s.msgID}
	l := newLink(s.conn, s.peer, sa, child{s.childIn, s.childOut}, s.tsi, s.tsr, s.alg, cfg)
	l.group = s.suite.dh
	l.start()
	return l, nil
}

func newLink(conn *net.UDPConn, peer netip.AddrPort, sa *ikeSA, c child, tsI, tsR []byte, alg algPair, cfg LinkConfig) *Link {
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	if cfg.retry == 0 {
		cfg.retry = retryAfter
	}
	if cfg.ChildLife == 0 {
		cfg.ChildLife = 12 * time.Hour
	}
	if cfg.IKELife == 0 {
		cfg.IKELife = 24 * time.Hour
	}
	conn.SetReadDeadline(time.Time{})
	conn.SetReadBuffer(4 << 20) // best effort
	l := &Link{conn: conn, peer: peer, tsI: tsI, tsR: tsR, alg: alg, cfg: cfg, sa: sa, cur: c, tx: c.out,
		rx: map[uint32]*halfSA{c.in.spi: c.in},
		in: make(chan []byte, 1024), done: make(chan struct{})}
	l.childAt = renewAt(cfg.ChildLife)
	l.ikeAt = renewAt(cfg.IKELife)
	l.heard.Store(time.Now().UnixNano())
	return l
}

func (l *Link) start() {
	go l.readLoop()
	go l.timerLoop()
}

func renewAt(life time.Duration) time.Time { return time.Now().Add(life / 100 * 85) }

// Peer returns the gateway's address.
func (l *Link) Peer() netip.Addr { return l.peer.Addr() }

// Done is closed when the link is down; Err tells why.
func (l *Link) Done() <-chan struct{} { return l.done }

// Err returns the reason the link went down (valid after Done is closed).
func (l *Link) Err() error {
	<-l.done
	return l.err
}

// Stats returns traffic counters.
func (l *Link) Stats() ppp.Stats {
	return ppp.Stats{
		RxPackets: l.rxp.Load(), TxPackets: l.txp.Load(),
		RxBytes: l.rxb.Load(), TxBytes: l.txb.Load(),
		Dropped: l.drop.Load(),
	}
}

// ReadPacket returns the next packet from the gateway.
func (l *Link) ReadPacket() ([]byte, error) {
	select {
	case p := <-l.in:
		return p, nil
	case <-l.done:
		return nil, l.err
	}
}

// WritePacket sends one IPv4 packet.
func (l *Link) WritePacket(p []byte) error {
	select {
	case <-l.done:
		return l.err
	default:
	}
	if len(p) > MTU {
		l.drop.Add(1)
		return nil
	}
	l.txMu.Lock()
	defer l.txMu.Unlock()
	b, err := l.tx.seal(p)
	if err != nil {
		l.fail(err)
		return err
	}
	if l.tx.seq == 1<<31 {
		l.rekeySoon.Store(true)
	}
	if _, err := l.conn.WriteToUDPAddrPort(b, l.peer); err != nil {
		// A route change or a full buffer: the packet is lost, as on any
		// network. Dead peer detection decides about the tunnel.
		l.drop.Add(1)
		return nil
	}
	l.txp.Add(1)
	l.txb.Add(uint64(len(p)))
	return nil
}

// Close tells the gateway to drop the SA, waits briefly for its answer and
// frees the socket.
func (l *Link) Close() error {
	select {
	case <-l.done:
		return nil
	default:
	}
	deadline := time.Now().Add(3 * time.Second)
	l.mu.Lock()
	l.closing = true
	// The window is one request; give the ones in flight a moment to finish.
	for l.pending != nil && time.Until(deadline) > 0 {
		ch := l.pending.answered
		l.mu.Unlock()
		if !l.await(ch, time.Second) {
			l.fail(errClosed)
			return nil
		}
		l.mu.Lock()
	}
	var ch chan struct{}
	if l.pending == nil {
		ch = l.requestLocked(l.sa, exInformational, []payload{deleteIKE()}, nil)
	}
	l.mu.Unlock()
	if ch != nil {
		l.await(ch, time.Until(deadline))
	}
	l.fail(errClosed)
	return nil
}

func (l *Link) await(ch <-chan struct{}, d time.Duration) bool {
	select {
	case <-ch:
		return true
	case <-l.done:
	case <-time.After(d):
	}
	return false
}

func (l *Link) fail(err error) {
	l.once.Do(func() {
		l.err = err
		close(l.done)
		l.conn.Close()
	})
}

func (l *Link) sendIKE(msg []byte) {
	l.conn.WriteToUDPAddrPort(append(make([]byte, 4), msg...), l.peer)
}

// requestLocked sends a request; timerLoop retransmits it. No other request
// may be pending. The returned channel is closed after onReply has run.
func (l *Link) requestLocked(sa *ikeSA, ex byte, ps []payload, onReply func([]payload)) chan struct{} {
	msg := sa.seal(ex, false, sa.sendID, ps)
	l.pending = &request{sa: sa, exchange: ex, id: sa.sendID, msg: msg, tries: 1,
		sentAt: time.Now(), onReply: onReply, answered: make(chan struct{})}
	sa.sendID++
	l.sendIKE(msg)
	return l.pending.answered
}

func (l *Link) timerLoop() {
	tick := time.NewTicker(min(250*time.Millisecond, l.cfg.retry))
	defer tick.Stop()
	lastKeepalive := time.Now()
	for {
		select {
		case <-l.done:
			return
		case <-tick.C:
		}
		now := time.Now()
		if now.Sub(lastKeepalive) >= natKeepalive {
			lastKeepalive = now
			l.conn.WriteToUDPAddrPort([]byte{0xff}, l.peer)
		}
		l.mu.Lock()
		if l.rekeySoon.Swap(false) {
			l.childAt = now
		}
		switch p := l.pending; {
		case p != nil && now.Sub(p.sentAt) >= l.cfg.retry:
			if p.tries >= maxTries {
				l.mu.Unlock()
				l.fail(errDead)
				return
			}
			p.tries++
			p.sentAt = now
			l.sendIKE(p.msg)
		case p != nil || l.closing:
		case now.After(l.ikeAt) && l.old == nil:
			l.rekeyIKELocked()
		case now.After(l.childAt) && l.next == nil:
			l.rekeyChildLocked()
		case l.cfg.DPD > 0 && now.UnixNano()-l.heard.Load() >= int64(l.cfg.DPD):
			l.requestLocked(l.sa, exInformational, nil, nil)
		}
		l.mu.Unlock()
	}
}

func (l *Link) readLoop() {
	buf := make([]byte, 65535)
	var lastSPI uint32
	for {
		n, from, err := l.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				l.fail(errClosed)
				return
			}
			select { // ICMP errors on Windows; do not spin
			case <-l.done:
				return
			case <-time.After(50 * time.Millisecond):
			}
			continue
		}
		if n < 4 || netip.AddrPortFrom(from.Addr().Unmap(), from.Port()) != l.peer {
			continue
		}
		b := buf[:n]
		spi := binary.BigEndian.Uint32(b)
		if spi == 0 {
			l.handleIKE(b[4:])
			continue
		}
		sa := l.rx[spi]
		if sa == nil {
			l.drop.Add(1)
			continue
		}
		p, err := sa.open(b)
		if err != nil {
			l.drop.Add(1)
			continue
		}
		l.heard.Store(time.Now().UnixNano())
		if spi != lastSPI {
			lastSPI = spi
			l.mu.Lock()
			if l.next != nil && l.next.in.spi == spi {
				l.promoteLocked() // the gateway uses the new keys, so may we
			}
			l.mu.Unlock()
		}
		if p == nil {
			continue
		}
		l.rxp.Add(1)
		l.rxb.Add(uint64(len(p)))
		select {
		case l.in <- bytes.Clone(p):
		default:
			l.drop.Add(1) // the reader is too slow
		}
	}
}

// handleIKE runs on readLoop.
func (l *Link) handleIKE(b []byte) {
	h, err := parseHeader(b)
	if err != nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	var sa *ikeSA
	for _, a := range []*ikeSA{l.sa, l.old} {
		if a != nil && a.spiI == h.spiI && a.spiR == h.spiR {
			sa = a
		}
	}
	if sa == nil || (h.flags&flagInitiator != 0) == sa.initiator {
		return
	}
	first, plain, total, err := sa.open(b)
	if err != nil || total != 1 {
		return
	}
	ps, err := parsePayloads(first, plain)
	if err != nil {
		return
	}
	l.heard.Store(time.Now().UnixNano())

	if h.flags&flagResponse != 0 {
		p := l.pending
		if p == nil || p.sa != sa || p.id != h.msgID || p.exchange != h.exchange {
			return
		}
		l.pending = nil
		if p.onReply != nil {
			p.onReply(ps)
		}
		close(p.answered)
		return
	}

	if h.msgID+1 == sa.recvID && sa.lastResp != nil { // our answer got lost
		l.sendIKE(sa.lastResp)
		return
	}
	if h.msgID != sa.recvID {
		return
	}
	var reply []payload
	ended := false
	switch h.exchange {
	case exInformational:
		reply, ended = l.informationalLocked(sa, ps)
	case exCreateChild:
		reply = l.createChildLocked(sa, ps)
	default:
		return
	}
	msg := sa.seal(h.exchange, true, h.msgID, reply)
	sa.lastResp = msg
	sa.recvID++
	l.sendIKE(msg)
	if ended {
		l.fail(errEnded)
	}
}

func (l *Link) informationalLocked(sa *ikeSA, ps []payload) (reply []payload, ended bool) {
	for _, n := range notifies(ps) {
		l.cfg.Logf("ike: the gateway sent %s", n)
	}
	for _, p := range ps {
		if p.typ != plDelete || len(p.body) < 4 {
			continue
		}
		if p.body[0] == protoIKE {
			if sa == l.old {
				l.old = nil // the end of a rekey
			} else {
				ended = true
			}
			continue
		}
		if p.body[0] != protoESP || p.body[1] != 4 {
			continue
		}
		for b := p.body[4:]; len(b) >= 4; b = b[4:] {
			// The sender names its inbound SPI, our outbound one.
			if binary.BigEndian.Uint32(b) != l.cur.out.spi {
				continue // the old half of a rekey of ours
			}
			if l.next == nil {
				ended = true
				continue
			}
			old := l.cur.in.spi
			l.promoteLocked()
			delete(l.rx, old)
			reply = append(reply, deleteESP(old))
		}
	}
	return reply, ended
}

// promoteLocked switches to the child SA that the gateway's rekey made.
func (l *Link) promoteLocked() {
	l.useLocked(*l.next)
	l.next = nil
}

func (l *Link) useLocked(c child) {
	l.cur = c
	l.childAt = renewAt(l.cfg.ChildLife)
	l.txMu.Lock()
	l.tx = c.out
	l.txMu.Unlock()
}
