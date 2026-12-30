// Package ike is a minimal IKEv2 initiator (RFC 7296) for FortiGate dial-up
// IPsec: pre-shared key for the gateway, EAP-MSCHAPv2 for the user and mode
// config, then ESP in UDP for the traffic. Phase lists the algorithms.
package ike

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// Config describes the gateway.
type Config struct {
	Host     string
	Port     uint16 // 500 if zero
	NATTPort uint16 // 4500 if zero
	LocalID  string // sent as ID_FQDN; empty sends the local IPv4 address

	Phase1, Phase2 Phase
}

// Info is what IKE_SA_INIT reveals, without any credentials.
type Info struct {
	Remote        netip.AddrPort
	Local         netip.Addr
	RTT           time.Duration
	NATLocal      bool // this side is behind NAT, as the gateway sees it
	NATRemote     bool
	NATTraversal  bool
	Fragmentation bool
	Algorithms    string // negotiated for phase 1
	VendorIDs     [][]byte
	Notifies      []Notify
}

// Credentials sign the user in.
type Credentials struct {
	PSK, User, Password string
}

// Attr is a mode-config attribute without a dedicated Result field.
type Attr struct {
	Type  uint16
	Value []byte
}

// Result is what the gateway assigned.
type Result struct {
	GatewayID string
	Address   netip.Addr
	Netmask   string
	DNS       []netip.Addr
	Subnets   []netip.Prefix // split-tunnel networks (INTERNAL_IP4_SUBNET)
	Domains   []string       // split DNS (INTERNAL_DNS_DOMAIN)
	Version   string
	Other     []Attr
	TSi, TSr  []string // negotiated traffic selectors
	Notifies  []Notify

	Algorithms string // negotiated for phase 2
}

// Session is an IKE SA. It is not safe for concurrent use.
type Session struct {
	Info Info

	cfg        Config
	conn       *net.UDPConn
	peer       netip.AddrPort
	natt       bool // prefix messages with the non-ESP marker
	spiI, spiR [8]byte
	ni, nr     []byte
	initReq    []byte
	initResp   []byte
	k          keys
	msgID      uint32
	up         bool

	childIn, childOut *halfSA
	tsi, tsr          []byte

	alg   algPair
	suite suite
}

var (
	// ErrNoAnswer means that no valid reply arrived in time.
	ErrNoAnswer = errors.New("no answer from the gateway")
	// ErrPSK means that the gateway uses another pre-shared key.
	ErrPSK = errors.New("the pre-shared key does not match the gateway's")
	// ErrSignIn means that the gateway refused the user.
	ErrSignIn = errors.New("sign-in refused (wrong username or password, or the second factor was not approved)")
)

// ParseServer turns "host" or "host:port" into a Config.
func ParseServer(server string) (Config, error) {
	h, p, err := net.SplitHostPort(server)
	if err != nil {
		return Config{Host: server}, nil
	}
	n, err := strconv.ParseUint(p, 10, 16)
	if err != nil || n == 0 {
		return Config{}, fmt.Errorf("bad port %q", p)
	}
	return Config{Host: h, Port: uint16(n)}, nil
}

// Dial runs IKE_SA_INIT. It sends no credentials and no identity.
func Dial(ctx context.Context, cfg Config) (*Session, error) {
	if cfg.Port == 0 {
		cfg.Port = 500
	}
	if cfg.NATTPort == 0 {
		cfg.NATTPort = 4500
	}
	if err := errors.Join(cfg.Phase1.Validate(1), cfg.Phase2.Validate(2)); err != nil {
		return nil, err
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", cfg.Host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("%s has no IPv4 address", cfg.Host)
	}
	s := &Session{cfg: cfg, peer: netip.AddrPortFrom(ips[0].Unmap(), cfg.Port)}
	s.Info.Remote = s.peer
	s.alg.p1, _ = cfg.Phase1.parse()
	s.alg.p2, _ = cfg.Phase2.parse()
	// A connected socket only tells which local address the route uses.
	c, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(s.peer))
	if err != nil {
		return nil, err
	}
	s.Info.Local = c.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap()
	c.Close()
	// Any free port: 500 and 4500 usually belong to Windows or FortiClient.
	if s.conn, err = net.ListenUDP("udp4", nil); err != nil {
		return nil, err
	}
	if err := s.init(ctx); err != nil {
		s.conn.Close()
		return nil, err
	}
	return s, nil
}

func natHash(spiI, spiR [8]byte, a netip.AddrPort) []byte {
	h := sha1.New()
	h.Write(spiI[:])
	h.Write(spiR[:])
	h.Write(a.Addr().AsSlice())
	h.Write(binary.BigEndian.AppendUint16(nil, a.Port()))
	return h.Sum(nil)
}

func (s *Session) init(ctx context.Context) error {
	offer := s.alg.p1.proposals(protoIKE, true)
	key, err := newDH(s.alg.p1.groups[0])
	if err != nil {
		return err
	}
	rand.Read(s.spiI[:])
	s.ni = newNonce()
	local := netip.AddrPortFrom(s.Info.Local, uint16(s.conn.LocalAddr().(*net.UDPAddr).Port))
	// A source hash that never matches makes the gateway use UDP
	// encapsulation, the only ESP transport possible without raw sockets.
	fakeSource := make([]byte, sha1.Size)
	rand.Read(fakeSource)
	start := time.Now()
	var resp []payload
	var cookie []byte
	for try := 0; ; try++ {
		ps := []payload{
			{plSA, marshalSA(protoIKE, nil, offer)},
			key.payload(),
			{plNonce, s.ni},
			marshalNotify(nNATSource, fakeSource),
			marshalNotify(nNATDest, natHash(s.spiI, [8]byte{}, s.peer)),
			marshalNotify(nFragmentation, nil),
		}
		if cookie != nil {
			ps = append([]payload{marshalNotify(nCookie, cookie)}, ps...)
		}
		first, body := marshalPayloads(ps)
		h := header{spiI: s.spiI, next: first, exchange: exInit, flags: flagInitiator}
		s.initReq = append(h.marshal(headerLen+len(body)), body...)
		var raw []byte
		if raw, resp, err = s.exchange(ctx, s.initReq, exInit, 0); err != nil {
			return fmt.Errorf("IKE_SA_INIT: %w", err)
		}
		s.initResp = raw
		s.Info.Notifies = notifies(resp)
		again := false
		for _, n := range s.Info.Notifies {
			if n.Type == nCookie {
				cookie, again = n.Data, true
			}
		}
		// The first group is a guess; the gateway may name the one it wants.
		if g, ok := wantedGroup(s.Info.Notifies, key.group, s.alg.p1.groups); ok {
			if key, err = newDH(g); err != nil {
				return err
			}
			again = true
		}
		if !again || try == 4 {
			break
		}
	}
	s.Info.RTT = time.Since(start)
	if err := refusal(s.Info.Notifies, "IKE_SA_INIT"); err != nil {
		return err
	}
	if _, s.suite, err = checkSA(find(resp, plSA), protoIKE, offer); err != nil {
		return err
	}
	s.Info.Algorithms = s.suite.String()
	peerKE, nr := find(resp, plKE), find(resp, plNonce)
	if len(nr) < 16 || s.suite.dh != key.group {
		return errKE
	}
	shared, err := key.shared(peerKE)
	if err != nil {
		return err
	}
	copy(s.spiR[:], s.initResp[8:16])
	s.nr = nr
	if s.k, err = deriveKeys(s.suite, shared, s.ni, s.nr, s.spiI, s.spiR); err != nil {
		return err
	}

	s.Info.NATLocal, s.Info.NATRemote = true, true
	for _, n := range s.Info.Notifies {
		switch n.Type {
		case nNATSource:
			s.Info.NATTraversal = true
			if bytes.Equal(n.Data, natHash(s.spiI, s.spiR, s.peer)) {
				s.Info.NATRemote = false
			}
		case nNATDest:
			if bytes.Equal(n.Data, natHash(s.spiI, s.spiR, local)) {
				s.Info.NATLocal = false
			}
		case nFragmentation:
			s.Info.Fragmentation = true
		}
	}
	for _, p := range resp {
		if p.typ == plVendor {
			s.Info.VendorIDs = append(s.Info.VendorIDs, p.body)
		}
	}
	if s.Info.NATTraversal {
		s.natt = true
		s.peer = netip.AddrPortFrom(s.peer.Addr(), s.cfg.NATTPort)
	}
	s.msgID = 1
	return nil
}

// exchange sends msg, retransmits it and waits for the matching response
// until ctx ends.
func (s *Session) exchange(ctx context.Context, msg []byte, ex byte, id uint32) (raw []byte, ps []payload, err error) {
	out := msg
	if s.natt {
		out = append(make([]byte, 4), msg...)
	}
	stop := context.AfterFunc(ctx, func() { s.conn.SetReadDeadline(time.Unix(1, 0)) })
	defer stop()
	frags := map[int][]byte{}
	var fragTotal int
	var fragFirst byte
	buf := make([]byte, 65535)
	for wait := time.Second; ; wait = min(wait*2, 8*time.Second) {
		if _, err := s.conn.WriteToUDPAddrPort(out, s.peer); err != nil {
			return nil, nil, err
		}
		s.conn.SetReadDeadline(time.Now().Add(wait))
		for {
			if ctx.Err() != nil {
				if errors.Is(ctx.Err(), context.DeadlineExceeded) {
					return nil, nil, ErrNoAnswer
				}
				return nil, nil, ctx.Err()
			}
			n, from, err := s.conn.ReadFromUDPAddrPort(buf)
			if err != nil {
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() {
					break // retransmit
				}
				// Windows reports an ICMP "port unreachable" here.
				select {
				case <-ctx.Done():
				case <-time.After(200 * time.Millisecond):
				}
				continue
			}
			if netip.AddrPortFrom(from.Addr().Unmap(), from.Port()) != s.peer {
				continue
			}
			b := buf[:n]
			if s.natt {
				if n < 4 || !bytes.Equal(b[:4], make([]byte, 4)) {
					continue // ESP or a keepalive
				}
				b = b[4:]
			}
			h, err := parseHeader(b)
			if err != nil || h.spiI != s.spiI || h.exchange != ex || h.msgID != id ||
				h.flags&flagResponse == 0 || h.flags&flagInitiator != 0 {
				continue
			}
			if ex == exInit {
				ps, err := parsePayloads(h.next, b[headerLen:])
				if err != nil {
					return nil, nil, err
				}
				raw := bytes.Clone(b)
				return raw, clonePayloads(ps), nil
			}
			first, plain, num, total, err := open(b, s.k.r)
			if err != nil || h.spiR != s.spiR {
				continue // forged or damaged: wait for the real one
			}
			if total != fragTotal {
				frags, fragTotal = map[int][]byte{}, total
			}
			frags[num] = plain
			if num == 1 {
				fragFirst = first
			}
			if len(frags) < total {
				continue
			}
			var all []byte
			for i := 1; i <= total; i++ {
				all = append(all, frags[i]...)
			}
			ps, err := parsePayloads(fragFirst, all)
			return nil, ps, err
		}
	}
}

func clonePayloads(ps []payload) []payload {
	for i := range ps {
		ps[i].body = bytes.Clone(ps[i].body)
	}
	return ps
}

// request runs one encrypted exchange.
func (s *Session) request(ctx context.Context, ex byte, ps []payload) ([]payload, error) {
	h := header{spiI: s.spiI, spiR: s.spiR, exchange: ex, flags: flagInitiator, msgID: s.msgID}
	msg := seal(h, ps, s.k.i)
	_, resp, err := s.exchange(ctx, msg, ex, s.msgID)
	if err != nil {
		return nil, err
	}
	s.msgID++
	return resp, nil
}

// anyTS is a traffic selector payload for 0.0.0.0/0.
var anyTS = []byte{1, 0, 0, 0, 7, 0, 0, 16, 0, 0, 0xff, 0xff, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff}

// Auth signs in and asks for an address. The gateway must prove that it knows
// the PSK before anything derived from the password is sent. event receives
// progress lines. Waiting for an MFA push happens in here, so give ctx enough
// time.
func (s *Session) Auth(ctx context.Context, cr Credentials, event func(string)) (*Result, error) {
	idi := append([]byte{1, 0, 0, 0}, s.Info.Local.AsSlice()...)
	if s.cfg.LocalID != "" {
		idi = append([]byte{2, 0, 0, 0}, s.cfg.LocalID...)
	}
	var cp = []byte{1, 0, 0, 0} // CFG_REQUEST
	for _, t := range []uint16{cpAddress, cpNetmask, cpDNS, cpVersion, cpSubnet, cpDomain} {
		cp = binary.BigEndian.AppendUint16(cp, t)
		cp = append(cp, 0, 0)
	}
	spi := newSPI()
	offer := s.alg.p2.proposals(protoESP, false) // no DH here: PFS is for rekeying
	resp, err := s.request(ctx, exAuth, []payload{
		{plIDi, idi},
		{plCP, cp},
		{plSA, marshalSA(protoESP, spi, offer)},
		{plTSi, anyTS},
		{plTSr, anyTS},
	})
	if err != nil {
		return nil, fmt.Errorf("IKE_AUTH: %w", err)
	}
	if err := refusal(notifies(resp), "IKE_AUTH (identity)"); err != nil {
		return nil, err
	}
	idr, auth := find(resp, plIDr), find(resp, plAuth)
	if len(idr) < 4 || len(auth) < 4 {
		return nil, errors.New("ike: the gateway did not authenticate itself")
	}
	if auth[0] != 2 {
		return nil, fmt.Errorf("ike: the gateway authenticates with method %d (a certificate?), not a pre-shared key", auth[0])
	}
	if !hmac.Equal(auth[4:], authData(s.k.prf, []byte(cr.PSK), s.initResp, s.ni, idr, s.k.pr)) {
		return nil, ErrPSK
	}
	event("Phase 1 algorithms: " + s.suite.String())
	event("The gateway proved that it knows the pre-shared key")

	eap := &eapPeer{user: cr.User, password: cr.Password, event: event}
	for rounds := 0; ; rounds++ {
		if err := refusal(notifies(resp), "sign-in"); err != nil {
			return nil, err
		}
		in := find(resp, plEAP)
		if in == nil {
			return nil, errors.New("ike: the gateway did not start EAP sign-in")
		}
		if rounds > 20 {
			return nil, errors.New("eap: too many rounds")
		}
		reply, err := eap.handle(in)
		if err != nil {
			return nil, err
		}
		if eap.done {
			break
		}
		if resp, err = s.request(ctx, exAuth, []payload{{plEAP, reply}}); err != nil {
			return nil, fmt.Errorf("sign-in: %w", err)
		}
	}

	mine := authData(s.k.prf, eap.msk, s.initReq, s.nr, idi, s.k.pi)
	resp, err = s.request(ctx, exAuth, []payload{{plAuth, append([]byte{2, 0, 0, 0}, mine...)}})
	if err != nil {
		return nil, fmt.Errorf("IKE_AUTH: %w", err)
	}
	ns := notifies(resp)
	auth = find(resp, plAuth)
	if len(auth) < 4 {
		if err := refusal(ns, "IKE_AUTH (final step)"); err != nil {
			return nil, err
		}
		return nil, errors.New("ike: the final gateway authentication is missing")
	}
	if auth[0] != 2 || !hmac.Equal(auth[4:], authData(s.k.prf, eap.msk, s.initResp, s.ni, idr, s.k.pr)) {
		return nil, errors.New("ike: the final gateway authentication is wrong")
	}
	s.up = true
	r := &Result{GatewayID: idString(idr), Notifies: ns}
	r.parseCP(find(resp, plCP))
	r.TSi, r.TSr = tsStrings(find(resp, plTSi)), tsStrings(find(resp, plTSr))
	// The IKE SA can be up although the child SA was refused.
	if err := refusal(ns, "tunnel setup"); err != nil {
		return r, err
	}
	peerSPI, child, err := checkSA(find(resp, plSA), protoESP, offer)
	if err != nil {
		return r, err
	}
	c, err := newChild(s.k, child, nil, s.ni, s.nr, spi, peerSPI, true)
	if err != nil {
		return r, err
	}
	s.childIn, s.childOut = c.in, c.out
	r.Algorithms = child.String()
	s.tsi, s.tsr = find(resp, plTSi), find(resp, plTSr)
	return r, nil
}

// Close deletes the IKE SA on the gateway, if it is up, and frees the socket.
func (s *Session) Close(ctx context.Context) error {
	defer s.conn.Close()
	if !s.up {
		return nil
	}
	s.up = false
	_, err := s.request(ctx, exInformational, []payload{deleteIKE()})
	return err
}

// Mode-config attribute types.
const (
	cpAddress = 1
	cpNetmask = 2
	cpDNS     = 3
	cpVersion = 7
	cpSubnet  = 13
	cpDomain  = 25
)

func (r *Result) parseCP(b []byte) {
	if len(b) < 4 {
		return
	}
	for b = b[4:]; len(b) >= 4; {
		t := binary.BigEndian.Uint16(b) & 0x7fff
		n := int(binary.BigEndian.Uint16(b[2:]))
		if 4+n > len(b) {
			return
		}
		v := b[4 : 4+n]
		b = b[4+n:]
		switch {
		case n == 0:
		case t == cpAddress && n == 4:
			r.Address = netip.AddrFrom4([4]byte(v))
		case t == cpNetmask && n == 4:
			r.Netmask = net.IP(v).String()
		case t == cpDNS && n == 4:
			r.DNS = append(r.DNS, netip.AddrFrom4([4]byte(v)))
		case t == cpVersion:
			r.Version = string(v)
		case t == cpSubnet && n == 8:
			ones, bits := net.IPMask(v[4:]).Size()
			if bits == 0 {
				r.Other = append(r.Other, Attr{t, v})
				continue
			}
			r.Subnets = append(r.Subnets, netip.PrefixFrom(netip.AddrFrom4([4]byte(v[:4])), ones).Masked())
		case t == cpDomain:
			r.Domains = append(r.Domains, domainString(v))
		default:
			r.Other = append(r.Other, Attr{t, v})
		}
	}
}

// domainString accepts DNS wire format (RFC 8598) and plain text.
func domainString(v []byte) string {
	var labels []string
	for b := v; len(b) > 0; {
		n := int(b[0])
		if n == 0 && len(b) == 1 {
			return strings.Join(labels, ".")
		}
		if n == 0 || n > 63 || 1+n > len(b) {
			return string(v)
		}
		labels = append(labels, string(b[1:1+n]))
		b = b[1+n:]
	}
	return strings.Join(labels, ".")
}

func idString(b []byte) string {
	switch v := b[4:]; {
	case b[0] == 1 && len(v) == 4:
		return netip.AddrFrom4([4]byte(v)).String()
	case b[0] == 2 || b[0] == 3:
		return string(v)
	default:
		return fmt.Sprintf("type %d: %x", b[0], v)
	}
}

func tsStrings(b []byte) []string {
	var out []string
	if len(b) < 4 {
		return nil
	}
	for b = b[4:]; len(b) >= 8; {
		n := int(binary.BigEndian.Uint16(b[2:]))
		if n < 8 || n > len(b) {
			break
		}
		if b[0] == 7 && n == 16 {
			out = append(out, fmt.Sprintf("%s-%s", netip.AddrFrom4([4]byte(b[8:12])), netip.AddrFrom4([4]byte(b[12:16]))))
		}
		b = b[n:]
	}
	return out
}
