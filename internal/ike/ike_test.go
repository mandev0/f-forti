package ike

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Vectors from RFC 2759 section 9.2 and RFC 3079 section 3.5.3.
func TestMSCHAPv2Vectors(t *testing.T) {
	auth := unhex(t, "5B5D7C7D7B3F2F3E3C2C602132262628")
	peer := unhex(t, "21402324255E262A28295F2B3A337C7E")
	nt := ntResponse(auth, peer, "User", "clientPass")
	if got := hex.EncodeToString(nt); got != "82309ecd8d708b5ea08faa3981cd83544233114a3d85d6df" {
		t.Errorf("NT response %s", got)
	}
	if !bytes.Equal(nt, ntResponse(auth, peer, `DOM\User`, "clientPass")) {
		t.Error("the domain must not take part in the hash")
	}
	if got := authenticatorResponse(auth, peer, nt, "User", "clientPass"); got != "S=407A5589115FD0D6209F510FE9C04566932CDA56" {
		t.Errorf("authenticator response %s", got)
	}
	// The RFC lists the server's send key, which is the client's receive key:
	// the second half of the MSK.
	if got := hex.EncodeToString(mschapMSK("clientPass", nt)[16:32]); got != "8b7cdc149b993a1ba118cb153f56dccb" {
		t.Errorf("receive key %s", got)
	}
}

func TestParseRejectsTruncated(t *testing.T) {
	auto, _ := Phase{}.parse()
	offer := auto.proposals(protoIKE, true)
	first, b := marshalPayloads([]payload{{plSA, marshalSA(protoIKE, nil, offer)}, {plNonce, make([]byte, 32)}})
	for i := range b {
		if _, err := parsePayloads(first, b[:i]); err == nil {
			t.Fatalf("accepted %d of %d bytes", i, len(b))
		}
	}
	esp := auto.proposals(protoESP, false)
	answer := marshalProposal(0, 1, protoESP, []byte{1, 2, 3, 4}, suite{enc: encryptions[0].t}.proposal(protoESP))
	if _, _, err := checkSA(answer, protoESP, esp); err != nil {
		t.Fatal(err)
	}
	for i := range answer {
		if _, _, err := checkSA(answer[:i], protoESP, esp); err == nil {
			t.Fatalf("accepted an SA of %d of %d bytes", i, len(answer))
		}
	}
	only, _ := Phase{Encryption: "aes256"}.parse()
	if _, _, err := checkSA(answer, protoESP, only.proposals(protoESP, false)); err == nil {
		t.Fatal("accepted an algorithm that was not offered")
	}
}

// gateway is a FortiGate-like responder on two loopback ports.
type gateway struct {
	psk, user, password string
	fragment            bool // split the final answer into SKF fragments
	cookie              bool
	deleted             chan struct{}
	mute                chan struct{} // once closed, the gateway goes silent
	ask                 [][]payload   // requests to send after the first ESP packet
	askEx               byte
	phase1, phase2      Phase // what the gateway accepts
	answers             chan []payload
}

func (g *gateway) start(t *testing.T) Config {
	t.Helper()
	g.deleted = make(chan struct{}, 1)
	g.answers = make(chan []payload, 10)
	if g.mute == nil {
		g.mute = make(chan struct{})
	}
	var ports [2]uint16
	var conns [2]*net.UDPConn
	for i := range conns {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		conns[i], ports[i] = c, c.LocalAddr().(*net.UDPAddr).AddrPort().Port()
	}
	go g.serve(conns[0], conns[1])
	return Config{Host: "127.0.0.1", Port: ports[0], NATTPort: ports[1]}
}

func (g *gateway) serve(ike, natt *net.UDPConn) {
	buf := make([]byte, 65535)
	n, from, err := ike.ReadFromUDPAddrPort(buf)
	if err != nil {
		return
	}
	if g.cookie {
		h, _ := parseHeader(buf[:n])
		first, body := marshalPayloads([]payload{marshalNotify(nCookie, []byte("c00kie"))})
		h.next, h.flags = first, flagResponse
		ike.WriteToUDPAddrPort(append(h.marshal(headerLen+len(body)), body...), from)
		if n, from, err = ike.ReadFromUDPAddrPort(buf); err != nil {
			return
		}
		h, _ = parseHeader(buf[:n])
		ps, _ := parsePayloads(h.next, buf[headerLen:n])
		if ns := notifies(ps); ps[0].typ != plNotify || string(ns[0].Data) != "c00kie" {
			return
		}
	}
	req := bytes.Clone(buf[:n])
	h, err := parseHeader(req)
	if err != nil {
		return
	}
	ps, _ := parsePayloads(h.next, req[headerLen:])
	p1, _ := g.phase1.parse()
	p2, _ := g.phase2.parse()
	refuse := func(n payload) {
		first, body := marshalPayloads([]payload{n})
		h.next, h.flags = first, flagResponse
		ike.WriteToUDPAddrPort(append(h.marshal(headerLen+len(body)), body...), from)
		g.serve(ike, natt)
	}
	prop, su, ok := chooseSA(find(ps, plSA), protoIKE, p1.proposals(protoIKE, true), 0)
	if !ok {
		refuse(marshalNotify(nNoProposal, nil))
		return
	}
	if keGroup(find(ps, plKE)) != su.dh {
		refuse(marshalNotify(nInvalidKE, []byte{byte(su.dh >> 8), byte(su.dh)}))
		return
	}
	key, err := newDH(su.dh)
	if err != nil {
		return
	}
	shared, err := key.shared(find(ps, plKE))
	if err != nil {
		return
	}
	ni, nr := find(ps, plNonce), make([]byte, 32)
	rand.Read(nr)
	rand.Read(h.spiR[:])
	first, body := marshalPayloads([]payload{
		{plSA, marshalProposal(0, prop.num, protoIKE, nil, su.proposal(protoIKE))},
		key.payload(),
		{plNonce, nr},
		marshalNotify(nNATSource, natHash(h.spiI, h.spiR, ike.LocalAddr().(*net.UDPAddr).AddrPort())),
		marshalNotify(nNATDest, natHash(h.spiI, h.spiR, from)),
		marshalNotify(nFragmentation, nil),
	})
	h.next, h.flags = first, flagResponse
	resp := append(h.marshal(headerLen+len(body)), body...)
	ike.WriteToUDPAddrPort(resp, from)
	k, _ := deriveKeys(su, shared, ni, nr, h.spiI, h.spiR)

	idr := append([]byte{1, 0, 0, 0}, 192, 0, 2, 1)
	var idi, msk, challenge []byte
	var childProp parsedProposal
	var childSuite suite
	var rx, tx *halfSA
	asked := uint32(0)
	ask := func(to netip.AddrPort) {
		if int(asked) < len(g.ask) {
			rh := header{spiI: h.spiI, spiR: h.spiR, exchange: g.askEx, msgID: asked}
			m := seal(rh, g.ask[asked], k.r)
			asked++
			natt.WriteToUDPAddrPort(append(make([]byte, 4), m...), to)
		}
	}
	eapReq := func(code, id byte, data ...byte) payload {
		b := binary.BigEndian.AppendUint16([]byte{code, id}, uint16(4+len(data)))
		return payload{plEAP, append(b, data...)}
	}
	for step := uint32(1); ; step++ {
		n, from, err := natt.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		select {
		case <-g.mute:
			step--
			continue
		default:
		}
		if !bytes.Equal(buf[:4], make([]byte, 4)) {
			step--
			p, err := rx.open(bytes.Clone(buf[:n]))
			if err != nil {
				continue
			}
			p = bytes.Clone(p)
			src := [4]byte(p[12:16])
			copy(p[12:16], p[16:20])
			copy(p[16:20], src[:])
			e, _ := tx.seal(p)
			natt.WriteToUDPAddrPort(e, from)
			natt.WriteToUDPAddrPort(e, from) // a replay, to be dropped
			ask(from)
			continue
		}
		h, err := parseHeader(buf[4:n])
		if err != nil {
			return
		}
		if h.flags&flagResponse != 0 {
			step--
			ft, plain, _, _, err := open(buf[4:n], k.i)
			if err != nil {
				return
			}
			ps, _ := parsePayloads(ft, plain)
			g.answers <- ps
			ask(from)
			continue
		}
		if h.msgID < step { // retransmission
			step--
			continue
		}
		ft, plain, _, _, err := open(buf[4:n], k.i)
		if err != nil {
			return
		}
		ps, _ := parsePayloads(ft, plain)
		var out []payload
		switch {
		case h.exchange == exInformational:
			if find(ps, plDelete) != nil {
				g.deleted <- struct{}{}
			}
		case step == 1:
			idi = bytes.Clone(find(ps, plIDi))
			var ok bool
			if childProp, childSuite, ok = chooseSA(bytes.Clone(find(ps, plSA)), protoESP, p2.proposals(protoESP, false), 0); !ok {
				out = []payload{marshalNotify(nNoProposal, nil)}
				break
			}
			out = []payload{{plIDr, idr},
				{plAuth, append([]byte{2, 0, 0, 0}, authData(k.prf, []byte(g.psk), resp, ni, idr, k.pr)...)},
				eapReq(1, 1, eapIdentity)}
		case step == 2:
			challenge = make([]byte, 16)
			rand.Read(challenge)
			ms := append([]byte{eapMSCHAPv2, 1, 7, 0, 23, 16}, challenge...)
			out = []payload{eapReq(1, 2, append(ms, "gw"...)...)}
		case step == 3:
			d := find(ps, plEAP)[5:]
			peer, nt, name := d[5:21], d[29:53], string(d[54:])
			if name != g.user || !bytes.Equal(nt, ntResponse(challenge, peer, g.user, g.password)) {
				out = []payload{eapReq(1, 3, append([]byte{eapMSCHAPv2, 4, 7, 0, 9}, "E=691"...)...)}
				break
			}
			msk = mschapMSK(g.password, nt)
			ok := authenticatorResponse(challenge, peer, nt, g.user, g.password) + " M=ok"
			out = []payload{eapReq(1, 3, append([]byte{eapMSCHAPv2, 3, 7, 0, byte(4 + len(ok))}, ok...)...)}
		case step == 4 && msk == nil:
			out = []payload{eapReq(eapFailure, 3), marshalNotify(24, nil)}
		case step == 4:
			out = []payload{eapReq(eapSuccess, 3)}
		case step == 5:
			if !bytes.Equal(find(ps, plAuth)[4:], authData(k.prf, msk, req, nr, idi, k.pi)) {
				out = []payload{marshalNotify(24, nil)}
				break
			}
			c, _ := newChild(k, childSuite, nil, ni, nr, []byte{1, 2, 3, 4}, childProp.spi, false)
			rx, tx = c.in, c.out
			cp := []byte{2, 0, 0, 0,
				0, 1, 0, 4, 198, 18, 0, 10,
				0, 2, 0, 4, 255, 255, 255, 255,
				0, 3, 0, 4, 198, 18, 1, 1,
				0, 13, 0, 8, 198, 51, 100, 0, 255, 255, 255, 0,
				0, 25, 0, 13, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0}
			out = []payload{{plAuth, append([]byte{2, 0, 0, 0}, authData(k.prf, msk, resp, ni, idr, k.pr)...)},
				{plCP, cp}, {plSA, marshalProposal(0, childProp.num, protoESP, []byte{1, 2, 3, 4}, childSuite.proposal(protoESP))},
				{plTSi, anyTS}, {plTSr, anyTS}}
		}
		h.flags = flagResponse
		var msgs [][]byte
		if step == 5 && g.fragment {
			msgs = sealFragments(h, out, k.r)
		} else {
			m := seal(h, out, k.r)
			msgs = [][]byte{m}
		}
		for _, m := range msgs {
			natt.WriteToUDPAddrPort(append(make([]byte, 4), m...), from)
		}
	}
}

// sealFragments sends the fragments in reverse order, as UDP may.
func sealFragments(h header, ps []payload, c *cryptor) (out [][]byte) {
	first, plain := marshalPayloads(ps)
	const size = 47
	iv, icv, _ := c.sizes()
	total := (len(plain) + size - 1) / size
	for i := total; i >= 1; i-- {
		part := bytes.Clone(plain[(i-1)*size : min(i*size, len(plain))])
		pad := 15 - len(part)%16
		part = append(append(part, make([]byte, pad)...), byte(pad))
		n := 8 + iv + len(part) + icv
		h.next = plSKF
		next := byte(0)
		if i == 1 {
			next = first
		}
		m := append(h.marshal(headerLen+n), next, 0, byte(n>>8), byte(n), 0, byte(i), 0, byte(total))
		out = append(out, c.seal(m, part))
	}
	return out
}

func connect(t *testing.T, g *gateway, cr Credentials, p ...Phase) (*Session, *Result, error) {
	t.Helper()
	p = append(p, Phase{}, Phase{})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cfg := g.start(t)
	cfg.Phase1, cfg.Phase2 = p[0], p[1]
	s, err := Dial(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.conn.Close() })
	r, err := s.Auth(ctx, cr, func(string) {})
	return s, r, err
}

func TestConnect(t *testing.T) {
	good := Credentials{"group-key", "alice", "pässword"}
	for name, g := range map[string]*gateway{
		"plain":      {psk: good.PSK, user: good.User, password: good.Password},
		"fragmented": {psk: good.PSK, user: good.User, password: good.Password, fragment: true},
		"cookie":     {psk: good.PSK, user: good.User, password: good.Password, cookie: true},
	} {
		t.Run(name, func(t *testing.T) {
			s, r, err := connect(t, g, good)
			if err != nil {
				t.Fatal(err)
			}
			if s.Info.NATLocal || s.Info.NATRemote || !s.Info.NATTraversal {
				t.Errorf("NAT detection: %+v", s.Info)
			}
			if r.Address != netip.MustParseAddr("198.18.0.10") || len(r.DNS) != 1 ||
				len(r.Subnets) != 1 || r.Subnets[0] != netip.MustParsePrefix("198.51.100.0/24") ||
				strings.Join(r.Domains, ",") != "example.com" || r.GatewayID != "192.0.2.1" {
				t.Errorf("result %+v", r)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := s.Close(ctx); err != nil {
				t.Error(err)
			}
			select {
			case <-g.deleted:
			default:
				t.Error("the SA was not deleted on the gateway")
			}
		})
	}
}

func TestWrongSecrets(t *testing.T) {
	for want, cr := range map[string]Credentials{
		"pre-shared key does not match": {"other", "alice", "secret"},
		"AUTHENTICATION_FAILED":         {"group-key", "alice", "wrong"},
	} {
		_, _, err := connect(t, &gateway{psk: "group-key", user: "alice", password: "secret"}, cr)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("got %v, want %q", err, want)
		}
	}
}

func TestNoAnswer(t *testing.T) {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	_, err = Dial(ctx, Config{Host: "127.0.0.1", Port: c.LocalAddr().(*net.UDPAddr).AddrPort().Port()})
	if err == nil || !strings.Contains(err.Error(), ErrNoAnswer.Error()) {
		t.Fatalf("got %v", err)
	}
}
