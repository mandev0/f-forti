package ike

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"slices"
	"time"
)

// ikeSA is an established IKE SA, in either role.
type ikeSA struct {
	spiI, spiR [8]byte
	initiator  bool // we started it (the gateway did if it rekeyed the SA)
	k          keys
	sendID     uint32 // next request of ours
	recvID     uint32 // next request expected from the gateway
	lastResp   []byte
}

func (a *ikeSA) seal(ex byte, response bool, id uint32, ps []payload) []byte {
	h := header{spiI: a.spiI, spiR: a.spiR, exchange: ex, msgID: id}
	c := a.k.r
	if a.initiator {
		h.flags = flagInitiator
		c = a.k.i
	}
	if response {
		h.flags |= flagResponse
	}
	return seal(h, ps, c)
}

func (a *ikeSA) open(b []byte) (first byte, plain []byte, total int, err error) {
	c := a.k.i
	if a.initiator {
		c = a.k.r
	}
	first, plain, _, total, err = open(b, c)
	return first, plain, total, err
}

func deleteIKE() payload { return payload{plDelete, []byte{protoIKE, 0, 0, 0}} }

func deleteESP(spi uint32) payload {
	return payload{plDelete, binary.BigEndian.AppendUint32([]byte{protoESP, 4, 0, 1}, spi)}
}

func newSPI() []byte {
	b := make([]byte, 4)
	rand.Read(b)
	b[0] |= 1 // SPIs 0-255 are reserved
	return b
}

func newNonce() []byte {
	b := make([]byte, 32)
	rand.Read(b)
	return b
}

// newChild derives the keys of a child SA (RFC 7296 section 2.17). The keys
// of the exchange initiator's direction come first.
func newChild(k keys, s suite, shared, ni, nr, inSPI, outSPI []byte, initiator bool) (c child, err error) {
	if len(outSPI) != 4 {
		return c, errors.New("ike: bad ESP SPI from the gateway")
	}
	enc, integ := s.keyLens()
	n := enc + integ
	km := prfPlus(k.prf, k.d, bytes.Join([][]byte{shared, ni, nr}, nil), 2*n)
	send, recv := km[:n:n], km[n:]
	if !initiator {
		send, recv = recv, send
	}
	half := func(spi, key []byte) *halfSA {
		var cr *cryptor
		if err == nil {
			cr, err = newCryptor(s, key[:enc:enc], key[enc:])
		}
		return &halfSA{spi: binary.BigEndian.Uint32(spi), c: cr}
	}
	c.out, c.in = half(outSPI, send), half(inSPI, recv)
	return c, err
}

// rekeyedSA derives a new IKE SA from an old one (RFC 7296 section 2.18).
func rekeyedSA(old keys, s suite, shared, ni, nr, spiI, spiR []byte, initiator bool) (*ikeSA, error) {
	if len(spiI) != 8 || len(spiR) != 8 {
		return nil, errors.New("ike: bad IKE SPI from the gateway")
	}
	a := &ikeSA{spiI: [8]byte(spiI), spiR: [8]byte(spiR), initiator: initiator}
	var err error
	a.k, err = expandKeys(s, prf(old.prf, old.d, shared, ni, nr), ni, nr, a.spiI, a.spiR)
	return a, err
}

// wantedGroup returns the DH group that an INVALID_KE_PAYLOAD answer asks
// for, if it is one of ours and not the one just tried.
func wantedGroup(ns []Notify, tried uint16, groups []uint16) (uint16, bool) {
	for _, n := range ns {
		if n.Type == nInvalidKE && len(n.Data) == 2 {
			g := binary.BigEndian.Uint16(n.Data)
			return g, g != tried && slices.Contains(groups, g)
		}
	}
	return 0, false
}

// rekeyGroup picks the group to try first: the last one that worked.
func rekeyGroup(groups []uint16, last uint16) uint16 {
	if len(groups) == 0 {
		return 0
	}
	if slices.Contains(groups, last) {
		return last
	}
	return groups[0]
}

// rekeyChildLocked replaces the ESP keys.
func (l *Link) rekeyChildLocked() { l.rekeyChildWithLocked(rekeyGroup(l.alg.p2.groups, l.group), true) }

// rekeyChildWithLocked uses the given DH group, 0 for none. The gateway may
// name another group once.
func (l *Link) rekeyChildWithLocked(group uint16, retry bool) {
	var key *dhKey
	if group != 0 {
		var err error
		if key, err = newDH(group); err != nil {
			return
		}
	}
	offer := l.alg.p2.proposals(protoESP, group != 0)
	sa, spi, ni := l.sa, newSPI(), newNonce()
	rekey := []byte{protoESP, 4, nRekeySA >> 8, nRekeySA & 0xff}
	l.rekeying = true
	ps := []payload{
		{plNotify, binary.BigEndian.AppendUint32(rekey, l.cur.in.spi)},
		{plSA, marshalSA(protoESP, spi, offer)},
		{plNonce, ni},
	}
	if key != nil {
		ps = append(ps, key.payload())
	}
	ps = append(ps, payload{plTSi, l.tsI}, payload{plTSr, l.tsR})
	l.requestLocked(sa, exCreateChild, ps, func(ps []payload) {
		l.rekeying = false
		if g, ok := wantedGroup(notifies(ps), group, l.alg.p2.groups); ok && retry {
			l.rekeyChildWithLocked(g, false)
			return
		}
		var su suite
		c, err := func() (c child, err error) {
			if err := refusal(notifies(ps), "key renewal"); err != nil {
				return c, err
			}
			var peerSPI, shared []byte
			if peerSPI, su, err = checkSA(find(ps, plSA), protoESP, offer); err != nil {
				return c, err
			}
			if su.dh != 0 {
				if su.dh != group {
					return c, errKE
				}
				if shared, err = key.shared(find(ps, plKE)); err != nil {
					return c, err
				}
			}
			return newChild(sa.k, su, shared, ni, find(ps, plNonce), spi, peerSPI, true)
		}()
		if err != nil {
			l.cfg.Logf("ike: tunnel key renewal failed, trying again later: %v", err)
			l.childAt = time.Now().Add(rekeyRetry)
			return
		}
		old := l.cur.in.spi
		l.rx[c.in.spi] = c.in
		l.useLocked(c)
		l.cfg.Logf("ike: tunnel keys renewed (%s)", su)
		l.requestLocked(sa, exInformational, []payload{deleteESP(old)}, func([]payload) { delete(l.rx, old) })
	})
}

// rekeyIKELocked replaces the IKE SA; the child SA moves to the new one.
func (l *Link) rekeyIKELocked() { l.rekeyIKEWithLocked(rekeyGroup(l.alg.p1.groups, l.group), true) }

func (l *Link) rekeyIKEWithLocked(group uint16, retry bool) {
	key, err := newDH(group)
	if err != nil {
		return
	}
	offer := l.alg.p1.proposals(protoIKE, true)
	sa, ni, spi := l.sa, newNonce(), make([]byte, 8)
	rand.Read(spi)
	l.rekeying = true
	l.requestLocked(sa, exCreateChild, []payload{
		{plSA, marshalSA(protoIKE, spi, offer)},
		{plNonce, ni},
		key.payload(),
	}, func(ps []payload) {
		l.rekeying = false
		if g, ok := wantedGroup(notifies(ps), group, l.alg.p1.groups); ok && retry {
			l.rekeyIKEWithLocked(g, false)
			return
		}
		var su suite
		n, err := func() (*ikeSA, error) {
			if err := refusal(notifies(ps), "IKE key renewal"); err != nil {
				return nil, err
			}
			var peerSPI []byte
			if peerSPI, su, err = checkSA(find(ps, plSA), protoIKE, offer); err != nil {
				return nil, err
			}
			if su.dh != group {
				return nil, errKE
			}
			shared, err := key.shared(find(ps, plKE))
			if err != nil {
				return nil, err
			}
			return rekeyedSA(sa.k, su, shared, ni, find(ps, plNonce), spi, peerSPI, true)
		}()
		if err != nil {
			l.cfg.Logf("ike: IKE key renewal failed, trying again later: %v", err)
			l.ikeAt = time.Now().Add(rekeyRetry)
			return
		}
		l.old, l.sa, l.group = sa, n, group
		l.ikeAt = renewAt(l.cfg.IKELife)
		l.cfg.Logf("ike: IKE keys renewed (%s)", su)
		l.requestLocked(sa, exInformational, []payload{deleteIKE()}, func([]payload) { l.old = nil })
	})
}

// createChildLocked answers a rekey request from the gateway.
func (l *Link) createChildLocked(sa *ikeSA, ps []payload) []payload {
	refuse := func(n uint16, data ...byte) []payload {
		l.cfg.Logf("ike: refused a key renewal by the gateway: %s", Notify{Type: n})
		return []payload{marshalNotify(n, data)}
	}
	if sa != l.sa || l.rekeying || l.next != nil || l.closing {
		return refuse(nTemporaryFailure)
	}
	offer, ni := find(ps, plSA), find(ps, plNonce)
	if len(offer) < 8 || len(ni) < 16 {
		return refuse(nInvalidSyntax)
	}
	nr, ke := newNonce(), find(ps, plKE)
	// exchange runs the DH step for the chosen group.
	exchange := func(group uint16) (key *dhKey, shared []byte, no []payload) {
		if keGroup(ke) != group {
			return nil, nil, refuse(nInvalidKE, byte(group>>8), byte(group))
		}
		key, err := newDH(group)
		if err != nil {
			return nil, nil, refuse(nTemporaryFailure)
		}
		if shared, err = key.shared(ke); err != nil {
			return nil, nil, refuse(nInvalidSyntax)
		}
		return key, shared, nil
	}

	if offer[5] == protoIKE {
		p, su, ok := chooseSA(offer, protoIKE, l.alg.p1.proposals(protoIKE, true), keGroup(ke))
		if !ok {
			return refuse(nNoProposal)
		}
		key, shared, no := exchange(su.dh)
		if no != nil {
			return no
		}
		spi := make([]byte, 8)
		rand.Read(spi)
		n, err := rekeyedSA(sa.k, su, shared, ni, nr, p.spi, spi, false)
		if err != nil {
			return refuse(nInvalidSyntax)
		}
		l.old, l.sa, l.group = sa, n, su.dh
		l.ikeAt = renewAt(l.cfg.IKELife)
		l.cfg.Logf("ike: IKE keys renewed by the gateway (%s)", su)
		return []payload{{plSA, marshalProposal(0, p.num, protoIKE, spi, su.proposal(protoIKE))}, {plNonce, nr}, key.payload()}
	}

	old, ok := rekeyTarget(ps)
	if !ok {
		return refuse(nNoAdditionalSAs) // one child SA is all we want
	}
	if old != l.cur.out.spi {
		return refuse(nChildNotFound)
	}
	ours := l.alg.p2.proposals(protoESP, true)
	p, su, ok := chooseSA(offer, protoESP, ours, keGroup(ke))
	if !ok {
		return refuse(nNoProposal)
	}
	var key *dhKey
	var shared []byte
	if su.dh != 0 {
		var no []payload
		if key, shared, no = exchange(su.dh); no != nil {
			return no
		}
	}
	spi := newSPI()
	c, err := newChild(sa.k, su, shared, ni, nr, spi, p.spi, false)
	if err != nil {
		return refuse(nInvalidSyntax)
	}
	l.rx[c.in.spi] = c.in
	l.next = &c
	l.cfg.Logf("ike: tunnel keys renewed by the gateway (%s)", su)
	out := []payload{{plSA, marshalProposal(0, p.num, protoESP, spi, su.proposal(protoESP))}, {plNonce, nr}}
	if key != nil {
		out = append(out, key.payload())
	}
	return append(out, payload{plTSi, find(ps, plTSi)}, payload{plTSr, find(ps, plTSr)})
}

// rekeyTarget returns the SPI named by a REKEY_SA notification.
func rekeyTarget(ps []payload) (uint32, bool) {
	for _, p := range ps {
		if p.typ == plNotify && len(p.body) >= 8 && p.body[0] == protoESP && p.body[1] == 4 &&
			binary.BigEndian.Uint16(p.body[2:]) == nRekeySA {
			return binary.BigEndian.Uint32(p.body[4:]), true
		}
	}
	return 0, false
}
