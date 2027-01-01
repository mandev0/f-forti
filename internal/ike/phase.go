package ike

import (
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Phase selects the algorithms of phase 1 (the IKE SA) or phase 2 (the
// tunnel). Every field may be empty, which offers all strong algorithms and
// leaves the choice to the gateway, or a comma-separated list.
type Phase struct {
	Encryption string `json:"encryption,omitempty"` // aes256, aes256gcm, ...
	Hash       string `json:"hash,omitempty"`       // sha256, ...
	// DH lists group numbers. In phase 2 they apply to key renewal (PFS) and
	// "none" turns PFS off.
	DH   string `json:"dh,omitempty"`
	Life int    `json:"life,omitempty"` // seconds; 0 = default
}

// transform is one algorithm of a proposal. keyLen is in bits, 0 if absent.
type transform struct {
	typ    byte
	id     uint16
	keyLen uint16
}

// Transform types.
const (
	tENCR  = 1
	tPRF   = 2
	tINTEG = 3
	tDH    = 4
	tESN   = 5
)

const (
	encCBC    = 12
	encGCM    = 20
	encChaCha = 28
)

type namedEnc struct {
	name string
	t    transform
}

// In order of preference; all are offered automatically.
var encryptions = []namedEnc{
	{"aes256gcm", transform{tENCR, encGCM, 256}},
	{"aes128gcm", transform{tENCR, encGCM, 128}},
	{"chacha20poly1305", transform{tENCR, encChaCha, 0}},
	{"aes256", transform{tENCR, encCBC, 256}},
	{"aes192", transform{tENCR, encCBC, 192}},
	{"aes128", transform{tENCR, encCBC, 128}},
}

type namedHash struct {
	name       string
	prf, integ uint16
	weak       bool // only on request
}

var hashes = []namedHash{
	{"sha256", 5, 12, false},
	{"sha384", 6, 13, false},
	{"sha512", 7, 14, false},
	{"sha1", 2, 2, true},
}

// Group 5 is weak and only used on request.
var (
	autoGroups = []uint16{21, 20, 19, 31, 14, 15, 16, 17, 18}
	allGroups  = append(slices.Clone(autoGroups), 5)
)

func splitNames(s string) []string {
	return strings.FieldsFunc(strings.ToLower(s), func(r rune) bool { return r == ',' || r == ' ' })
}

type algorithms struct {
	encs   []transform
	hashes []namedHash
	groups []uint16
	noPFS  bool // key renewal without DH is acceptable
}

func (p Phase) parse() (a algorithms, err error) {
	for _, n := range splitNames(p.Encryption) {
		i := slices.IndexFunc(encryptions, func(e namedEnc) bool { return e.name == n })
		if i < 0 {
			return a, fmt.Errorf("unknown encryption %q", n)
		}
		a.encs = append(a.encs, encryptions[i].t)
	}
	if a.encs == nil {
		for _, e := range encryptions {
			a.encs = append(a.encs, e.t)
		}
	}
	for _, n := range splitNames(p.Hash) {
		i := slices.IndexFunc(hashes, func(h namedHash) bool { return h.name == n })
		if i < 0 {
			return a, fmt.Errorf("unknown hash %q", n)
		}
		a.hashes = append(a.hashes, hashes[i])
	}
	if a.hashes == nil {
		for _, h := range hashes {
			if !h.weak {
				a.hashes = append(a.hashes, h)
			}
		}
	}
	for _, n := range splitNames(p.DH) {
		if n == "none" {
			a.noPFS = true
			continue
		}
		g, err := strconv.ParseUint(n, 10, 16)
		if err != nil || !slices.Contains(allGroups, uint16(g)) {
			return a, fmt.Errorf("unsupported DH group %q", n)
		}
		a.groups = append(a.groups, uint16(g))
	}
	if a.groups == nil && !a.noPFS {
		a.groups, a.noPFS = autoGroups, true
	}
	return a, nil
}

// Validate checks the values. phase is 1 or 2.
func (p Phase) Validate(phase int) error {
	if len(p.Encryption)+len(p.Hash)+len(p.DH) > 256 {
		return errors.New("algorithm list too long")
	}
	a, err := p.parse()
	if err != nil {
		return fmt.Errorf("phase %d: %w", phase, err)
	}
	if phase == 1 && len(a.groups) == 0 {
		return errors.New("phase 1 needs a DH group")
	}
	if p.Life != 0 && (p.Life < 300 || p.Life > 7*86400) {
		return fmt.Errorf("phase %d: key life must be between 300 and 604800 seconds", phase)
	}
	return nil
}

// Lifetime returns Life as a duration, 0 for the default.
func (p Phase) Lifetime() time.Duration { return time.Duration(p.Life) * time.Second }

// ParsePhase reads "ENCRYPTION/HASH/DH[/SECONDS]" for command lines. Each part
// may be a list, or "auto" or empty.
func ParsePhase(s string) (Phase, error) {
	var p Phase
	if s == "" {
		return p, nil
	}
	parts := strings.Split(s, "/")
	if len(parts) > 4 {
		return p, fmt.Errorf("bad phase %q, want ENCRYPTION/HASH/DH/SECONDS", s)
	}
	for i, v := range parts {
		if v == "auto" || v == "" {
			continue
		}
		switch i {
		case 0:
			p.Encryption = v
		case 1:
			p.Hash = v
		case 2:
			p.DH = v
		case 3:
			n, err := strconv.Atoi(v)
			if err != nil {
				return p, fmt.Errorf("bad key life %q", v)
			}
			p.Life = n
		}
	}
	return p, nil
}

// proposal lists the acceptable transforms, several per type.
type proposal []transform

func (a algorithms) proposals(proto byte, withDH bool) []proposal {
	mk := func(aead bool, groups []uint16) proposal {
		var p proposal
		for _, e := range a.encs {
			if (e.id != encCBC) == aead {
				p = append(p, e)
			}
		}
		if p == nil {
			return nil
		}
		for _, h := range a.hashes {
			if proto == protoIKE {
				p = append(p, transform{tPRF, h.prf, 0})
			}
		}
		for _, h := range a.hashes {
			if !aead {
				p = append(p, transform{tINTEG, h.integ, 0})
			}
		}
		for _, g := range groups {
			p = append(p, transform{tDH, g, 0})
		}
		if proto == protoESP {
			p = append(p, transform{tESN, 0, 0})
		}
		return p
	}
	var out []proposal
	add := func(groups []uint16) {
		for _, aead := range []bool{true, false} {
			if p := mk(aead, groups); p != nil {
				out = append(out, p)
			}
		}
	}
	if withDH && len(a.groups) > 0 {
		add(a.groups)
	}
	if !withDH || proto == protoESP && a.noPFS {
		add(nil)
	}
	return out
}

func marshalProposal(more, num, proto byte, spi []byte, ts []transform) []byte {
	var tb []byte
	for i, t := range ts {
		last := byte(3)
		if i == len(ts)-1 {
			last = 0
		}
		n := uint16(8)
		if t.keyLen != 0 {
			n = 12
		}
		tb = append(tb, last, 0)
		tb = binary.BigEndian.AppendUint16(tb, n)
		tb = append(tb, t.typ, 0)
		tb = binary.BigEndian.AppendUint16(tb, t.id)
		if t.keyLen != 0 {
			tb = append(tb, 0x80, 14)
			tb = binary.BigEndian.AppendUint16(tb, t.keyLen)
		}
	}
	out := binary.BigEndian.AppendUint16([]byte{more, 0}, uint16(8+len(spi)+len(tb)))
	out = append(out, num, proto, byte(len(spi)), byte(len(ts)))
	return append(append(out, spi...), tb...)
}

func marshalSA(proto byte, spi []byte, ps []proposal) []byte {
	var out []byte
	for i, p := range ps {
		more := byte(2)
		if i == len(ps)-1 {
			more = 0
		}
		out = append(out, marshalProposal(more, byte(i+1), proto, spi, p)...)
	}
	return out
}

type parsedProposal struct {
	num, proto byte
	spi        []byte
	ts         []transform
}

// parseSA decodes the proposals of an SA payload. "None" transforms are
// dropped: they mean the same as leaving the type out.
func parseSA(b []byte) ([]parsedProposal, error) {
	var out []parsedProposal
	for len(b) > 0 {
		if len(b) < 8 {
			return nil, errShort
		}
		n, spiLen, count := int(binary.BigEndian.Uint16(b[2:])), int(b[6]), int(b[7])
		if n < 8+spiLen || n > len(b) {
			return nil, errShort
		}
		p := parsedProposal{num: b[4], proto: b[5], spi: b[8 : 8+spiLen]}
		t := b[8+spiLen : n]
		for range count {
			if len(t) < 8 {
				return nil, errShort
			}
			tl := int(binary.BigEndian.Uint16(t[2:]))
			if tl < 8 || tl > len(t) {
				return nil, errShort
			}
			x := transform{typ: t[4], id: binary.BigEndian.Uint16(t[6:])}
			if tl >= 12 && t[8] == 0x80 && t[9] == 14 {
				x.keyLen = binary.BigEndian.Uint16(t[10:])
			}
			if x.id != 0 || x.typ != tDH && x.typ != tINTEG {
				p.ts = append(p.ts, x)
			}
			t = t[tl:]
		}
		if len(t) != 0 {
			return nil, errShort
		}
		out = append(out, p)
		b = b[n:]
	}
	if out == nil {
		return nil, errShort
	}
	return out, nil
}

// suite is a negotiated set of algorithms.
type suite struct {
	enc            transform
	prf, integ, dh uint16
}

func (s *suite) set(t transform) {
	switch t.typ {
	case tENCR:
		s.enc = t
	case tPRF:
		s.prf = t.id
	case tINTEG:
		s.integ = t.id
	case tDH:
		s.dh = t.id
	}
}

func (s suite) proposal(proto byte) proposal {
	p := proposal{s.enc}
	if s.prf != 0 {
		p = append(p, transform{tPRF, s.prf, 0})
	}
	if s.integ != 0 {
		p = append(p, transform{tINTEG, s.integ, 0})
	}
	if s.dh != 0 {
		p = append(p, transform{tDH, s.dh, 0})
	}
	if proto == protoESP {
		p = append(p, transform{tESN, 0, 0})
	}
	return p
}

func (s suite) String() string {
	out := "?"
	for _, e := range encryptions {
		if e.t == s.enc {
			out = e.name
		}
	}
	for _, h := range hashes {
		if s.integ != 0 && h.integ == s.integ || s.integ == 0 && h.prf == s.prf {
			out += " / " + h.name
		}
	}
	if s.dh != 0 {
		out += fmt.Sprintf(" / DH %d", s.dh)
	}
	return out
}

func types(ts []transform) map[byte]int {
	m := map[byte]int{}
	for _, t := range ts {
		m[t.typ]++
	}
	return m
}

// checkSA reads the gateway's answer to an offer: one of our proposals with
// exactly one of its transforms per type.
func checkSA(b []byte, proto byte, offered []proposal) (spi []byte, s suite, err error) {
	ps, err := parseSA(b)
	if err != nil {
		return nil, s, err
	}
	p := ps[0]
	if len(ps) != 1 || p.proto != proto || p.num < 1 || int(p.num) > len(offered) {
		return nil, s, errors.New("ike: the gateway chose a proposal that was not offered")
	}
	want := offered[p.num-1]
	got, need := types(p.ts), types(want)
	for typ := range need {
		if got[typ] != 1 {
			return nil, s, fmt.Errorf("ike: the gateway chose %d transforms of type %d", got[typ], typ)
		}
	}
	for _, t := range p.ts {
		if !slices.Contains(want, t) {
			return nil, s, fmt.Errorf("ike: the gateway chose a transform that was not offered: %+v", t)
		}
		s.set(t)
	}
	return p.spi, s, nil
}

// chooseSA answers an offer by the gateway: the first of its proposals that
// one of ours matches. ke is the group of its KE payload, preferred if
// acceptable because it saves a round trip.
func chooseSA(b []byte, proto byte, ours []proposal, ke uint16) (p parsedProposal, s suite, ok bool) {
	theirs, err := parseSA(b)
	if err != nil {
		return p, s, false
	}
	for _, p := range theirs {
		if p.proto != proto {
			continue
		}
		have := types(p.ts)
	next:
		for _, q := range ours {
			if len(have) != len(types(q)) {
				continue
			}
			s = suite{}
			picked := map[byte]bool{}
			if dh := (transform{tDH, ke, 0}); slices.Contains(q, dh) && slices.Contains(p.ts, dh) {
				s.set(dh)
				picked[tDH] = true
			}
			for _, t := range q {
				if !picked[t.typ] && slices.Contains(p.ts, t) {
					s.set(t)
					picked[t.typ] = true
				}
			}
			for typ := range have {
				if !picked[typ] {
					continue next
				}
			}
			return p, s, true
		}
	}
	return p, suite{}, false
}
