package ike

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"math/big"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func ipv4(n int) []byte {
	p := make([]byte, n)
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:], uint16(n))
	copy(p[12:], []byte{198, 18, 0, 10, 198, 51, 100, 7})
	for i := 20; i < n; i++ {
		p[i] = byte(i)
	}
	return p
}

func allSuites() (out []suite) {
	for _, e := range encryptions {
		if e.t.id != encCBC {
			out = append(out, suite{enc: e.t, prf: 5})
			continue
		}
		for _, h := range hashes {
			out = append(out, suite{enc: e.t, prf: h.prf, integ: h.integ})
		}
	}
	return out
}

func TestESP(t *testing.T) {
	for _, s := range allSuites() {
		t.Run(s.String(), func(t *testing.T) { testESP(t, s) })
	}
}

func testESP(t *testing.T, s suite) {
	k := keys{prf: 5, d: newNonce()}
	x, y := []byte{0, 0, 1, 1}, []byte{0, 0, 1, 2}
	ca, err := newChild(k, s, nil, x, y, x, y, true)
	if err != nil {
		t.Fatal(err)
	}
	cb, err := newChild(k, s, nil, x, y, y, x, false)
	if err != nil {
		t.Fatal(err)
	}
	tx, rx := ca.out, cb.in
	for n := 20; n < 60; n++ { // every padding length
		p := ipv4(n)
		e, err := tx.seal(p)
		if err != nil {
			t.Fatal(err)
		}
		for _, i := range []int{5, 9, len(e) / 2, len(e) - 1} {
			bad := bytes.Clone(e)
			bad[i] ^= 1
			if _, err := rx.open(bad); err == nil {
				t.Fatal("accepted a damaged packet")
			}
		}
		again := bytes.Clone(e)
		got, err := rx.open(e)
		if err != nil || !bytes.Equal(got, p) {
			t.Fatalf("size %d: %x, %v", n, got, err)
		}
		if _, err := rx.open(again); err == nil {
			t.Fatal("accepted a replay")
		}
	}
	e, _ := tx.seal(ipv4(100))
	for i := range e {
		if _, err := rx.open(bytes.Clone(e[:i])); err == nil {
			t.Fatalf("accepted %d of %d bytes", i, len(e))
		}
	}
	if e, _ := tx.seal(ipv4(MTU)); len(e)+28 > 1492 {
		t.Errorf("a full packet takes %d bytes on the wire", len(e)+28)
	}
	tx.seq = 1<<32 - 1
	if _, err := tx.seal(ipv4(20)); err == nil {
		t.Error("the sequence number wrapped around")
	}
}

func startLink(t *testing.T, g *gateway, cfg LinkConfig, p ...Phase) *Link {
	t.Helper()
	g.psk, g.user, g.password = "group-key", "alice", "secret"
	s, _, err := connect(t, g, Credentials{g.psk, g.user, g.password}, p...)
	if err != nil {
		t.Fatal(err)
	}
	l, err := s.Start(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

func echo(t *testing.T, l *Link, n int) {
	t.Helper()
	p := ipv4(n)
	if err := l.WritePacket(p); err != nil {
		t.Fatal(err)
	}
	got, err := l.ReadPacket()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != n || !bytes.Equal(got[20:], p[20:]) || !bytes.Equal(got[12:16], p[16:20]) {
		t.Fatalf("echo of %d bytes came back as %x", n, got)
	}
}

func waitErr(t *testing.T, l *Link, want error, d time.Duration) {
	t.Helper()
	select {
	case <-l.Done():
		if !errors.Is(l.Err(), want) {
			t.Fatalf("got %v, want %v", l.Err(), want)
		}
	case <-time.After(d):
		t.Fatalf("link still up, want %v", want)
	}
}

func TestLinkTraffic(t *testing.T) {
	t.Parallel()
	g := &gateway{}
	l := startLink(t, g, LinkConfig{DPD: 300 * time.Millisecond})
	for _, n := range []int{20, 21, 576, MTU} {
		echo(t, l, n)
	}
	l.WritePacket(ipv4(MTU + 1)) // too big: dropped, not sent
	time.Sleep(time.Second)      // idle: dead peer detection keeps it up
	echo(t, l, 100)
	st := l.Stats()
	if st.TxPackets != 5 || st.RxPackets != 5 || st.Dropped < 5 {
		t.Errorf("stats %+v", st)
	}
	l.Close()
	waitErr(t, l, errClosed, time.Second)
	select {
	case <-g.deleted:
	default:
		t.Error("the SA was not deleted on the gateway")
	}
}

func TestLinkGatewayRequests(t *testing.T) {
	t.Parallel()
	t.Run("probe and delete", func(t *testing.T) {
		g := &gateway{askEx: exInformational, ask: [][]payload{nil, {{plDelete, []byte{protoIKE, 0, 0, 0}}}}}
		l := startLink(t, g, LinkConfig{})
		l.WritePacket(ipv4(40))
		waitErr(t, l, errEnded, 3*time.Second)
		if n := len(<-g.answers); n != 0 {
			t.Errorf("the answer to a probe has %d payloads", n)
		}
	})
	t.Run("extra tunnel is declined", func(t *testing.T) {
		g := &gateway{askEx: exCreateChild, ask: [][]payload{{
			{plSA, marshalProposal(0, 1, protoESP, []byte{9, 9, 9, 9}, suite{enc: encryptions[0].t}.proposal(protoESP))}, {plNonce, make([]byte, 32)}}}}
		l := startLink(t, g, LinkConfig{})
		echo(t, l, 40)
		select {
		case ps := <-g.answers:
			if ns := notifies(ps); len(ns) != 1 || ns[0].Type != nNoAdditionalSAs {
				t.Errorf("answer %v", ps)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("no answer")
		}
		echo(t, l, 40)
	})
}

func TestLinkDeadPeer(t *testing.T) {
	t.Parallel()
	g := &gateway{mute: make(chan struct{})}
	l := startLink(t, g, LinkConfig{DPD: 100 * time.Millisecond, retry: 250 * time.Millisecond})
	echo(t, l, 40)
	close(g.mute)
	waitErr(t, l, errDead, 5*time.Second)
}

// pair connects two Links directly, so each plays the gateway for the other.
func pair(t *testing.T, ca, cb LinkConfig, pa, pb algPair) (a, b *Link) {
	t.Helper()
	su := suite{enc: transform{tENCR, encCBC, 256}, prf: 5, integ: 12}
	var conns [2]*net.UDPConn
	var addrs [2]netip.AddrPort
	for i := range conns {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		conns[i], addrs[i] = c, c.LocalAddr().(*net.UDPAddr).AddrPort()
	}
	ni, nr, old := newNonce(), newNonce(), keys{prf: 5, d: newNonce()}
	mk := func(i int) *Link {
		sa, err := rekeyedSA(old, su, []byte("s"), ni, nr, []byte("initiatr"), []byte("respondr"), i == 0)
		if err != nil {
			t.Fatal(err)
		}
		spis := [][]byte{{1, 0, 0, 1}, {1, 0, 0, 2}}
		c, err := newChild(old, su, nil, ni, nr, spis[i], spis[1-i], i == 0)
		if err != nil {
			t.Fatal(err)
		}
		return newLink(conns[i], addrs[1-i], sa, c, anyTS, anyTS, []algPair{pa, pb}[i], []LinkConfig{ca, cb}[i])
	}
	a, b = mk(0), mk(1)
	a.start()
	b.start()
	t.Cleanup(func() { a.Close(); b.Close() })
	return a, b
}

// TestRekey renews keys again and again, started by either side, while
// packets flow both ways. No packet may be lost.
func TestRekey(t *testing.T) {
	t.Parallel()
	fast := 300 * time.Millisecond
	type side struct {
		LinkConfig
		p1, p2 Phase
	}
	gw := side{p1: Phase{Encryption: "aes128", Hash: "sha512", DH: "14"}, p2: Phase{Encryption: "aes128gcm", DH: "19"}}
	gwAsks := gw
	gwAsks.LinkConfig = LinkConfig{ChildLife: fast, IKELife: 2 * fast}
	noPFS := side{p2: Phase{DH: "none"}}
	for name, c := range map[string][2]side{
		"tunnel keys, by us":            {{LinkConfig: LinkConfig{ChildLife: fast}}, {}},
		"tunnel keys, by the gateway":   {{}, {LinkConfig: LinkConfig{ChildLife: fast}}},
		"IKE keys, by us":               {{LinkConfig: LinkConfig{IKELife: fast}}, {}},
		"IKE keys, by the gateway":      {{}, {LinkConfig: LinkConfig{IKELife: fast}}},
		"everything, by both":           {{LinkConfig: LinkConfig{ChildLife: fast, IKELife: 2 * fast}}, {LinkConfig: LinkConfig{ChildLife: 3 * fast, IKELife: 5 * fast}}},
		"other algorithms, by us":       {{LinkConfig: LinkConfig{ChildLife: fast, IKELife: 2 * fast}}, gw},
		"other algorithms, by the peer": {{}, gwAsks},
		"no PFS":                        {{LinkConfig: LinkConfig{ChildLife: fast}}, noPFS},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var renewed atomic.Int32
			for i := range c {
				c[i].retry = 20 * time.Millisecond
				c[i].Logf = func(f string, _ ...any) {
					if strings.Contains(f, "renewed") {
						renewed.Add(1)
					}
				}
			}
			var algs [2]algPair
			for i := range c {
				algs[i].p1, _ = c[i].p1.parse()
				algs[i].p2, _ = c[i].p2.parse()
			}
			a, b := pair(t, c[0].LinkConfig, c[1].LinkConfig, algs[0], algs[1])
			for end, i := time.Now().Add(2*time.Second), 0; time.Now().Before(end); i++ {
				from, to := a, b
				if i%2 == 1 {
					from, to = b, a
				}
				p := ipv4(20 + i%500)
				if err := from.WritePacket(p); err != nil {
					t.Fatal(err)
				}
				select {
				case got := <-to.in:
					if !bytes.Equal(got, p) {
						t.Fatal("packet damaged")
					}
				case <-time.After(time.Second):
					t.Fatalf("packet %d lost after %d renewals", i, renewed.Load())
				}
				time.Sleep(time.Millisecond)
			}
			if n := renewed.Load(); n < 4 {
				t.Errorf("only %d renewals", n)
			}
			a.mu.Lock()
			if n := len(a.rx); n > 3 {
				t.Errorf("%d inbound SAs left behind", n)
			}
			a.mu.Unlock()
			a.Close()
			waitErr(t, b, errEnded, time.Second)
		})
	}
}

func TestChooseSA(t *testing.T) {
	want, _ := Phase{Encryption: "aes256", Hash: "sha256", DH: "21"}.parse()
	ours := want.proposals(protoESP, true)
	cbc := transform{tENCR, encCBC, 256}
	gcm := marshalProposal(2, 1, protoESP, []byte{1, 1, 1, 1}, suite{enc: encryptions[0].t, dh: 21}.proposal(protoESP))
	g14 := marshalProposal(2, 2, protoESP, []byte{2, 2, 2, 2}, suite{enc: cbc, integ: 12, dh: 14}.proposal(protoESP))
	good := marshalProposal(0, 3, protoESP, []byte{3, 3, 3, 3}, suite{enc: cbc, integ: 12, dh: 21}.proposal(protoESP))
	if _, _, ok := chooseSA(append(bytes.Clone(gcm), g14...), protoESP, ours, 14); ok {
		t.Error("accepted algorithms that the profile excludes")
	}
	offer := append(append(bytes.Clone(gcm), g14...), good...)
	p, s, ok := chooseSA(offer, protoESP, ours, 21)
	if !ok || p.num != 3 || p.spi[0] != 3 || s.String() != "aes256 / sha256 / DH 21" {
		t.Errorf("chose %+v %s ok=%v", p, s, ok)
	}
	for i := range offer {
		chooseSA(offer[:i], protoESP, ours, 21) // must not panic
	}
	plain := marshalProposal(0, 1, protoESP, []byte{1, 1, 1, 1}, suite{enc: cbc, integ: 12}.proposal(protoESP))
	if _, _, ok := chooseSA(plain, protoESP, ours, 0); ok {
		t.Error("dropped PFS although the profile asks for it")
	}
	auto, _ := Phase{}.parse()
	if _, s, ok := chooseSA(plain, protoESP, auto.proposals(protoESP, true), 0); !ok || s.dh != 0 {
		t.Error("automatic must accept a gateway without PFS")
	}
}

// TestAlgorithms connects to gateways that accept a single combination.
func TestAlgorithms(t *testing.T) {
	for _, c := range []struct{ gw1, gw2, us1, us2 string }{
		{"aes256/sha256/21", "aes256/sha256/21", "", ""},
		{"aes128/sha384/14", "aes192/sha512/none", "", ""},
		{"aes256gcm/sha384/20", "aes256gcm", "", ""},
		{"chacha20poly1305/sha512/31", "chacha20poly1305", "", ""},
		{"aes192/sha512/18", "aes128gcm", "", ""},
		{"", "", "aes128gcm/sha256/19", "aes128/sha384/19"},
		{"aes256/sha1/5", "aes256/sha1", "aes256/sha1/5", "aes256/sha1/5"},
	} {
		t.Run(c.gw1+" "+c.gw2+" "+c.us1, func(t *testing.T) {
			t.Parallel()
			var p [4]Phase
			for i, s := range []string{c.gw1, c.gw2, c.us1, c.us2} {
				var err error
				if p[i], err = ParsePhase(s); err != nil {
					t.Fatal(err)
				}
			}
			l := startLink(t, &gateway{phase1: p[0], phase2: p[1]}, LinkConfig{}, p[2], p[3])
			echo(t, l, 20)
			echo(t, l, MTU)
			l.Close()
		})
	}
	t.Run("mismatch", func(t *testing.T) {
		weak, _ := ParsePhase("aes256/sha1/5")
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, err := Dial(ctx, (&gateway{phase1: weak}).start(t))
		var ne *NotifyError
		if !errors.As(err, &ne) || ne.Type != nNoProposal {
			t.Fatalf("weak algorithms were offered unasked, or wrong error: %v", err)
		}
	})
}

func TestDHGroups(t *testing.T) {
	for _, g := range allGroups {
		a, err := newDH(g)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := newDH(g)
		x, err := a.shared(b.payload().body)
		if err != nil {
			t.Fatal(err)
		}
		if y, _ := b.shared(a.payload().body); !bytes.Equal(x, y) {
			t.Errorf("group %d: secrets differ", g)
		}
		bad := make([]byte, len(a.pub)) // zero is never a valid public value
		if _, err := a.shared(append([]byte{0, byte(g), 0, 0}, bad...)); err == nil {
			t.Errorf("group %d: accepted a zero public value", g)
		}
	}
	for g, s := range modpPrimes {
		p, _ := new(big.Int).SetString(s, 16)
		if !p.ProbablyPrime(1) {
			t.Errorf("group %d is not prime", g)
		}
	}
}

func TestPhaseValidate(t *testing.T) {
	for s, ok := range map[string]bool{
		"": true, "auto/auto/auto": true, "aes256,aes128/sha256/14,21/86400": true,
		"3des": false, "aes256/md5": false, "aes256/sha256/1": false, "auto/auto/none": false, "auto/auto/21/10": false,
	} {
		p, err := ParsePhase(s)
		if err == nil {
			err = p.Validate(1)
		}
		if (err == nil) != ok {
			t.Errorf("%q: %v", s, err)
		}
	}
	if err := (Phase{DH: "none"}).Validate(2); err != nil {
		t.Error(err)
	}
}
