package ike

import (
	"encoding/binary"
	"errors"

	"golang.zx2c4.com/wireguard/replay"
)

const nextIPv4 = 4

// MTU is the largest inner packet; encapsulated with any supported algorithm
// it takes at most 1492 bytes, so it also fits a PPPoE line.
const MTU = 1400

var errESP = errors.New("esp: packet rejected")

// halfSA is one direction of a child SA: ESP in tunnel mode (RFC 4303). It is
// not safe for concurrent use.
type halfSA struct {
	spi    uint32
	c      *cryptor
	seq    uint32        // sending: last number used
	window replay.Filter // receiving
}

func (h *halfSA) seal(p []byte) ([]byte, error) {
	if h.seq == 1<<32-1 {
		return nil, errors.New("esp: sequence numbers used up")
	}
	h.seq++
	iv, icv, align := h.c.sizes()
	pad := (align - (len(p)+2)%align) % align
	plain := make([]byte, 0, len(p)+pad+2)
	plain = append(plain, p...)
	for i := 1; i <= pad; i++ {
		plain = append(plain, byte(i))
	}
	plain = append(plain, byte(pad), nextIPv4)
	out := make([]byte, 0, 8+iv+len(plain)+icv)
	out = binary.BigEndian.AppendUint32(out, h.spi)
	out = binary.BigEndian.AppendUint32(out, h.seq)
	return h.c.seal(out, plain), nil
}

// open decrypts b in place and returns the inner IPv4 packet, or nil for a
// dummy packet.
func (h *halfSA) open(b []byte) ([]byte, error) {
	if len(b) < 8 || binary.BigEndian.Uint32(b) != h.spi {
		return nil, errESP
	}
	seq := binary.BigEndian.Uint32(b[4:])
	pt, err := h.c.open(b, 8)
	if err != nil {
		return nil, errESP
	}
	// The window moves only after the packet has proved genuine.
	if seq == 0 || !h.window.ValidateCounter(uint64(seq), 1<<32) {
		return nil, errESP
	}
	if len(pt) < 2 || int(pt[len(pt)-2])+2 > len(pt) {
		return nil, errESP
	}
	next := pt[len(pt)-1]
	pt = pt[:len(pt)-2-int(pt[len(pt)-2])]
	if next == 59 { // dummy packet for traffic flow confidentiality
		return nil, nil
	}
	if next != nextIPv4 || len(pt) < 20 || pt[0]>>4 != 4 {
		return nil, errESP
	}
	// The gateway may add TFC padding behind the inner packet.
	if n := int(binary.BigEndian.Uint16(pt[2:])); n >= 20 && n <= len(pt) {
		return pt[:n], nil
	}
	return nil, errESP
}
