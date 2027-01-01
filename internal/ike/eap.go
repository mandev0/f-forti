package ike

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

const (
	eapRequest  = 1
	eapResponse = 2
	eapSuccess  = 3
	eapFailure  = 4

	eapIdentity     = 1
	eapNotification = 2
	eapNak          = 3
	eapMSCHAPv2     = 26
)

var eapNames = map[byte]string{
	4: "MD5-Challenge", 5: "OTP", 6: "GTC", 13: "TLS", 21: "TTLS", 25: "PEAP", eapMSCHAPv2: "MSCHAPv2",
}

// eapPeer answers the gateway's EAP requests with EAP-MSCHAPv2.
type eapPeer struct {
	user, password string
	event          func(string)

	expect    string // authenticator response that proves the server knows the password
	pendMSK   []byte
	msk       []byte // set once the server has proved itself
	done      bool
	lastOffer byte
}

func eapPacket(id, typ byte, data []byte) []byte {
	b := binary.BigEndian.AppendUint16([]byte{eapResponse, id}, uint16(5+len(data)))
	return append(append(b, typ), data...)
}

// handle returns the reply to send, or nil once EAP succeeded.
func (e *eapPeer) handle(b []byte) ([]byte, error) {
	if len(b) < 4 {
		return nil, errShort
	}
	n := int(binary.BigEndian.Uint16(b[2:]))
	if n < 4 || n > len(b) {
		return nil, errShort
	}
	code, id := b[0], b[1]
	b = b[:n]
	switch code {
	case eapSuccess:
		if e.msk == nil {
			return nil, errors.New("eap: the gateway reported success without proving that it knows the password")
		}
		e.done = true
		return nil, nil
	case eapFailure:
		if e.lastOffer != 0 {
			return nil, fmt.Errorf("eap: sign-in refused; the gateway asked for method %s, which is not supported", eapName(e.lastOffer))
		}
		return nil, ErrSignIn
	case eapRequest:
	default:
		return nil, fmt.Errorf("eap: unexpected code %d", code)
	}
	if n < 5 {
		return nil, errShort
	}
	switch typ, data := b[4], b[5:]; typ {
	case eapIdentity:
		e.event("EAP: the gateway asked for the username")
		return eapPacket(id, eapIdentity, []byte(e.user)), nil
	case eapNotification:
		e.event(fmt.Sprintf("EAP: message from the gateway: %q", data))
		return eapPacket(id, eapNotification, nil), nil
	case eapMSCHAPv2:
		return e.mschap(id, data)
	default:
		e.event("EAP: the gateway offered " + eapName(typ) + "; asking for MSCHAPv2 instead")
		e.lastOffer = typ
		return eapPacket(id, eapNak, []byte{eapMSCHAPv2}), nil
	}
}

func eapName(t byte) string {
	if s := eapNames[t]; s != "" {
		return s
	}
	return fmt.Sprintf("type %d", t)
}

func (e *eapPeer) mschap(id byte, d []byte) ([]byte, error) {
	if len(d) < 4 {
		return nil, errShort
	}
	op, msID := d[0], d[1]
	switch op {
	case 1: // challenge
		if e.expect != "" {
			return nil, errors.New("eap: the gateway sent a second MSCHAPv2 challenge (perhaps for a verification code), which is not supported yet")
		}
		if len(d) < 21 || d[4] != 16 {
			return nil, errors.New("eap: malformed MSCHAPv2 challenge")
		}
		e.lastOffer = 0
		auth, peer := d[5:21], make([]byte, 16)
		rand.Read(peer)
		nt := ntResponse(auth, peer, e.user, e.password)
		e.expect = authenticatorResponse(auth, peer, nt, e.user, e.password)
		e.pendMSK = mschapMSK(e.password, nt)

		// OpCode, ID, length, value size, then peer challenge, 8 reserved
		// bytes, NT response, flags and the name.
		out := binary.BigEndian.AppendUint16([]byte{2, msID}, uint16(54+len(e.user)))
		out = append(out, 49)
		out = append(append(out, peer...), make([]byte, 8)...)
		out = append(append(out, nt...), 0)
		e.event("EAP-MSCHAPv2: password proof sent; if a push arrives on your phone, approve it now")
		return eapPacket(id, eapMSCHAPv2, append(out, e.user...)), nil
	case 3: // success
		msg := string(d[4:])
		if e.expect == "" || len(msg) < len(e.expect) ||
			subtle.ConstantTimeCompare([]byte(strings.ToUpper(msg[:len(e.expect)])), []byte(e.expect)) != 1 {
			return nil, errors.New("eap: the gateway could not prove that it knows the password")
		}
		e.msk = e.pendMSK
		e.event("EAP-MSCHAPv2: accepted")
		return eapPacket(id, eapMSCHAPv2, []byte{3}), nil
	case 4: // failure
		e.event(fmt.Sprintf("EAP-MSCHAPv2: refused: %q", d[4:]))
		return eapPacket(id, eapMSCHAPv2, []byte{4}), nil
	}
	return nil, fmt.Errorf("eap: unknown MSCHAPv2 opcode %d", op)
}
