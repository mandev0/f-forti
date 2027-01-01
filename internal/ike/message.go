package ike

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// Exchange types.
const (
	exInit          = 34
	exAuth          = 35
	exCreateChild   = 36
	exInformational = 37
)

// Header flags.
const (
	flagInitiator = 0x08
	flagResponse  = 0x20
)

// Payload types.
const (
	plSA     = 33
	plKE     = 34
	plIDi    = 35
	plIDr    = 36
	plAuth   = 39
	plNonce  = 40
	plNotify = 41
	plDelete = 42
	plVendor = 43
	plTSi    = 44
	plTSr    = 45
	plSK     = 46
	plCP     = 47
	plEAP    = 48
	plSKF    = 53
)

// Security protocol IDs.
const (
	protoIKE = 1
	protoESP = 3
)

const headerLen = 28

var errShort = errors.New("ike: truncated message")

type header struct {
	spiI, spiR [8]byte
	next       byte
	exchange   byte
	flags      byte
	msgID      uint32
}

func (h header) marshal(total int) []byte {
	b := make([]byte, headerLen, total)
	copy(b, h.spiI[:])
	copy(b[8:], h.spiR[:])
	b[16], b[17], b[18], b[19] = h.next, 0x20, h.exchange, h.flags
	binary.BigEndian.PutUint32(b[20:], h.msgID)
	binary.BigEndian.PutUint32(b[24:], uint32(total))
	return b
}

func parseHeader(b []byte) (h header, err error) {
	if len(b) < headerLen {
		return h, errShort
	}
	copy(h.spiI[:], b)
	copy(h.spiR[:], b[8:])
	h.next, h.exchange, h.flags = b[16], b[18], b[19]
	if b[17]>>4 != 2 {
		return h, fmt.Errorf("ike: peer speaks IKE version %d", b[17]>>4)
	}
	h.msgID = binary.BigEndian.Uint32(b[20:])
	if binary.BigEndian.Uint32(b[24:]) != uint32(len(b)) {
		return h, errors.New("ike: length field does not match the datagram")
	}
	return h, nil
}

type payload struct {
	typ  byte
	body []byte
}

// marshalPayloads encodes a payload chain and returns the first payload type.
func marshalPayloads(ps []payload) (first byte, out []byte) {
	for i, p := range ps {
		var next byte
		if i+1 < len(ps) {
			next = ps[i+1].typ
		}
		out = append(out, next, 0)
		out = binary.BigEndian.AppendUint16(out, uint16(len(p.body)+4))
		out = append(out, p.body...)
	}
	if len(ps) > 0 {
		first = ps[0].typ
	}
	return first, out
}

// parsePayloads decodes a chain. An unknown payload with the critical bit set
// is an error, as RFC 7296 section 2.5 requires.
func parsePayloads(first byte, b []byte) ([]payload, error) {
	var ps []payload
	for t := first; t != 0; {
		if len(b) < 4 {
			return nil, errShort
		}
		n := int(binary.BigEndian.Uint16(b[2:]))
		if n < 4 || n > len(b) {
			return nil, errShort
		}
		if b[1]&0x80 != 0 && (t < plSA || t > plEAP) && t != plSKF {
			return nil, fmt.Errorf("ike: unsupported critical payload %d", t)
		}
		ps = append(ps, payload{t, b[4:n]})
		t, b = b[0], b[n:]
	}
	return ps, nil
}

func find(ps []payload, typ byte) []byte {
	for _, p := range ps {
		if p.typ == typ {
			return p.body
		}
	}
	return nil
}

// Notify message types used here.
const (
	nInvalidSyntax    = 7
	nNoProposal       = 14
	nInvalidKE        = 17
	nAuthFailed       = 24
	nNoAdditionalSAs  = 35
	nTemporaryFailure = 43
	nChildNotFound    = 44
	nRekeySA          = 16393
	nNATSource        = 16388
	nNATDest          = 16389
	nCookie           = 16390
	nFragmentation    = 16430
	firstStatusValue  = 16384
)

var notifyNames = map[uint16]string{
	1: "UNSUPPORTED_CRITICAL_PAYLOAD", 4: "INVALID_IKE_SPI", 5: "INVALID_MAJOR_VERSION",
	nInvalidSyntax: "INVALID_SYNTAX", 9: "INVALID_MESSAGE_ID", 11: "INVALID_SPI",
	nNoProposal: "NO_PROPOSAL_CHOSEN", nInvalidKE: "INVALID_KE_PAYLOAD", nAuthFailed: "AUTHENTICATION_FAILED",
	34: "SINGLE_PAIR_REQUIRED", nNoAdditionalSAs: "NO_ADDITIONAL_SAS", 36: "INTERNAL_ADDRESS_FAILURE",
	37: "FAILED_CP_REQUIRED", 38: "TS_UNACCEPTABLE", 39: "INVALID_SELECTORS",
	nTemporaryFailure: "TEMPORARY_FAILURE", nChildNotFound: "CHILD_SA_NOT_FOUND",
	16384: "INITIAL_CONTACT", 16385: "SET_WINDOW_SIZE", 16386: "ADDITIONAL_TS_POSSIBLE",
	nNATSource: "NAT_DETECTION_SOURCE_IP", nNATDest: "NAT_DETECTION_DESTINATION_IP",
	nCookie: "COOKIE", 16394: "ESP_TFC_PADDING_NOT_SUPPORTED", 16395: "NON_FIRST_FRAGMENTS_ALSO",
	16396: "MOBIKE_SUPPORTED", 16403: "AUTH_LIFETIME", 16404: "MULTIPLE_AUTH_SUPPORTED",
	16406: "REDIRECT_SUPPORTED", 16417: "EAP_ONLY_AUTHENTICATION",
	16418: "CHILDLESS_IKEV2_SUPPORTED", nFragmentation: "IKEV2_FRAGMENTATION_SUPPORTED",
	16431: "SIGNATURE_HASH_ALGORITHMS",
}

// Notify is a notification sent by the gateway.
type Notify struct {
	Type uint16
	Data []byte
}

func (n Notify) String() string {
	if s := notifyNames[n.Type]; s != "" {
		return s
	}
	return fmt.Sprintf("notify %d", n.Type)
}

// IsError reports whether the notification means failure.
func (n Notify) IsError() bool { return n.Type < firstStatusValue }

// NotifyError is a refusal by the gateway. AUTHENTICATION_FAILED matches
// ErrSignIn.
type NotifyError struct {
	Notify
	Step string
}

// IsNoProposal reports that the gateway accepts none of the algorithms.
func (e *NotifyError) IsNoProposal() bool { return e.Type == nNoProposal }

// Is implements errors.Is.
func (e *NotifyError) Is(target error) bool { return target == ErrSignIn && e.Type == nAuthFailed }

func (e *NotifyError) Error() string {
	return fmt.Sprintf("the gateway answered %s during %s", e.Notify, e.Step)
}

func marshalNotify(typ uint16, data []byte) payload {
	b := binary.BigEndian.AppendUint16([]byte{0, 0}, typ)
	return payload{plNotify, append(b, data...)}
}

func notifies(ps []payload) []Notify {
	var out []Notify
	for _, p := range ps {
		if p.typ != plNotify || len(p.body) < 4 || 4+int(p.body[1]) > len(p.body) {
			continue
		}
		out = append(out, Notify{binary.BigEndian.Uint16(p.body[2:]), p.body[4+int(p.body[1]):]})
	}
	return out
}

// refusal returns the first error notification as an error.
func refusal(ns []Notify, step string) error {
	for _, n := range ns {
		if n.IsError() {
			return &NotifyError{n, step}
		}
	}
	return nil
}
