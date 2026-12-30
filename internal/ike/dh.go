package ike

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
)

var errKE = errors.New("ike: malformed key exchange from the gateway")

// dhKey is an ephemeral key of one DH group.
type dhKey struct {
	group uint16
	pub   []byte // as sent in the KE payload
	ec    *ecdh.PrivateKey
	p, x  *big.Int
}

func curve(group uint16) ecdh.Curve {
	switch group {
	case 19:
		return ecdh.P256()
	case 20:
		return ecdh.P384()
	case 21:
		return ecdh.P521()
	case 31:
		return ecdh.X25519()
	}
	return nil
}

func newDH(group uint16) (*dhKey, error) {
	k := &dhKey{group: group}
	if c := curve(group); c != nil {
		var err error
		if k.ec, err = c.GenerateKey(rand.Reader); err != nil {
			return nil, err
		}
		k.pub = k.ec.PublicKey().Bytes()
		if group != 31 {
			k.pub = k.pub[1:] // without the "uncompressed point" marker
		}
		return k, nil
	}
	p, ok := new(big.Int).SetString(modpPrimes[group], 16)
	if !ok {
		return nil, fmt.Errorf("ike: unsupported DH group %d", group)
	}
	// 512 bits are twice the strength of the largest group (RFC 3526). The
	// key is used once, so big.Int's variable timing gives nothing away.
	x := make([]byte, 64)
	rand.Read(x)
	k.p, k.x = p, new(big.Int).SetBytes(x)
	k.pub = new(big.Int).Exp(big.NewInt(2), k.x, p).FillBytes(make([]byte, p.BitLen()/8))
	return k, nil
}

func (k *dhKey) payload() payload {
	return payload{plKE, append([]byte{byte(k.group >> 8), byte(k.group), 0, 0}, k.pub...)}
}

// keGroup returns the group of a KE payload, 0 if there is none.
func keGroup(ke []byte) uint16 {
	if len(ke) < 4 {
		return 0
	}
	return binary.BigEndian.Uint16(ke)
}

// shared computes the DH secret from the gateway's KE payload.
func (k *dhKey) shared(ke []byte) ([]byte, error) {
	if keGroup(ke) != k.group || len(ke)-4 != len(k.pub) {
		return nil, errKE
	}
	ke = ke[4:]
	if k.ec != nil {
		if k.group != 31 {
			ke = append([]byte{4}, ke...)
		}
		pub, err := curve(k.group).NewPublicKey(ke)
		if err != nil {
			return nil, errKE
		}
		return k.ec.ECDH(pub)
	}
	y := new(big.Int).SetBytes(ke)
	one := big.NewInt(1)
	if y.Cmp(one) <= 0 || y.Cmp(new(big.Int).Sub(k.p, one)) >= 0 {
		return nil, errKE
	}
	return y.Exp(y, k.x, k.p).FillBytes(make([]byte, len(k.pub))), nil
}
