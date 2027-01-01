package ike

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"

	"golang.org/x/crypto/chacha20poly1305"
)

var errIntegrity = errors.New("ike: bad integrity checksum")

// prfHash maps a PRF transform ID to its hash.
func prfHash(id uint16) func() hash.Hash {
	switch id {
	case 2:
		return sha1.New
	case 6:
		return sha512.New384
	case 7:
		return sha512.New
	default:
		return sha256.New
	}
}

// integAlg maps an integrity transform ID to hash and checksum length. The
// key is as long as the hash.
func integAlg(id uint16) (h func() hash.Hash, icv int) {
	switch id {
	case 2:
		return sha1.New, 12
	case 12:
		return sha256.New, 16
	case 13:
		return sha512.New384, 24
	case 14:
		return sha512.New, 32
	}
	return nil, 0
}

func prf(id uint16, key []byte, data ...[]byte) []byte {
	m := hmac.New(prfHash(id), key)
	for _, d := range data {
		m.Write(d)
	}
	return m.Sum(nil)
}

func prfPlus(id uint16, key, seed []byte, n int) []byte {
	var out, t []byte
	for i := byte(1); len(out) < n; i++ {
		t = prf(id, key, t, seed, []byte{i})
		out = append(out, t...)
	}
	return out[:n]
}

// cryptor protects one direction of an IKE or ESP SA. Messages look like
// prefix | IV | ciphertext | checksum in both protocols, and the checksum
// covers the prefix. It is not safe for concurrent use.
type cryptor struct {
	aead  cipher.AEAD
	salt  []byte
	count uint64 // AEAD IVs sent; an IV must never repeat under one key

	block cipher.Block
	mac   hash.Hash
	icv   int
}

// keyLens returns the lengths of the encryption key (with salt) and of the
// integrity key.
func (s suite) keyLens() (enc, integ int) {
	switch s.enc.id {
	case encCBC:
		h, _ := integAlg(s.integ)
		if h == nil {
			return int(s.enc.keyLen) / 8, 0
		}
		return int(s.enc.keyLen) / 8, h().Size()
	case encChaCha:
		return chacha20poly1305.KeySize + 4, 0
	default:
		return int(s.enc.keyLen)/8 + 4, 0
	}
}

func newCryptor(s suite, encKey, macKey []byte) (*cryptor, error) {
	c := &cryptor{}
	var err error
	switch s.enc.id {
	case encCBC:
		h, icv := integAlg(s.integ)
		if h == nil {
			return nil, fmt.Errorf("ike: unsupported integrity algorithm %d", s.integ)
		}
		c.mac, c.icv = hmac.New(h, macKey), icv
		c.block, err = aes.NewCipher(encKey)
		return c, err
	case encGCM:
		n := len(encKey) - 4
		b, err := aes.NewCipher(encKey[:n])
		if err != nil {
			return nil, err
		}
		c.salt = encKey[n:]
		c.aead, err = cipher.NewGCM(b)
		return c, err
	case encChaCha:
		n := len(encKey) - 4
		c.salt = encKey[n:]
		c.aead, err = chacha20poly1305.New(encKey[:n])
		return c, err
	}
	return nil, fmt.Errorf("ike: unsupported encryption %d", s.enc.id)
}

// sizes returns the IV and checksum lengths and the plaintext alignment.
func (c *cryptor) sizes() (iv, icv, align int) {
	if c.aead != nil {
		return 8, c.aead.Overhead(), 4
	}
	return aes.BlockSize, c.icv, aes.BlockSize
}

// seal appends IV, ciphertext and checksum to prefix.
func (c *cryptor) seal(prefix, plain []byte) []byte {
	n := len(prefix)
	if c.aead != nil {
		c.count++
		out := binary.BigEndian.AppendUint64(prefix, c.count)
		nonce := append(bytes.Clone(c.salt), out[n:]...)
		return c.aead.Seal(out, nonce, plain, out[:n:n])
	}
	iv := make([]byte, aes.BlockSize)
	rand.Read(iv)
	out := append(append(prefix, iv...), plain...)
	ct := out[n+len(iv):]
	cipher.NewCBCEncrypter(c.block, iv).CryptBlocks(ct, ct)
	c.mac.Reset()
	c.mac.Write(out)
	return append(out, c.mac.Sum(nil)[:c.icv]...)
}

// open checks msg and decrypts it in place; the first n bytes are the prefix.
func (c *cryptor) open(msg []byte, n int) ([]byte, error) {
	ivLen, icv, align := c.sizes()
	if len(msg) < n+ivLen+icv+1 {
		return nil, errShort
	}
	iv := msg[n : n+ivLen]
	if c.aead != nil {
		ct := msg[n+ivLen:]
		p, err := c.aead.Open(ct[:0], append(bytes.Clone(c.salt), iv...), ct, msg[:n])
		if err != nil {
			return nil, errIntegrity
		}
		return p, nil
	}
	body := len(msg) - icv
	ct := msg[n+ivLen : body]
	if len(ct)%align != 0 {
		return nil, errShort
	}
	c.mac.Reset()
	c.mac.Write(msg[:body])
	if !hmac.Equal(c.mac.Sum(nil)[:icv], msg[body:]) {
		return nil, errIntegrity
	}
	cipher.NewCBCDecrypter(c.block, iv).CryptBlocks(ct, ct)
	return ct, nil
}

// keys are the secrets of an IKE SA. i protects what its initiator sends, r
// what the responder sends.
type keys struct {
	prf       uint16
	d, pi, pr []byte
	i, r      *cryptor
}

func deriveKeys(s suite, shared, ni, nr []byte, spiI, spiR [8]byte) (keys, error) {
	return expandKeys(s, prf(s.prf, append(bytes.Clone(ni), nr...), shared), ni, nr, spiI, spiR)
}

func expandKeys(s suite, skeyseed, ni, nr []byte, spiI, spiR [8]byte) (k keys, err error) {
	enc, integ := s.keyLens()
	n := prfHash(s.prf)().Size()
	b := prfPlus(s.prf, skeyseed, bytes.Join([][]byte{ni, nr, spiI[:], spiR[:]}, nil), 3*n+2*enc+2*integ)
	cut := func(n int) []byte { v := b[:n:n]; b = b[n:]; return v }
	k.prf, k.d = s.prf, cut(n)
	ai, ar, ei, er := cut(integ), cut(integ), cut(enc), cut(enc)
	k.pi, k.pr = cut(n), cut(n)
	if k.i, err = newCryptor(s, ei, ai); err != nil {
		return k, err
	}
	k.r, err = newCryptor(s, er, ar)
	return k, err
}

// seal builds a complete message with an SK payload around ps.
func seal(h header, ps []payload, c *cryptor) []byte {
	first, plain := marshalPayloads(ps)
	iv, icv, align := c.sizes()
	pad := (align - (len(plain)+1)%align) % align
	plain = append(plain, make([]byte, pad)...)
	plain = append(plain, byte(pad))

	n := 4 + iv + len(plain) + icv
	h.next = plSK
	msg := append(h.marshal(headerLen+n), first, 0)
	msg = binary.BigEndian.AppendUint16(msg, uint16(n))
	return c.seal(msg, plain)
}

// open checks and decrypts the SK or SKF payload that follows the header.
// For SKF, num and total are the fragment counters.
func open(msg []byte, c *cryptor) (first byte, plain []byte, num, total int, err error) {
	fail := func(err error) (byte, []byte, int, int, error) { return 0, nil, 0, 0, err }
	if len(msg) < headerLen+8 || int(binary.BigEndian.Uint16(msg[headerLen+2:])) != len(msg)-headerLen {
		return fail(errShort)
	}
	prefix := headerLen + 4
	num, total = 1, 1
	switch msg[16] {
	case plSK:
	case plSKF:
		num = int(binary.BigEndian.Uint16(msg[prefix:]))
		total = int(binary.BigEndian.Uint16(msg[prefix+2:]))
		prefix += 4
		if num < 1 || num > total {
			return fail(errors.New("ike: bad fragment number"))
		}
	default:
		return fail(errors.New("ike: message is not encrypted"))
	}
	plain, err = c.open(msg, prefix)
	if err != nil {
		return fail(err)
	}
	if len(plain) == 0 || int(plain[len(plain)-1])+1 > len(plain) {
		return fail(errors.New("ike: bad padding"))
	}
	// Payloads outlive the receive buffer that msg is part of.
	return msg[headerLen], bytes.Clone(plain[:len(plain)-1-int(plain[len(plain)-1])]), num, total, nil
}

// authData computes the shared-key AUTH value (RFC 7296 section 2.15).
// secret is the PSK or the EAP MSK, signed the first message of that side,
// nonce the other side's nonce, id the ID payload body and skp SK_pi/SK_pr.
func authData(p uint16, secret, signed, nonce, id, skp []byte) []byte {
	return prf(p, prf(p, secret, []byte("Key Pad for IKEv2")), signed, nonce, prf(p, skp, id))
}
