package ike

import (
	"crypto/des"
	"crypto/sha1"
	"encoding/binary"
	"encoding/hex"
	"strings"
	"unicode/utf16"

	"golang.org/x/crypto/md4"
)

// MSCHAPv2 as used inside EAP (RFC 2759, RFC 3079). MD4, DES and SHA-1 are
// dictated by the protocol; the exchange runs inside the encrypted IKE SA.

func ntHash(password string) []byte {
	h := md4.New()
	for _, u := range utf16.Encode([]rune(password)) {
		h.Write(binary.LittleEndian.AppendUint16(nil, u))
	}
	return h.Sum(nil)
}

func sha1Sum(parts ...[]byte) []byte {
	h := sha1.New()
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

func challengeHash(peer, auth []byte, user string) []byte {
	// Only the name after DOMAIN\ takes part in the hash.
	if i := strings.LastIndexByte(user, '\\'); i >= 0 {
		user = user[i+1:]
	}
	return sha1Sum(peer, auth, []byte(user))[:8]
}

func ntResponse(auth, peer []byte, user, password string) []byte {
	ch := challengeHash(peer, auth, user)
	key := make([]byte, 21)
	copy(key, ntHash(password))
	out := make([]byte, 24)
	for i := range 3 {
		k7 := append([]byte{0}, key[i*7:i*7+7]...)
		v := binary.BigEndian.Uint64(k7)
		var k8 [8]byte
		for j := range 8 {
			k8[j] = byte(v>>(49-7*j)) << 1 // the low bit is parity, unused
		}
		c, err := des.NewCipher(k8[:])
		if err != nil {
			panic(err) // the key is always 8 bytes
		}
		c.Encrypt(out[i*8:], ch)
	}
	return out
}

func authenticatorResponse(auth, peer, ntResp []byte, user, password string) string {
	hh := md4.New()
	hh.Write(ntHash(password))
	d := sha1Sum(hh.Sum(nil), ntResp, []byte("Magic server to client signing constant"))
	d = sha1Sum(d, challengeHash(peer, auth, user), []byte("Pad to make it do more than one iteration"))
	return "S=" + strings.ToUpper(hex.EncodeToString(d))
}

func mschapMSK(password string, ntResp []byte) []byte {
	hh := md4.New()
	hh.Write(ntHash(password))
	master := sha1Sum(hh.Sum(nil), ntResp, []byte("This is the MPPE Master Key"))[:16]
	pad1, pad2 := make([]byte, 40), make([]byte, 40)
	for i := range pad2 {
		pad2[i] = 0xf2
	}
	send := sha1Sum(master, pad1, []byte("On the client side, this is the send key; on the server side, it is the receive key."), pad2)[:16]
	recv := sha1Sum(master, pad1, []byte("On the client side, this is the receive key; on the server side, it is the send key."), pad2)[:16]
	return append(append(send, recv...), make([]byte, 32)...)
}
