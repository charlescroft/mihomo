package monolite

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	mRand "math/rand"

	"github.com/metacubex/blake3"
)

const (
	envelopeVersion     = byte(1)
	envelopeNonceLen    = 6
	envelopeHeaderLen   = 9
	envelopeMaskContext = "papaya v1 envelope header mask"
	envelopeAlphabet    = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-_"
	envelopePaddingMax  = 256
)

var envelopeEncoding = base64.NewEncoding(envelopeAlphabet).WithPadding(base64.NoPadding)

func encodeASCIIEnvelope(request []byte, serverPSK []byte) ([]byte, error) {
	if len(request) == 0 {
		return nil, errors.New("monolite: empty request")
	}
	if len(serverPSK) != 16 && len(serverPSK) != 32 {
		return nil, errors.New("monolite: invalid server PSK length")
	}

	var nonce [envelopeNonceLen]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}

	paddingLen := mRand.Intn(envelopePaddingMax + 1)
	padding := make([]byte, paddingLen)
	if paddingLen > 0 {
		if _, err := rand.Read(padding); err != nil {
			return nil, err
		}
	}

	var header [envelopeHeaderLen]byte
	header[0] = envelopeVersion
	binary.BigEndian.PutUint32(header[1:5], uint32(len(request)))
	binary.BigEndian.PutUint32(header[5:9], uint32(paddingLen))

	maskInput := make([]byte, len(serverPSK)+envelopeNonceLen)
	copy(maskInput, serverPSK)
	copy(maskInput[len(serverPSK):], nonce[:])

	var mask [envelopeHeaderLen]byte
	blake3.DeriveKey(mask[:], envelopeMaskContext, maskInput)
	for i := 0; i < envelopeHeaderLen; i++ {
		header[i] ^= mask[i]
	}

	raw := make([]byte, 0, envelopeNonceLen+envelopeHeaderLen+len(request)+paddingLen)
	raw = append(raw, nonce[:]...)
	raw = append(raw, header[:]...)
	raw = append(raw, request...)
	raw = append(raw, padding...)

	encoded := make([]byte, envelopeEncoding.EncodedLen(len(raw)))
	envelopeEncoding.Encode(encoded, raw)
	return encoded, nil
}
