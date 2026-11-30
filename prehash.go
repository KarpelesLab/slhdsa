package slhdsa

import (
	"crypto"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"errors"
)

// SHAKE128 and SHAKE256 identify the SHAKE pre-hash functions allowed by
// FIPS 205 for HashSLH-DSA. Pass them as Options.Hash.
//
// SHAKE is an extendable-output function, so it has no fixed digest size and
// no crypto.Hash value. These constants lie outside the crypto.Hash range and
// fix the output length FIPS 205 requires. Compute the digests with
// crypto/sha3 (sha3.SumSHAKE128(m, 32) and sha3.SumSHAKE256(m, 64)); calling
// crypto.Hash methods such as New or Size on these values panics.
// PrivateKey.SignMessage computes the digest itself.
//
// A HashSLH-DSA signature is only as strong as the collision resistance of
// its pre-hash function. FIPS 205, Section 10.2 therefore expects the
// pre-hash to offer at least the collision strength of the parameter set's
// security category: a 256-bit output (SHA-256, SHA-512/256, SHA3-256,
// SHAKE128) is appropriate for the 128-bit parameter sets only, the 192-bit
// sets call for at least a 384-bit output, and the 256-bit sets for a 512-bit
// output (SHA-512, SHA3-512, SHAKE256). SHA-224, SHA-512/224 and SHA3-224 are
// below every parameter set's strength. Pairing, for example, SHA-256 with
// SHA2_256s reduces the security of the signature to that of SHA-256.
//
// This package does not enforce the pairing: every combination is accepted,
// as conformance testing requires. Selecting a suitable function is the
// caller's responsibility.
const (
	SHAKE128 crypto.Hash = 1<<16 + iota + 1 // 256-bit (32-byte) output
	SHAKE256                                // 512-bit (64-byte) output
)

// oidLen is the length of a DER-encoded hash function OID.
const oidLen = 11

// maxPrefixLen is the longest message prefix: domain separator, context
// length, context and pre-hash OID.
const maxPrefixLen = 2 + maxContextLen + oidLen

// hashOIDPrefix is the DER encoding of 2.16.840.1.101.3.4.2 (NIST hash
// algorithms) as an OBJECT IDENTIFIER of length 9, without the final arc.
var hashOIDPrefix = [oidLen - 1]byte{0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02}

// preHashInfo describes a pre-hash function allowed by FIPS 205.
type preHashInfo struct {
	arc  byte // final arc of the OID under 2.16.840.1.101.3.4.2
	size int  // digest length in bytes
}

// preHashes lists the pre-hash functions allowed by FIPS 205, Section 10.2.2.
var preHashes = map[crypto.Hash]preHashInfo{
	crypto.SHA256:     {0x01, 32},
	crypto.SHA384:     {0x02, 48},
	crypto.SHA512:     {0x03, 64},
	crypto.SHA224:     {0x04, 28},
	crypto.SHA512_224: {0x05, 28},
	crypto.SHA512_256: {0x06, 32},
	crypto.SHA3_224:   {0x07, 28},
	crypto.SHA3_256:   {0x08, 32},
	crypto.SHA3_384:   {0x09, 48},
	crypto.SHA3_512:   {0x0a, 64},
	SHAKE128:          {0x0b, 32},
	SHAKE256:          {0x0c, 64},
}

var (
	errContextTooLong     = errors.New("slhdsa: context too long (max 255 bytes)")
	errUnsupportedPreHash = errors.New("slhdsa: unsupported pre-hash function")
	errDigestLength       = errors.New("slhdsa: digest length does not match pre-hash function")
)

// preHash returns PH(message) for the pre-hash function h, with the output
// length FIPS 205, Section 10.2.2 prescribes. The functions are called
// directly rather than through crypto.Hash.New so that the result does not
// depend on which hash packages the program happens to link in.
func preHash(h crypto.Hash, message []byte) ([]byte, error) {
	switch h {
	case crypto.SHA224:
		d := sha256.Sum224(message)
		return d[:], nil
	case crypto.SHA256:
		d := sha256.Sum256(message)
		return d[:], nil
	case crypto.SHA384:
		d := sha512.Sum384(message)
		return d[:], nil
	case crypto.SHA512:
		d := sha512.Sum512(message)
		return d[:], nil
	case crypto.SHA512_224:
		d := sha512.Sum512_224(message)
		return d[:], nil
	case crypto.SHA512_256:
		d := sha512.Sum512_256(message)
		return d[:], nil
	case crypto.SHA3_224:
		d := sha3.Sum224(message)
		return d[:], nil
	case crypto.SHA3_256:
		d := sha3.Sum256(message)
		return d[:], nil
	case crypto.SHA3_384:
		d := sha3.Sum384(message)
		return d[:], nil
	case crypto.SHA3_512:
		d := sha3.Sum512(message)
		return d[:], nil
	case SHAKE128:
		return sha3.SumSHAKE128(message, preHashes[SHAKE128].size), nil
	case SHAKE256:
		return sha3.SumSHAKE256(message, preHashes[SHAKE256].size), nil
	}
	return nil, errUnsupportedPreHash
}

// messagePrefix writes into buf the bytes that precede the message (or, for
// HashSLH-DSA, the digest) in M′, and returns them.
//
// Pure SLH-DSA (h == 0), FIPS 205 Algorithms 22 and 24:
//
//	M′ = 0x00 ‖ len(ctx) ‖ ctx ‖ M
//
// HashSLH-DSA, FIPS 205 Algorithms 23 and 25:
//
//	M′ = 0x01 ‖ len(ctx) ‖ ctx ‖ OID(PH) ‖ PH(M)
func messagePrefix(buf *[maxPrefixLen]byte, context []byte, h crypto.Hash, digest []byte) ([]byte, error) {
	if len(context) > maxContextLen {
		return nil, errContextTooLong
	}
	n := 2 + len(context)
	buf[1] = byte(len(context))
	copy(buf[2:], context)

	if h == 0 {
		buf[0] = 0x00
		return buf[:n], nil
	}

	info, ok := preHashes[h]
	if !ok {
		return nil, errUnsupportedPreHash
	}
	if len(digest) != info.size {
		return nil, errDigestLength
	}
	buf[0] = 0x01
	copy(buf[n:], hashOIDPrefix[:])
	buf[n+oidLen-1] = info.arc
	return buf[:n+oidLen], nil
}
