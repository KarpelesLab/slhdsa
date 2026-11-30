// Package slhdsa implements the SLH-DSA (Stateless Hash-Based Digital Signature Algorithm)
// as specified in FIPS 205.
//
// SLH-DSA is a post-quantum digital signature scheme based on hash functions.
// It provides strong security guarantees against both classical and quantum attacks.
package slhdsa

import (
	"errors"
	"io"
	"strconv"
)

// Internal constants for maximum buffer sizes
const (
	maxN       = 32 // Maximum security parameter (hash output size in bytes)
	maxM       = 49 // Maximum message digest size
	maxK       = 35 // Maximum number of FORS trees
	maxA       = 14 // Maximum height of FORS tree
	maxWotsLen = 67 // Maximum WOTS+ chain length (2*maxN + 3)

	maxContextLen = 255 // Maximum context length for signing
)

// Params identifies one of the twelve SLH-DSA parameter sets of FIPS 205.
// Use the predefined constants such as SHA2_128s or SHAKE_256f.
//
// The zero value, and any value other than those constants, is not a valid
// parameter set and is rejected by GenerateKey, NewPrivateKey and
// NewPublicKey.
type Params uint8

// Predefined parameter sets following FIPS 205.
// The naming convention is: HashFunction_SecurityLevel[s|f]
// - s = small signatures (slower signing)
// - f = fast signing (larger signatures)
const (
	// SHA2-based parameter sets
	SHA2_128s Params = iota + 1
	SHA2_128f
	SHA2_192s
	SHA2_192f
	SHA2_256s
	SHA2_256f

	// SHAKE-based parameter sets
	SHAKE_128s
	SHAKE_128f
	SHAKE_192s
	SHAKE_192f
	SHAKE_256s
	SHAKE_256f
)

// paramSet holds the numeric parameters of an SLH-DSA instance.
type paramSet struct {
	id      Params
	name    string
	isShake bool
	n       uint32 // Security parameter (hash output size in bytes): 16, 24, or 32
	h       uint32 // Total tree height: 63, 64, 66, or 68
	d       uint32 // Number of hypertree layers: 7, 8, 17, or 22
	hPrime  uint32 // Height of each XMSS tree (h = hPrime * d)
	a       uint32 // Height of FORS trees
	k       uint32 // Number of FORS trees
	m       uint32 // Message digest size
	w       uint32 // Winternitz parameter (always 16)
	len     uint32 // WOTS+ chain count (2*n + 3)
	sigSize int    // Total signature size in bytes
	pkSize  int    // Public key size in bytes
	skSize  int    // Private key size in bytes
}

// paramSets is indexed by Params value minus one.
var paramSets = [...]paramSet{
	{
		id: SHA2_128s, name: "SLH-DSA-SHA2-128s", isShake: false,
		n: 16, h: 63, d: 7, hPrime: 9, a: 12, k: 14, m: 30, w: 16, len: 35,
		sigSize: 7856, pkSize: 32, skSize: 64,
	},
	{
		id: SHA2_128f, name: "SLH-DSA-SHA2-128f", isShake: false,
		n: 16, h: 66, d: 22, hPrime: 3, a: 6, k: 33, m: 34, w: 16, len: 35,
		sigSize: 17088, pkSize: 32, skSize: 64,
	},
	{
		id: SHA2_192s, name: "SLH-DSA-SHA2-192s", isShake: false,
		n: 24, h: 63, d: 7, hPrime: 9, a: 14, k: 17, m: 39, w: 16, len: 51,
		sigSize: 16224, pkSize: 48, skSize: 96,
	},
	{
		id: SHA2_192f, name: "SLH-DSA-SHA2-192f", isShake: false,
		n: 24, h: 66, d: 22, hPrime: 3, a: 8, k: 33, m: 42, w: 16, len: 51,
		sigSize: 35664, pkSize: 48, skSize: 96,
	},
	{
		id: SHA2_256s, name: "SLH-DSA-SHA2-256s", isShake: false,
		n: 32, h: 64, d: 8, hPrime: 8, a: 14, k: 22, m: 47, w: 16, len: 67,
		sigSize: 29792, pkSize: 64, skSize: 128,
	},
	{
		id: SHA2_256f, name: "SLH-DSA-SHA2-256f", isShake: false,
		n: 32, h: 68, d: 17, hPrime: 4, a: 9, k: 35, m: 49, w: 16, len: 67,
		sigSize: 49856, pkSize: 64, skSize: 128,
	},
	{
		id: SHAKE_128s, name: "SLH-DSA-SHAKE-128s", isShake: true,
		n: 16, h: 63, d: 7, hPrime: 9, a: 12, k: 14, m: 30, w: 16, len: 35,
		sigSize: 7856, pkSize: 32, skSize: 64,
	},
	{
		id: SHAKE_128f, name: "SLH-DSA-SHAKE-128f", isShake: true,
		n: 16, h: 66, d: 22, hPrime: 3, a: 6, k: 33, m: 34, w: 16, len: 35,
		sigSize: 17088, pkSize: 32, skSize: 64,
	},
	{
		id: SHAKE_192s, name: "SLH-DSA-SHAKE-192s", isShake: true,
		n: 24, h: 63, d: 7, hPrime: 9, a: 14, k: 17, m: 39, w: 16, len: 51,
		sigSize: 16224, pkSize: 48, skSize: 96,
	},
	{
		id: SHAKE_192f, name: "SLH-DSA-SHAKE-192f", isShake: true,
		n: 24, h: 66, d: 22, hPrime: 3, a: 8, k: 33, m: 42, w: 16, len: 51,
		sigSize: 35664, pkSize: 48, skSize: 96,
	},
	{
		id: SHAKE_256s, name: "SLH-DSA-SHAKE-256s", isShake: true,
		n: 32, h: 64, d: 8, hPrime: 8, a: 14, k: 22, m: 47, w: 16, len: 67,
		sigSize: 29792, pkSize: 64, skSize: 128,
	},
	{
		id: SHAKE_256f, name: "SLH-DSA-SHAKE-256f", isShake: true,
		n: 32, h: 68, d: 17, hPrime: 4, a: 9, k: 35, m: 49, w: 16, len: 67,
		sigSize: 49856, pkSize: 64, skSize: 128,
	},
}

var errUnknownParams = errors.New("slhdsa: params is not a defined parameter set")

// set returns the parameters for p, or nil if p is not a defined parameter set.
func (p Params) set() *paramSet {
	if p < 1 || int(p) > len(paramSets) {
		return nil
	}
	return &paramSets[p-1]
}

// checkParams returns the parameters for p, or an error if p is not one of
// the twelve parameter sets of FIPS 205.
func checkParams(p Params) (*paramSet, error) {
	ps := p.set()
	if ps == nil {
		return nil, errUnknownParams
	}
	return ps, nil
}

// ParamsByName returns the parameter set for the given algorithm name, such
// as "SLH-DSA-SHA2-128s". The boolean is false if the name is not recognized.
func ParamsByName(name string) (Params, bool) {
	for i := range paramSets {
		if paramSets[i].name == name {
			return paramSets[i].id, true
		}
	}
	return 0, false
}

// Valid reports whether p is one of the defined parameter sets.
func (p Params) Valid() bool {
	return p.set() != nil
}

// String returns the algorithm name, such as "SLH-DSA-SHA2-128s".
func (p Params) String() string {
	if ps := p.set(); ps != nil {
		return ps.name
	}
	return "slhdsa.Params(" + strconv.Itoa(int(p)) + ")"
}

// SignatureSize returns the size of signatures in bytes.
// It returns 0 if p is not a defined parameter set.
func (p Params) SignatureSize() int {
	if ps := p.set(); ps != nil {
		return ps.sigSize
	}
	return 0
}

// PublicKeySize returns the size of public keys in bytes.
// It returns 0 if p is not a defined parameter set.
func (p Params) PublicKeySize() int {
	if ps := p.set(); ps != nil {
		return ps.pkSize
	}
	return 0
}

// PrivateKeySize returns the size of private keys in bytes.
// It returns 0 if p is not a defined parameter set.
func (p Params) PrivateKeySize() int {
	if ps := p.set(); ps != nil {
		return ps.skSize
	}
	return 0
}

// GenerateKey generates a new key pair using the provided random source.
// If rand is nil, crypto/rand.Reader is used.
func (p Params) GenerateKey(rand io.Reader) (*PrivateKey, error) {
	return GenerateKey(rand, p)
}

// mdLen returns the message digest length for FORS
func (p *paramSet) mdLen() int {
	return int(p.k*p.a+7) >> 3
}

// treeIdxLen returns the byte length needed for tree index
func (p *paramSet) treeIdxLen() int {
	return int(p.h-p.hPrime+7) >> 3
}

// treeIdxMask returns the bitmask for tree index
func (p *paramSet) treeIdxMask() uint64 {
	return (1 << (p.h - p.hPrime)) - 1
}

// leafIdxLen returns the byte length needed for leaf index
func (p *paramSet) leafIdxLen() int {
	return int(p.hPrime+7) >> 3
}

// leafIdxMask returns the bitmask for leaf index
func (p *paramSet) leafIdxMask() uint64 {
	return (1 << p.hPrime) - 1
}
