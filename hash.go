package slhdsa

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"hash"
)

// hashCtx is a per-operation hashing context. It owns the mutable hash
// instances used by one Sign, Verify or root computation, so that keys carry
// no mutable state and are safe for concurrent use. A hashCtx must not be
// shared between goroutines.
type hashCtx struct {
	params *paramSet
	pk     *PublicKey
	sk     *PrivateKey // nil for public-key-only operations
	h      hashFunc

	// SHA2 parameter sets. mdBig aliases md for n == 16.
	md        hash.Hash
	mdBig     hash.Hash
	mdBigFunc func() hash.Hash
	// SHAKE parameter sets.
	shake *sha3.SHAKE
}

// newHashCtx creates a hashing context for one operation on pk. sk may be
// nil if the operation does not need the private key.
func newHashCtx(pk *PublicKey, sk *PrivateKey) *hashCtx {
	c := &hashCtx{params: pk.params, pk: pk, sk: sk, h: pk.h}
	if c.params.isShake {
		c.shake = sha3.NewSHAKE256()
	} else {
		c.md = sha256.New()
		if c.params.n == 16 {
			c.mdBig = c.md
			c.mdBigFunc = sha256.New
		} else {
			c.mdBig = sha512.New()
			c.mdBigFunc = sha512.New
		}
	}
	return c
}

// newAddr returns a zero address in the format of the parameter set.
func (c *hashCtx) newAddr() address {
	return c.pk.newAddr()
}

// wipe scrubs secret-derived data left in the hash instances (for example the
// last PRF input block, which contains SK.seed). It is called at the end of
// private key operations.
func (c *hashCtx) wipe() {
	var zeros [128]byte
	if c.shake != nil {
		c.shake.Reset()
	}
	for _, h := range []hash.Hash{c.md, c.mdBig} {
		if h != nil {
			// Reset does not clear the block buffer; overwrite it first.
			h.Reset()
			h.Write(zeros[:h.BlockSize()])
			h.Reset()
		}
	}
}

// hashFunc defines the hash function interface used in SLH-DSA.
// Different implementations exist for SHAKE and SHA2 variants. The
// implementations are stateless; all mutable state lives in the hashCtx.
type hashFunc interface {
	// f is the tweakable hash function F
	f(c *hashCtx, addr address, m1, out []byte)
	// h is the tweakable hash function H (takes two n-byte inputs)
	h(c *hashCtx, addr address, m1, m2, out []byte)
	// t is the tweakable hash function T_l (takes arbitrary length input)
	t(c *hashCtx, addr address, ml, out []byte)
	// hMsg computes the message hash H_msg
	hMsg(c *hashCtx, R, mPrefix, M, out []byte)
	// prf is the PRF for key generation
	prf(c *hashCtx, addr address, out []byte)
	// prfMsg is the PRF for randomizer generation
	prfMsg(c *hashCtx, optRand, mPrefix, m, out []byte)
}

// shakeHash implements hashFunc using SHAKE256
type shakeHash struct{}

func (shakeHash) f(c *hashCtx, addr address, m1, out []byte) {
	c.shake.Reset()
	c.shake.Write(c.pk.seed[:c.params.n])
	c.shake.Write(addr.bytes())
	c.shake.Write(m1[:c.params.n])
	c.shake.Read(out[:c.params.n])
}

func (shakeHash) h(c *hashCtx, addr address, m1, m2, out []byte) {
	c.shake.Reset()
	c.shake.Write(c.pk.seed[:c.params.n])
	c.shake.Write(addr.bytes())
	c.shake.Write(m1[:c.params.n])
	c.shake.Write(m2[:c.params.n])
	c.shake.Read(out[:c.params.n])
}

func (shakeHash) t(c *hashCtx, addr address, ml, out []byte) {
	c.shake.Reset()
	c.shake.Write(c.pk.seed[:c.params.n])
	c.shake.Write(addr.bytes())
	c.shake.Write(ml)
	c.shake.Read(out[:c.params.n])
}

func (shakeHash) hMsg(c *hashCtx, R, mPrefix, M, out []byte) {
	c.shake.Reset()
	c.shake.Write(R[:c.params.n])
	c.shake.Write(c.pk.seed[:c.params.n])
	c.shake.Write(c.pk.root[:c.params.n])
	c.shake.Write(mPrefix)
	c.shake.Write(M)
	c.shake.Read(out[:c.params.m])
}

func (shakeHash) prf(c *hashCtx, addr address, out []byte) {
	c.shake.Reset()
	c.shake.Write(c.pk.seed[:c.params.n])
	c.shake.Write(addr.bytes())
	c.shake.Write(c.sk.seed[:c.params.n])
	c.shake.Read(out[:c.params.n])
}

func (shakeHash) prfMsg(c *hashCtx, optRand, mPrefix, m, out []byte) {
	c.shake.Reset()
	c.shake.Write(c.sk.prf[:c.params.n])
	c.shake.Write(optRand)
	c.shake.Write(mPrefix)
	c.shake.Write(m)
	c.shake.Read(out[:c.params.n])
}

// sha2Hash implements hashFunc using SHA-256/SHA-512
type sha2Hash struct{}

func (sha2Hash) f(c *hashCtx, addr address, m1, out []byte) {
	var zeros [64]byte
	c.md.Reset()
	c.md.Write(c.pk.seed[:c.params.n])
	c.md.Write(zeros[:64-c.params.n])
	c.md.Write(addr.bytes())
	c.md.Write(m1[:c.params.n])
	c.md.Sum(zeros[:0])
	copy(out, zeros[:c.params.n])
}

func (sha2Hash) h(c *hashCtx, addr address, m1, m2, out []byte) {
	var zeros [128]byte
	c.mdBig.Reset()
	c.mdBig.Write(c.pk.seed[:c.params.n])
	c.mdBig.Write(zeros[:uint32(c.mdBig.BlockSize())-c.params.n])
	c.mdBig.Write(addr.bytes())
	c.mdBig.Write(m1[:c.params.n])
	c.mdBig.Write(m2[:c.params.n])
	c.mdBig.Sum(zeros[:0])
	copy(out, zeros[:c.params.n])
}

func (sha2Hash) t(c *hashCtx, addr address, ml, out []byte) {
	var zeros [128]byte
	c.mdBig.Reset()
	c.mdBig.Write(c.pk.seed[:c.params.n])
	c.mdBig.Write(zeros[:uint32(c.mdBig.BlockSize())-c.params.n])
	c.mdBig.Write(addr.bytes())
	c.mdBig.Write(ml)
	c.mdBig.Sum(zeros[:0])
	copy(out, zeros[:c.params.n])
}

func (sha2Hash) hMsg(c *hashCtx, R, mPrefix, M, out []byte) {
	var buf [128]byte
	c.mdBig.Reset()
	c.mdBig.Write(R[:c.params.n])
	c.mdBig.Write(c.pk.seed[:c.params.n])
	c.mdBig.Write(c.pk.root[:c.params.n])
	c.mdBig.Write(mPrefix)
	c.mdBig.Write(M)
	c.mdBig.Sum(buf[:0])
	mgf1([][]byte{R[:c.params.n], c.pk.seed[:c.params.n], buf[:c.mdBig.Size()]}, c.mdBig, out[:c.params.m])
}

func (sha2Hash) prf(c *hashCtx, addr address, out []byte) {
	var zeros [128]byte
	c.md.Reset()
	c.md.Write(c.pk.seed[:c.params.n])
	c.md.Write(zeros[:64-c.params.n])
	c.md.Write(addr.bytes())
	c.md.Write(c.sk.seed[:c.params.n])
	c.md.Sum(zeros[:0])
	copy(out, zeros[:c.params.n])
	// The full digest is a secret WOTS+/FORS value; don't leave it on the stack.
	clear(zeros[:])
}

func (sha2Hash) prfMsg(c *hashCtx, optRand, mPrefix, m, out []byte) {
	var buf [128]byte
	mac := hmac.New(c.mdBigFunc, c.sk.prf[:c.params.n])
	mac.Write(optRand)
	mac.Write(mPrefix)
	mac.Write(m)
	mac.Sum(buf[:0])
	copy(out, buf[:c.params.n])
	// Only the first n bytes are published as R.
	clear(buf[:])
}

// mgf1 implements MGF1 (Mask Generation Function 1) from PKCS#1
func mgf1(seeds [][]byte, h hash.Hash, out []byte) {
	var counter uint32
	var buf [128]byte
	size := h.Size()
	maskLen := len(out)
	for i := 0; i < maskLen; i += size {
		h.Reset()
		for _, seed := range seeds {
			h.Write(seed)
		}
		h.Write([]byte{byte(counter >> 24), byte(counter >> 16), byte(counter >> 8), byte(counter)})
		h.Sum(buf[:0])
		copy(out[i:], buf[:size])
		counter++
	}
}

// initKeyHash selects the (stateless) hash function family and address format
// for a key based on its parameter set.
func initKeyHash(params *paramSet, pk *PublicKey) {
	if params.isShake {
		pk.h = shakeHash{}
		pk.newAddr = func() address { return &adrs32{} }
	} else {
		pk.h = sha2Hash{}
		pk.newAddr = func() address { return &adrs22{} }
	}
}
