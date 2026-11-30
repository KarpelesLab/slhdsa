package slhdsa

import (
	"crypto"
	"errors"
	"io"
)

// Options contains signing and verification options for SLH-DSA.
// It implements crypto.SignerOpts.
type Options struct {
	// Context is an optional domain separation string (max 255 bytes).
	Context []byte

	// Hash selects the variant. Zero selects pure SLH-DSA, which signs the
	// message itself. Any other value selects HashSLH-DSA (pre-hash), and
	// the message passed to Sign or VerifyWithOptions must then be the
	// digest of the message under that hash function. SignMessage is the
	// exception: it always takes the message itself and computes the digest.
	//
	// The allowed functions are crypto.SHA224, crypto.SHA256, crypto.SHA384,
	// crypto.SHA512, crypto.SHA512_224, crypto.SHA512_256, crypto.SHA3_224,
	// crypto.SHA3_256, crypto.SHA3_384, crypto.SHA3_512, and this package's
	// SHAKE128 (32-byte digest) and SHAKE256 (64-byte digest).
	Hash crypto.Hash
}

// HashFunc returns o.Hash, or 0 (pure SLH-DSA) if o is nil.
func (o *Options) HashFunc() crypto.Hash {
	if o == nil {
		return 0
	}
	return o.Hash
}

// Sign implements crypto.Signer. It signs the message with the private key.
//
// If opts is nil or opts.HashFunc() is 0, Sign uses pure SLH-DSA and message
// is the message itself. Otherwise Sign uses HashSLH-DSA and message must be
// the digest of the message under opts.HashFunc(); see Options.Hash for the
// allowed functions. To have the message hashed for you, use SignMessage.
// Use &Options{Context: ctx} for domain separation.
//
// If rand is nil, signing is deterministic. If rand is provided, it supplies
// entropy for hedged signing which may help against side-channel attacks.
//
// Sign returns an error if sk is nil, the zero value, or has been destroyed.
func (sk *PrivateKey) Sign(rand io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	if sk == nil || sk.params == nil {
		return nil, errUninitializedKey
	}
	if sk.destroyed {
		return nil, errDestroyedKey
	}

	var context []byte
	var h crypto.Hash
	if opts != nil {
		h = opts.HashFunc()
	}
	if o, ok := opts.(*Options); ok && o != nil {
		context = o.Context
	}

	// Validate before consuming entropy.
	var buf [maxPrefixLen]byte
	if _, err := messagePrefix(&buf, context, h, message); err != nil {
		return nil, err
	}

	var optRand []byte
	if rand != nil {
		optRand = make([]byte, sk.params.n)
		if _, err := io.ReadFull(rand, optRand); err != nil {
			return nil, err
		}
	}

	return sk.sign(message, context, h, optRand)
}

// SignMessage implements crypto.MessageSigner. Unlike Sign, it always takes
// the message itself, never a digest.
//
// If opts is nil or opts.HashFunc() is 0, SignMessage uses pure SLH-DSA and
// is identical to Sign. Otherwise it uses HashSLH-DSA: it hashes message with
// opts.HashFunc() (see Options.Hash for the allowed functions, which include
// this package's SHAKE128 and SHAKE256) and signs the resulting digest. The
// signature is the one Sign produces when given that digest, and it verifies
// with VerifyWithOptions given the digest and the same options.
//
// If rand is nil, signing is deterministic. If rand is provided, it supplies
// entropy for hedged signing which may help against side-channel attacks.
func (sk *PrivateKey) SignMessage(rand io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	if sk == nil || sk.params == nil {
		return nil, errUninitializedKey
	}
	if sk.destroyed {
		return nil, errDestroyedKey
	}
	if opts == nil || opts.HashFunc() == 0 {
		return sk.Sign(rand, message, opts)
	}
	if o, ok := opts.(*Options); ok && o != nil && len(o.Context) > maxContextLen {
		// Fail before hashing the message.
		return nil, errContextTooLong
	}
	digest, err := preHash(opts.HashFunc(), message)
	if err != nil {
		return nil, err
	}
	return sk.Sign(rand, digest, opts)
}

// sign is the internal signing function. For pure SLH-DSA (h == 0) message
// is M; for HashSLH-DSA it is PH(M).
// FIPS 205 Algorithm 22 (slh_sign) and Algorithm 23 (hash_slh_sign)
func (sk *PrivateKey) sign(message, context []byte, h crypto.Hash, rand []byte) ([]byte, error) {
	if len(rand) > 0 && len(rand) != int(sk.params.n) {
		return nil, errors.New("slhdsa: random bytes must be nil or n bytes")
	}

	var buf [maxPrefixLen]byte
	mPrefix, err := messagePrefix(&buf, context, h, message)
	if err != nil {
		return nil, err
	}

	return sk.signInternal(mPrefix, message, rand)
}

// signInternal implements the internal signing algorithm.
// FIPS 205 Algorithm 19: slh_sign_internal
func (sk *PrivateKey) signInternal(mPrefix, message, optRand []byte) ([]byte, error) {
	c := newHashCtx(&sk.PublicKey, sk)
	defer c.wipe()

	sig := make([]byte, sk.params.sigSize)

	// Generate randomizer R
	if len(optRand) == 0 {
		// Deterministic: use PK.seed as randomizer
		optRand = sk.PublicKey.seed[:sk.params.n]
	}
	c.h.prfMsg(c, optRand, mPrefix, message, sig)

	R := sig[:sk.params.n]
	sigRest := sig[sk.params.n:]

	// Compute message digest
	var digest [maxM]byte
	c.h.hMsg(c, R, mPrefix, message, digest[:])

	// Extract indices from digest
	mdLen := sk.params.mdLen()
	md := digest[:mdLen]

	remaining := digest[mdLen:]
	treeIdxLen := sk.params.treeIdxLen()
	leafIdxLen := sk.params.leafIdxLen()

	treeIdx := toInt(remaining[:treeIdxLen]) & sk.params.treeIdxMask()
	remaining = remaining[treeIdxLen:]
	leafIdx := uint32(toInt(remaining[:leafIdxLen]) & sk.params.leafIdxMask())

	// Sign with FORS
	addr := c.newAddr()
	addr.setTreeAddress(treeIdx)
	addr.setTypeAndClear(adrsFORSTree)
	addr.setKeyPairAddress(leafIdx)

	c.forsSign(md, addr, sigRest)

	// Compute FORS public key
	var pkFors [maxN]byte
	sigRest = c.forsPkFromSig(md, sigRest, addr, pkFors[:])

	// Sign with hypertree
	c.htSign(pkFors[:sk.params.n], treeIdx, leafIdx, sigRest)

	// Defence in depth: never release a signature that does not verify under
	// our own public key (e.g. after a hardware fault or memory corruption).
	// This costs one verification, which is small next to signing. It cannot
	// detect every fault: a corrupted subtree that is then signed correctly
	// by the layer above still yields a verifying signature.
	if !c.verify(sig, mPrefix, message) {
		clear(sig)
		return nil, errors.New("slhdsa: internal error: produced signature does not verify")
	}

	return sig, nil
}

// Verify verifies a pure SLH-DSA signature.
//
// The context parameter must match what was used during signing.
// Verify returns false if pk is nil or the zero value.
//
// FIPS 205 Algorithm 24: slh_verify
func (pk *PublicKey) Verify(signature, message, context []byte) bool {
	return pk.verify(signature, message, context, 0)
}

// VerifyWithOptions verifies a pure SLH-DSA or HashSLH-DSA signature.
//
// opts must match what was used during signing; nil means pure SLH-DSA with
// an empty context. If opts.Hash is not 0, message must be the digest of the
// message under opts.Hash.
//
// FIPS 205 Algorithm 24 (slh_verify) and Algorithm 25 (hash_slh_verify)
func (pk *PublicKey) VerifyWithOptions(signature, message []byte, opts *Options) bool {
	var context []byte
	var h crypto.Hash
	if opts != nil {
		context = opts.Context
		h = opts.Hash
	}
	return pk.verify(signature, message, context, h)
}

func (pk *PublicKey) verify(signature, message, context []byte, h crypto.Hash) bool {
	if pk == nil || pk.params == nil {
		return false
	}
	var buf [maxPrefixLen]byte
	mPrefix, err := messagePrefix(&buf, context, h, message)
	if err != nil {
		return false
	}
	return pk.verifyInternal(signature, mPrefix, message)
}

// verifyInternal implements the internal verification algorithm.
// FIPS 205 Algorithm 20: slh_verify_internal
func (pk *PublicKey) verifyInternal(sig, mPrefix, message []byte) bool {
	return newHashCtx(pk, nil).verify(sig, mPrefix, message)
}

// verify is the body of slh_verify_internal, run in the hashing context c.
// It only uses the public key.
func (c *hashCtx) verify(sig, mPrefix, message []byte) bool {
	pk := c.pk
	if len(sig) != pk.params.sigSize {
		return false
	}
	R := sig[:pk.params.n]
	sigRest := sig[pk.params.n:]

	// Compute message digest
	var digest [maxM]byte
	c.h.hMsg(c, R, mPrefix, message, digest[:])

	// Extract indices from digest
	mdLen := pk.params.mdLen()
	md := digest[:mdLen]

	remaining := digest[mdLen:]
	treeIdxLen := pk.params.treeIdxLen()
	leafIdxLen := pk.params.leafIdxLen()

	treeIdx := toInt(remaining[:treeIdxLen]) & pk.params.treeIdxMask()
	remaining = remaining[treeIdxLen:]
	leafIdx := uint32(toInt(remaining[:leafIdxLen]) & pk.params.leafIdxMask())

	// Verify FORS signature
	addr := c.newAddr()
	addr.setTreeAddress(treeIdx)
	addr.setTypeAndClear(adrsFORSTree)
	addr.setKeyPairAddress(leafIdx)

	var pkFors [maxN]byte
	sigRest = c.forsPkFromSig(md, sigRest, addr, pkFors[:])

	// Verify hypertree signature
	return c.htVerify(pkFors[:pk.params.n], sigRest, treeIdx, leafIdx)
}

// toInt converts a big-endian byte slice to uint64
func toInt(b []byte) uint64 {
	var ret uint64
	for _, v := range b {
		ret = ret<<8 | uint64(v)
	}
	return ret
}
