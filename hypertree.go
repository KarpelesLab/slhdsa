package slhdsa

import "crypto/subtle"

// Hypertree implementation as specified in FIPS 205.
// A hypertree is a tree of XMSS trees used to sign FORS public keys.

// htSign generates a hypertree signature.
// FIPS 205 Algorithm 12: ht_sign
func (c *hashCtx) htSign(pkFors []byte, treeIdx uint64, leafIdx uint32, sig []byte) {
	addr := c.newAddr()

	sigLenPerLayer := (c.params.hPrime + c.params.len) * c.params.n
	mask := c.params.leafIdxMask()

	var rootBuf [maxN]byte
	root := rootBuf[:c.params.n]
	copy(root, pkFors)

	tmpBuf := make([]byte, c.params.n*c.params.len)

	for j := range c.params.d {
		addr.setLayerAddress(j)
		addr.setTreeAddress(treeIdx)
		c.xmssSign(root, tmpBuf, leafIdx, addr, sig)

		if j < c.params.d-1 {
			c.xmssPkFromSig(leafIdx, sig, root, tmpBuf, addr, root)
			leafIdx = uint32(treeIdx & mask)
			treeIdx >>= c.params.hPrime
			sig = sig[sigLenPerLayer:]
		}
	}
}

// htVerify verifies a hypertree signature.
// FIPS 205 Algorithm 13: ht_verify
func (c *hashCtx) htVerify(pkFors []byte, sig []byte, treeIdx uint64, leafIdx uint32) bool {
	addr := c.newAddr()

	sigLenPerLayer := (c.params.hPrime + c.params.len) * c.params.n
	mask := c.params.leafIdxMask()

	var rootBuf [maxN]byte
	root := rootBuf[:c.params.n]
	copy(root, pkFors)

	tmpBuf := make([]byte, c.params.n*c.params.len)

	for j := range c.params.d {
		addr.setLayerAddress(j)
		addr.setTreeAddress(treeIdx)
		c.xmssPkFromSig(leafIdx, sig, root, tmpBuf, addr, root)

		leafIdx = uint32(treeIdx & mask)
		treeIdx >>= c.params.hPrime
		sig = sig[sigLenPerLayer:]
	}

	return subtle.ConstantTimeCompare(c.pk.root[:c.params.n], root) == 1
}
