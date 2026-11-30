package slhdsa

// FORS (Forest of Random Subsets) implementation
// as specified in FIPS 205.

// forsSign generates a FORS signature on a k*a-bit message digest.
// FIPS 205 Algorithm 16: fors_sign
func (c *hashCtx) forsSign(md []byte, addr address, sig []byte) {
	var indices [maxK]uint32
	base2b(md, c.params.a, indices[:c.params.k])

	twoPowerA := uint32(1 << c.params.a)
	var treeIDTimesTwoPowerA uint32

	for treeID := range c.params.k {
		nodeID := indices[treeID]
		c.forsGenPrivateKey(nodeID+treeIDTimesTwoPowerA, addr, sig)
		sig = sig[c.params.n:]

		// Compute authentication path
		treeOffset := treeIDTimesTwoPowerA
		for j := range c.params.a {
			s := nodeID ^ 1
			c.forsNode(s+treeOffset, j, addr, sig)
			nodeID >>= 1
			treeOffset >>= 1
			sig = sig[c.params.n:]
		}
		treeIDTimesTwoPowerA += twoPowerA
	}
}

// forsPkFromSig computes a FORS public key from a signature.
// FIPS 205 Algorithm 17: fors_pkFromSig
func (c *hashCtx) forsPkFromSig(md, sig []byte, addr address, out []byte) []byte {
	var indices [maxK]uint32
	base2b(md, c.params.a, indices[:c.params.k])

	twoPowerA := uint32(1 << c.params.a)

	var treeIDTimesTwoPowerA uint32
	root := make([]byte, c.params.n*c.params.k)
	rootPtr := root

	for treeID := range c.params.k {
		// Compute leaf from signature
		nodeID := indices[treeID]
		treeIdx := nodeID + treeIDTimesTwoPowerA
		addr.setTreeHeight(0)
		addr.setTreeIndex(treeIdx)
		c.h.f(c, addr, sig, rootPtr)
		sig = sig[c.params.n:]

		// Compute root from leaf and authentication path
		for layer := range c.params.a {
			addr.setTreeHeight(layer + 1)
			if nodeID&1 == 0 {
				treeIdx >>= 1
				addr.setTreeIndex(treeIdx)
				c.h.h(c, addr, rootPtr, sig, rootPtr)
			} else {
				treeIdx = (treeIdx - 1) >> 1
				addr.setTreeIndex(treeIdx)
				c.h.h(c, addr, sig, rootPtr, rootPtr)
			}
			sig = sig[c.params.n:]
			nodeID >>= 1
		}
		treeIDTimesTwoPowerA += twoPowerA
		rootPtr = rootPtr[c.params.n:]
	}

	// Compress roots to get FORS public key
	forsPkAddr := c.newAddr()
	forsPkAddr.clone(addr)
	forsPkAddr.setTypeAndClear(adrsFORSRoots)
	forsPkAddr.copyKeyPairAddress(addr)
	c.h.t(c, forsPkAddr, root, out)

	return sig
}

// forsNode computes a node in a FORS tree.
// FIPS 205 Algorithm 15: fors_node
func (c *hashCtx) forsNode(nodeID, layer uint32, addr address, out []byte) {
	if layer == 0 {
		// Leaf: hash private key value
		c.forsGenPrivateKey(nodeID, addr, out)
		addr.setTreeHeight(0)
		addr.setTreeIndex(nodeID)
		c.h.f(c, addr, out, out)
	} else {
		// Internal node: hash children
		var lnode, rnode [maxN]byte
		c.forsNode(nodeID*2, layer-1, addr, lnode[:])
		c.forsNode(nodeID*2+1, layer-1, addr, rnode[:])

		addr.setTreeHeight(layer)
		addr.setTreeIndex(nodeID)
		c.h.h(c, addr, lnode[:], rnode[:], out)
	}
}

// forsGenPrivateKey generates a FORS private key value.
// FIPS 205 Algorithm 14: fors_skGen
func (c *hashCtx) forsGenPrivateKey(idx uint32, addr address, out []byte) {
	skAddr := c.newAddr()
	skAddr.clone(addr)
	skAddr.setTypeAndClear(adrsFORSPRF)
	skAddr.copyKeyPairAddress(addr)
	skAddr.setTreeIndex(idx)
	c.h.prf(c, skAddr, out)
}

// base2b converts a byte array to base 2^b representation.
// FIPS 205 Algorithm 4: base_2^b
func base2b(in []byte, b uint32, out []uint32) {
	var bits, total uint32
	mask := uint32(1<<b - 1)
	idx := 0

	for i := range out {
		for bits < b {
			total = (total << 8) | uint32(in[idx])
			idx++
			bits += 8
		}
		bits -= b
		out[i] = (total >> bits) & mask
	}
}
