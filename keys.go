package slhdsa

import (
	"crypto"
	cryptorand "crypto/rand"
	"crypto/subtle"
	"errors"
	"io"
)

// Compile-time interface check
var _ crypto.Signer = (*PrivateKey)(nil)

// PublicKey represents an SLH-DSA public key.
//
// A PublicKey is immutable once created and is safe for concurrent use by
// multiple goroutines.
type PublicKey struct {
	params *paramSet
	seed   [maxN]byte // PK.seed
	root   [maxN]byte // PK.root

	// Stateless hash function family and address constructor for the
	// parameter set. All mutable hash state lives in a per-operation hashCtx.
	h       hashFunc
	newAddr func() address
}

// PrivateKey represents an SLH-DSA private key.
//
// A PrivateKey is immutable once created and is safe for concurrent use by
// multiple goroutines, including concurrent use of the key returned by Public.
// The one exception is Destroy, which must not be called while another
// goroutine is using the key.
type PrivateKey struct {
	PublicKey
	seed      [maxN]byte // SK.seed
	prf       [maxN]byte // SK.prf
	destroyed bool
}

// errUninitializedKey is returned when a nil or zero-value key is used.
var errUninitializedKey = errors.New("slhdsa: uninitialized key")

// errDestroyedKey is returned when a private key is used after Destroy.
var errDestroyedKey = errors.New("slhdsa: private key has been destroyed")

// Params returns the parameter set used by this key.
// It returns the zero Params if pk is nil or the zero value.
func (pk *PublicKey) Params() Params {
	if pk == nil || pk.params == nil {
		return 0
	}
	return pk.params.id
}

// Bytes returns the serialized public key (PK.seed || PK.root).
// It returns nil if pk is nil or the zero value.
func (pk *PublicKey) Bytes() []byte {
	if pk == nil || pk.params == nil {
		return nil
	}
	out := make([]byte, 2*pk.params.n)
	copy(out, pk.seed[:pk.params.n])
	copy(out[pk.params.n:], pk.root[:pk.params.n])
	return out
}

// Equal reports whether pk and other have the same value.
// It implements the crypto.PublicKey interface.
// A nil or zero-value key is not equal to any key.
func (pk *PublicKey) Equal(x crypto.PublicKey) bool {
	other, ok := x.(*PublicKey)
	if !ok || pk == nil || other == nil || pk.params == nil || other.params == nil {
		return false
	}
	if pk.params != other.params {
		return false
	}
	return subtle.ConstantTimeCompare(pk.seed[:pk.params.n], other.seed[:pk.params.n]) == 1 &&
		subtle.ConstantTimeCompare(pk.root[:pk.params.n], other.root[:pk.params.n]) == 1
}

// Params returns the parameter set used by this key.
// It returns the zero Params if sk is nil or the zero value.
func (sk *PrivateKey) Params() Params {
	if sk == nil || sk.params == nil {
		return 0
	}
	return sk.params.id
}

// Bytes returns the serialized private key (SK.seed || SK.prf || PK.seed || PK.root).
// It returns nil if sk is nil, the zero value, or has been destroyed.
func (sk *PrivateKey) Bytes() []byte {
	if sk == nil || sk.params == nil || sk.destroyed {
		return nil
	}
	out := make([]byte, 4*sk.params.n)
	copy(out, sk.seed[:sk.params.n])
	copy(out[sk.params.n:], sk.prf[:sk.params.n])
	copy(out[2*sk.params.n:], sk.PublicKey.seed[:sk.params.n])
	copy(out[3*sk.params.n:], sk.root[:sk.params.n])
	return out
}

// Public returns the public key corresponding to this private key.
// It implements the crypto.Signer interface.
func (sk *PrivateKey) Public() crypto.PublicKey {
	return &sk.PublicKey
}

// Equal reports whether sk and x have the same value.
// It follows the convention of the standard library private key types, so x
// may be any crypto.PrivateKey; it is only equal if it is a *PrivateKey.
// A nil, zero-value or destroyed key is not equal to any key.
func (sk *PrivateKey) Equal(x crypto.PrivateKey) bool {
	other, ok := x.(*PrivateKey)
	if !ok || sk == nil || other == nil || sk.params == nil || other.params == nil {
		return false
	}
	if sk.destroyed || other.destroyed || sk.params != other.params {
		return false
	}
	return subtle.ConstantTimeCompare(sk.seed[:sk.params.n], other.seed[:sk.params.n]) == 1 &&
		subtle.ConstantTimeCompare(sk.prf[:sk.params.n], other.prf[:sk.params.n]) == 1 &&
		sk.PublicKey.Equal(&other.PublicKey)
}

// Destroy overwrites the secret key material (SK.seed and SK.prf) with zeros.
// Afterwards Sign and SignMessage return an error, Bytes returns nil and
// Equal returns false. The public key returned by Public remains usable.
//
// Destroy must not be called while another goroutine is using sk. It is a
// best-effort measure: Go gives no guarantee that copies of the secrets do
// not remain elsewhere in memory, for instance in slices returned by Bytes or
// in copies made by the runtime.
func (sk *PrivateKey) Destroy() {
	if sk == nil {
		return
	}
	clear(sk.seed[:])
	clear(sk.prf[:])
	sk.destroyed = true
}

// GenerateKey generates a new SLH-DSA key pair.
// p must be one of the predefined parameter sets.
// If rand is nil, crypto/rand.Reader is used.
func GenerateKey(rand io.Reader, p Params) (*PrivateKey, error) {
	params, err := checkParams(p)
	if err != nil {
		return nil, err
	}
	if rand == nil {
		rand = cryptorand.Reader
	}

	sk := &PrivateKey{}
	sk.params = params
	initKeyHash(params, &sk.PublicKey)

	// Read random seeds
	if _, err := io.ReadFull(rand, sk.seed[:params.n]); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(rand, sk.prf[:params.n]); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(rand, sk.PublicKey.seed[:params.n]); err != nil {
		return nil, err
	}

	// Compute root
	computeRoot(sk)
	return sk, nil
}

// NewPrivateKey parses a serialized private key.
// The key bytes must be: SK.seed || SK.prf || PK.seed || PK.root
// p must be one of the predefined parameter sets.
func NewPrivateKey(p Params, keyBytes []byte) (*PrivateKey, error) {
	params, err := checkParams(p)
	if err != nil {
		return nil, err
	}
	if len(keyBytes) != int(4*params.n) {
		return nil, errors.New("slhdsa: invalid private key length")
	}

	sk := &PrivateKey{}
	sk.params = params
	initKeyHash(params, &sk.PublicKey)

	copy(sk.seed[:], keyBytes[:params.n])
	copy(sk.prf[:], keyBytes[params.n:2*params.n])
	copy(sk.PublicKey.seed[:], keyBytes[2*params.n:3*params.n])

	// Compute and verify root
	computeRoot(sk)

	if subtle.ConstantTimeCompare(sk.root[:params.n], keyBytes[3*params.n:]) != 1 {
		// Do not leave copies of the secrets behind in the discarded key.
		clear(sk.seed[:])
		clear(sk.prf[:])
		return nil, errors.New("slhdsa: invalid private key (root mismatch)")
	}

	return sk, nil
}

// NewPublicKey parses a serialized public key.
// The key bytes must be: PK.seed || PK.root
// p must be one of the predefined parameter sets.
func NewPublicKey(p Params, keyBytes []byte) (*PublicKey, error) {
	params, err := checkParams(p)
	if err != nil {
		return nil, err
	}
	if len(keyBytes) != int(2*params.n) {
		return nil, errors.New("slhdsa: invalid public key length")
	}

	pk := &PublicKey{}
	pk.params = params
	initKeyHash(params, pk)

	copy(pk.seed[:], keyBytes[:params.n])
	copy(pk.root[:], keyBytes[params.n:])

	return pk, nil
}

// computeRoot computes the root of the top XMSS tree and stores it in sk.
// It must only be called while sk is being constructed.
func computeRoot(sk *PrivateKey) {
	c := newHashCtx(&sk.PublicKey, sk)
	defer c.wipe()
	addr := c.newAddr()
	addr.setLayerAddress(sk.params.d - 1)
	tmpBuf := make([]byte, sk.params.n*sk.params.len)
	c.xmssNode(sk.root[:], tmpBuf, 0, sk.params.hPrime, addr)
}
