package slhdsa

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
)

// hardeningKey generates a key for the given parameter set.
func hardeningKey(t *testing.T, p Params) *PrivateKey {
	t.Helper()
	sk, err := GenerateKey(rand.Reader, p)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	return sk
}

// failReader fails the test when read from.
type failReader struct{ t *testing.T }

func (r failReader) Read([]byte) (int, error) {
	r.t.Error("entropy was read before the arguments were validated")
	return 0, bytes.ErrTooLarge
}

// TestSignMessageHashesMessage checks that SignMessage takes the unhashed
// message (crypto.MessageSigner semantics) and pre-hashes it itself (A1).
func TestSignMessageHashesMessage(t *testing.T) {
	hashes := []struct {
		name string
		h    crypto.Hash
		sum  func([]byte) []byte
	}{
		{"SHA256", crypto.SHA256, func(m []byte) []byte { d := sha256.Sum256(m); return d[:] }},
		{"SHA512", crypto.SHA512, func(m []byte) []byte { d := sha512.Sum512(m); return d[:] }},
		{"SHA3-256", crypto.SHA3_256, func(m []byte) []byte { d := sha3.Sum256(m); return d[:] }},
		{"SHAKE128", SHAKE128, func(m []byte) []byte { return sha3.SumSHAKE128(m, 32) }},
		{"SHAKE256", SHAKE256, func(m []byte) []byte { return sha3.SumSHAKE256(m, 64) }},
	}
	// The lengths include the digest sizes of the functions above, which
	// Sign would accept as digests.
	lengths := []int{0, 1, 31, 32, 33, 64, 1000}

	for _, p := range []Params{SHA2_128f, SHAKE_128f} {
		sk := hardeningKey(t, p)
		pk := sk.Public().(*PublicKey)
		for _, hc := range hashes {
			t.Run(p.String()+"/"+hc.name, func(t *testing.T) {
				for _, n := range lengths {
					msg := make([]byte, n)
					rand.Read(msg)
					opts := &Options{Context: []byte("ctx"), Hash: hc.h}

					sig, err := sk.SignMessage(nil, msg, opts)
					if err != nil {
						t.Fatalf("len %d: SignMessage: %v", n, err)
					}
					digest := hc.sum(msg)
					if !pk.VerifyWithOptions(sig, digest, opts) {
						t.Fatalf("len %d: signature does not verify against PH(message)", n)
					}

					// It must be the signature Sign makes for the digest.
					want, err := sk.Sign(nil, digest, opts)
					if err != nil {
						t.Fatalf("len %d: Sign: %v", n, err)
					}
					if !bytes.Equal(sig, want) {
						t.Fatalf("len %d: SignMessage(m) != Sign(PH(m))", n)
					}

					// The message must not have been treated as a digest.
					if len(msg) == len(digest) && pk.VerifyWithOptions(sig, msg, opts) {
						t.Fatalf("len %d: message was signed as if it were a digest", n)
					}
				}
			})
		}
	}
}

// TestSignMessagePure checks that SignMessage without a pre-hash is pure
// SLH-DSA, identical to Sign.
func TestSignMessagePure(t *testing.T) {
	sk := hardeningKey(t, SHAKE_128f)
	pk := sk.Public().(*PublicKey)
	msg := make([]byte, 32)
	rand.Read(msg)

	for _, opts := range []crypto.SignerOpts{nil, (*Options)(nil), &Options{}, crypto.Hash(0)} {
		sig, err := sk.SignMessage(nil, msg, opts)
		if err != nil {
			t.Fatalf("SignMessage(%#v): %v", opts, err)
		}
		if !pk.Verify(sig, msg, nil) {
			t.Fatalf("SignMessage(%#v): pure signature does not verify", opts)
		}
	}

	ctx := []byte("context")
	sig, err := sk.SignMessage(nil, msg, &Options{Context: ctx})
	if err != nil {
		t.Fatal(err)
	}
	want, _ := sk.Sign(nil, msg, &Options{Context: ctx})
	if !bytes.Equal(sig, want) || !pk.Verify(sig, msg, ctx) {
		t.Fatal("SignMessage with a context differs from Sign")
	}
}

// TestSignMessageGenericOpts checks SignMessage with a plain crypto.Hash as
// the options, the way a generic crypto.SignMessage caller passes them.
func TestSignMessageGenericOpts(t *testing.T) {
	sk := hardeningKey(t, SHA2_128f)
	pk := sk.Public().(*PublicKey)
	msg := []byte("exactly thirty-two bytes long!!!")
	if len(msg) != 32 {
		t.Fatal("bad test message")
	}

	sig, err := sk.SignMessage(rand.Reader, msg, crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(msg)
	if !pk.VerifyWithOptions(sig, digest[:], &Options{Hash: crypto.SHA256}) {
		t.Fatal("signature does not verify against SHA-256(message)")
	}
	if pk.VerifyWithOptions(sig, msg, &Options{Hash: crypto.SHA256}) {
		t.Fatal("32-byte message was signed as if it were a SHA-256 digest")
	}
}

// TestSignMessageErrors checks that SignMessage rejects bad options without
// reading entropy.
func TestSignMessageErrors(t *testing.T) {
	sk := hardeningKey(t, SHA2_128f)
	msg := []byte("message")

	for _, h := range []crypto.Hash{crypto.SHA1, crypto.MD5, crypto.BLAKE2b_256, SHAKE256 + 1} {
		if _, err := sk.SignMessage(failReader{t}, msg, h); err == nil {
			t.Errorf("SignMessage accepted unsupported pre-hash %d", h)
		}
	}
	long := make([]byte, 256)
	if _, err := sk.SignMessage(failReader{t}, msg, &Options{Context: long, Hash: crypto.SHA256}); err == nil {
		t.Error("SignMessage accepted a 256-byte context")
	}
}

// TestPreHashMatchesTable checks that preHash supports exactly the functions
// in preHashes, with the digest sizes messagePrefix expects.
func TestPreHashMatchesTable(t *testing.T) {
	for h, info := range preHashes {
		d, err := preHash(h, []byte("abc"))
		if err != nil {
			t.Errorf("preHash(%d): %v", h, err)
			continue
		}
		if len(d) != info.size {
			t.Errorf("preHash(%d): %d bytes, want %d", h, len(d), info.size)
		}
		if h < SHAKE128 && h.Available() {
			hh := h.New()
			hh.Write([]byte("abc"))
			if !bytes.Equal(d, hh.Sum(nil)) {
				t.Errorf("preHash(%d) differs from crypto.Hash(%d).New()", h, h)
			}
		}
	}
}

// TestForgedParamsRejected checks that only the defined parameter sets are
// accepted when creating keys (A2).
func TestForgedParamsRejected(t *testing.T) {
	for name, p := range map[string]Params{
		"zero":       0,
		"past last":  SHAKE_256f + 1,
		"max":        255,
		"conversion": Params(100),
	} {
		t.Run(name, func(t *testing.T) {
			if p.Valid() {
				t.Error("Valid reports true")
			}
			if p.SignatureSize() != 0 || p.PublicKeySize() != 0 || p.PrivateKeySize() != 0 {
				t.Error("sizes of an undefined parameter set are not zero")
			}
			_ = p.String() // must not panic
			if sk, err := GenerateKey(rand.Reader, p); err == nil || sk != nil {
				t.Error("GenerateKey accepted the params")
			}
			if sk, err := p.GenerateKey(rand.Reader); err == nil || sk != nil {
				t.Error("Params.GenerateKey accepted the params")
			}
			for _, n := range []int{0, 32, 64, 128} {
				b := make([]byte, n)
				if pk, err := NewPublicKey(p, b[:n/2]); err == nil || pk != nil {
					t.Errorf("NewPublicKey accepted the params with %d key bytes", n/2)
				}
				if sk, err := NewPrivateKey(p, b); err == nil || sk != nil {
					t.Errorf("NewPrivateKey accepted the params with %d key bytes", n)
				}
			}
		})
	}
}

// TestParamsTable checks the internal parameter table against the exported
// constants.
func TestParamsTable(t *testing.T) {
	if len(paramSets) != 12 || int(SHAKE_256f) != len(paramSets) {
		t.Fatalf("paramSets has %d entries, last constant is %d", len(paramSets), SHAKE_256f)
	}
	names := map[Params]string{
		SHA2_128s: "SLH-DSA-SHA2-128s", SHA2_128f: "SLH-DSA-SHA2-128f",
		SHA2_192s: "SLH-DSA-SHA2-192s", SHA2_192f: "SLH-DSA-SHA2-192f",
		SHA2_256s: "SLH-DSA-SHA2-256s", SHA2_256f: "SLH-DSA-SHA2-256f",
		SHAKE_128s: "SLH-DSA-SHAKE-128s", SHAKE_128f: "SLH-DSA-SHAKE-128f",
		SHAKE_192s: "SLH-DSA-SHAKE-192s", SHAKE_192f: "SLH-DSA-SHAKE-192f",
		SHAKE_256s: "SLH-DSA-SHAKE-256s", SHAKE_256f: "SLH-DSA-SHAKE-256f",
	}
	if len(names) != len(paramSets) {
		t.Fatalf("%d distinct constants, want %d", len(names), len(paramSets))
	}
	for p, name := range names {
		ps, err := checkParams(p)
		if err != nil {
			t.Errorf("checkParams(%d): %v", p, err)
			continue
		}
		if ps.id != p || ps.name != name || p.String() != name || !p.Valid() {
			t.Errorf("table entry for %s is {id: %d, name: %s}", name, ps.id, ps.name)
		}
		if got, ok := ParamsByName(name); !ok || got != p {
			t.Errorf("ParamsByName(%s) = %d, %v", name, got, ok)
		}
		if p.SignatureSize() != ps.sigSize || p.PublicKeySize() != int(2*ps.n) || p.PrivateKeySize() != int(4*ps.n) {
			t.Errorf("%s: inconsistent sizes", name)
		}
		if ps.isShake != (p >= SHAKE_128s) {
			t.Errorf("%s: isShake = %v", name, ps.isShake)
		}
	}
	if p, ok := ParamsByName("SLH-DSA-SHA2-128x"); ok || p != 0 {
		t.Errorf("ParamsByName of an unknown name = %d, %v", p, ok)
	}
}

// TestKeyParams checks that keys report the parameter set they were made with.
func TestKeyParams(t *testing.T) {
	for _, p := range []Params{SHA2_128f, SHAKE_128f} {
		sk := hardeningKey(t, p)
		pk, err := NewPublicKey(p, sk.PublicKey.Bytes())
		if err != nil {
			t.Fatal(err)
		}
		if sk.Params() != p || pk.Params() != p {
			t.Error("Params() does not return the parameter set of the key")
		}
	}
}

// TestEqualInterfaces checks that the Equal methods have the signatures the
// standard library key types use, and reject values of other types.
func TestEqualInterfaces(t *testing.T) {
	sk := hardeningKey(t, SHA2_128f)
	var _ interface{ Equal(crypto.PublicKey) bool } = sk.Public().(*PublicKey)
	var _ interface{ Equal(crypto.PrivateKey) bool } = sk

	sk2, err := NewPrivateKey(SHA2_128f, sk.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if !sk.Equal(sk2) || !sk.Equal(crypto.PrivateKey(sk2)) {
		t.Error("equal private keys reported as different")
	}
	other := hardeningKey(t, SHA2_128f)
	if sk.Equal(other) {
		t.Error("different private keys reported as equal")
	}
	for _, x := range []crypto.PrivateKey{nil, (*PrivateKey)(nil), *sk, sk.Public(), sk.Bytes(), "key"} {
		if sk.Equal(x) {
			t.Errorf("Equal(%T) = true", x)
		}
	}
}

// TestDestroy checks that Destroy clears the secrets and disables the key.
func TestDestroy(t *testing.T) {
	(*PrivateKey)(nil).Destroy() // must not panic

	for _, p := range []Params{SHA2_128f, SHAKE_128f} {
		sk := hardeningKey(t, p)
		same, err := NewPrivateKey(p, sk.Bytes())
		if err != nil {
			t.Fatal(err)
		}
		pub := sk.Public().(*PublicKey)
		pubBytes := pub.Bytes()
		msg := []byte("message")
		sig, err := sk.Sign(nil, msg, nil)
		if err != nil {
			t.Fatal(err)
		}

		sk.Destroy()
		sk.Destroy() // idempotent

		if sk.seed != [maxN]byte{} || sk.prf != [maxN]byte{} {
			t.Error("secret key material was not cleared")
		}
		if s, err := sk.Sign(nil, msg, nil); err == nil || s != nil {
			t.Error("Sign succeeded on a destroyed key")
		}
		if s, err := sk.Sign(rand.Reader, make([]byte, 32), crypto.SHA256); err == nil || s != nil {
			t.Error("pre-hash Sign succeeded on a destroyed key")
		}
		if s, err := sk.SignMessage(nil, msg, crypto.SHA256); err == nil || s != nil {
			t.Error("SignMessage succeeded on a destroyed key")
		}
		if sk.Bytes() != nil {
			t.Error("Bytes returned data for a destroyed key")
		}
		if sk.Equal(sk) || sk.Equal(same) || same.Equal(sk) {
			t.Error("destroyed key compares equal")
		}
		if sk.Params() != p {
			t.Error("Params changed after Destroy")
		}
		if !bytes.Equal(pub.Bytes(), pubBytes) || !pub.Verify(sig, msg, nil) {
			t.Error("public key is not usable after Destroy")
		}
	}
}

// TestZeroValueKeys checks that nil and zero-value keys fail cleanly instead
// of panicking (A3).
func TestZeroValueKeys(t *testing.T) {
	good := hardeningKey(t, SHA2_128f)
	goodPub := good.Public().(*PublicKey)
	msg := []byte("message")
	sig, err := good.Sign(nil, msg, nil)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(msg)

	var zeroPub PublicKey
	for name, pk := range map[string]*PublicKey{"nil": nil, "zero": &zeroPub, "new": new(PublicKey)} {
		t.Run("PublicKey/"+name, func(t *testing.T) {
			for _, s := range [][]byte{nil, {}, sig} {
				if pk.Verify(s, msg, nil) {
					t.Error("Verify returned true")
				}
				if pk.VerifyWithOptions(s, msg, nil) {
					t.Error("VerifyWithOptions returned true")
				}
				if pk.VerifyWithOptions(s, digest[:], &Options{Hash: crypto.SHA256}) {
					t.Error("VerifyWithOptions with a pre-hash returned true")
				}
			}
			if b := pk.Bytes(); b != nil {
				t.Errorf("Bytes = %x, want nil", b)
			}
			if p := pk.Params(); p != 0 {
				t.Errorf("Params = %v, want 0", p)
			}
			if pk.Equal(pk) || pk.Equal(goodPub) || goodPub.Equal(pk) {
				t.Error("Equal returned true")
			}
			if pk.Equal(nil) || pk.Equal((*PublicKey)(nil)) || pk.Equal(&PublicKey{}) || pk.Equal(good) {
				t.Error("Equal returned true")
			}
		})
	}
	if goodPub.Equal(nil) || goodPub.Equal((*PublicKey)(nil)) || goodPub.Equal(&PublicKey{}) || goodPub.Equal(*goodPub) {
		t.Error("PublicKey.Equal returned true for a nil, zero or non-pointer key")
	}
	if (&PublicKey{}).Equal(&PublicKey{}) {
		t.Error("zero-value public keys compare equal")
	}
	if !goodPub.Equal(goodPub) {
		t.Error("PublicKey.Equal is false for the same key")
	}

	var zeroPriv PrivateKey
	for name, sk := range map[string]*PrivateKey{"nil": nil, "zero": &zeroPriv, "new": new(PrivateKey)} {
		t.Run("PrivateKey/"+name, func(t *testing.T) {
			for _, opts := range []crypto.SignerOpts{nil, &Options{}, crypto.SHA256, &Options{Hash: crypto.SHA256}} {
				if s, err := sk.Sign(failReader{t}, digest[:], opts); err == nil || s != nil {
					t.Errorf("Sign(%#v) succeeded", opts)
				}
				if s, err := sk.SignMessage(failReader{t}, msg, opts); err == nil || s != nil {
					t.Errorf("SignMessage(%#v) succeeded", opts)
				}
			}
			if b := sk.Bytes(); b != nil {
				t.Errorf("Bytes returned %d bytes, want nil", len(b))
			}
			if p := sk.Params(); p != 0 {
				t.Errorf("Params = %v, want 0", p)
			}
			if sk.Equal(sk) || sk.Equal(nil) || sk.Equal(&PrivateKey{}) || sk.Equal(good) || good.Equal(sk) {
				t.Error("Equal returned true")
			}
		})
	}
	if good.Equal(nil) || good.Equal(&PrivateKey{}) {
		t.Error("PrivateKey.Equal returned true for a nil or zero key")
	}
	if !good.Equal(good) {
		t.Error("PrivateKey.Equal is false for the same key")
	}

	// The zero-value public key embedded in a zero-value private key.
	if zeroPriv.Public().(*PublicKey).Verify(sig, msg, nil) {
		t.Error("Verify returned true for the public half of a zero-value private key")
	}
}

// TestGenerateKeyNilRand checks that a nil random source selects
// crypto/rand.Reader (A3).
func TestGenerateKeyNilRand(t *testing.T) {
	sk1, err := GenerateKey(nil, SHAKE_128f)
	if err != nil {
		t.Fatalf("GenerateKey(nil): %v", err)
	}
	sk2, err := SHAKE_128f.GenerateKey(nil)
	if err != nil {
		t.Fatalf("Params.GenerateKey(nil): %v", err)
	}
	if sk1.Equal(sk2) || bytes.Equal(sk1.Bytes(), sk2.Bytes()) {
		t.Fatal("two generated keys are identical")
	}
	n := int(SHAKE_128f.set().n)
	b := sk1.Bytes()
	zero := make([]byte, n)
	for i := 0; i < 4; i++ {
		if bytes.Equal(b[i*n:(i+1)*n], zero) {
			t.Errorf("key component %d is all zero", i)
		}
	}
	msg := []byte("message")
	sig, err := sk1.Sign(nil, msg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !sk1.PublicKey.Verify(sig, msg, nil) {
		t.Error("signature from a key generated with a nil reader does not verify")
	}
	if _, err := GenerateKey(nil, 0); err == nil {
		t.Error("GenerateKey(nil, 0) succeeded")
	}
}

// TestPrivateKeyFormatRedacted checks that formatting a private key does not
// print SK.seed or SK.prf (A4).
func TestPrivateKeyFormatRedacted(t *testing.T) {
	type holder struct {
		Name string
		Ptr  *PrivateKey
		Val  PrivateKey
	}

	for _, p := range []Params{SHA2_128f, SHAKE_256f} {
		sk := hardeningKey(t, p)
		n := int(p.set().n)
		seed, prf := sk.seed[:n], sk.prf[:n]

		// Renderings of the secrets that reflection-based printing would
		// produce: hex in both cases, and decimal byte lists with the
		// separators of %v and %#v. Half of each secret is enough to match.
		var secrets []string
		for _, b := range [][]byte{seed, prf, seed[:n/2], seed[n/2:], prf[:n/2], prf[n/2:]} {
			dec := fmt.Sprintf("%v", b)
			goDec := fmt.Sprintf("%#v", [maxN]byte(append(b[:len(b):len(b)], make([]byte, maxN-len(b))...)))
			secrets = append(secrets,
				hex.EncodeToString(b),
				strings.ToUpper(hex.EncodeToString(b)),
				fmt.Sprintf("% x", b),
				fmt.Sprintf("% X", b),
				dec[1:len(dec)-1],
				fmt.Sprintf("%q", b),
			)
			if i := strings.Index(goDec, "{"); i >= 0 {
				j := i + 1 + len(b)*4
				if j > len(goDec) {
					j = len(goDec)
				}
				secrets = append(secrets, goDec[i+1:j])
			}
		}

		values := map[string]any{
			"pointer":        sk,
			"value":          *sk,
			"pointerpointer": &sk,
			"slice":          []*PrivateKey{sk},
			"valueslice":     []PrivateKey{*sk},
			"map":            map[string]*PrivateKey{"k": sk},
			"struct":         holder{"h", sk, *sk},
			"structpointer":  &holder{"h", sk, *sk},
			"signer":         crypto.Signer(sk),
		}
		verbs := []string{"%v", "%+v", "%#v", "%x", "%X", "% x", "%s", "%q", "%d", "%o", "%b", "%c", "%U", "%T"}

		check := func(what, out string) {
			t.Helper()
			for _, s := range secrets {
				if len(s) >= 16 && strings.Contains(out, s) {
					t.Errorf("%s: %s leaks secret key material", p, what)
					return
				}
			}
		}
		for name, v := range values {
			for _, verb := range verbs {
				check(name+" "+verb, fmt.Sprintf(verb, v))
			}
			check(name+" Sprint", fmt.Sprint(v))
			check(name+" Sprintln", fmt.Sprintln(v))
			check(name+" error", fmt.Errorf("key %v: %w", v, errDigestLength).Error())
		}

		for _, verb := range []string{"%v", "%+v", "%#v", "%x", "%s"} {
			for name, v := range map[string]any{"pointer": sk, "value": *sk} {
				out := fmt.Sprintf(verb, v)
				if !strings.Contains(out, p.String()) || !strings.Contains(out, "redacted") {
					t.Errorf("%s: %s %s = %q, want the parameter set name and a redaction marker", p, name, verb, out)
				}
			}
		}

		// Sanity check of the test itself: printing the raw fields is caught.
		leaks := 0
		for _, verb := range []string{"%v", "%+v", "%#v", "%x", "%X", "%s", "%q", "%d"} {
			out := fmt.Sprintf(verb, struct{ a, b [maxN]byte }{sk.seed, sk.prf})
			for _, s := range secrets {
				if len(s) >= 16 && strings.Contains(out, s) {
					leaks++
					break
				}
			}
		}
		if leaks < 6 {
			t.Errorf("%s: leak detection only caught %d of 8 raw renderings", p, leaks)
		}
	}

	// Nil and zero-value keys must format without panicking.
	var nilKey *PrivateKey
	for _, verb := range []string{"%v", "%+v", "%#v", "%x", "%s"} {
		if out := fmt.Sprintf(verb, nilKey); strings.Contains(out, "PANIC") {
			t.Errorf("nil key with %s: %q", verb, out)
		}
		if out := fmt.Sprintf(verb, &PrivateKey{}); !strings.Contains(out, "redacted") {
			t.Errorf("zero key with %s: %q", verb, out)
		}
	}
}

// TestNewPrivateKeyRootMismatch checks the error path of NewPrivateKey on
// which the secret copies are cleared (A5): no key may be returned, and the
// caller's buffer must be left alone.
func TestNewPrivateKeyRootMismatch(t *testing.T) {
	for _, p := range []Params{SHA2_128f, SHAKE_128f} {
		good := hardeningKey(t, p)
		n := int(p.set().n)

		// SK.prf (bytes n to 2n) does not enter the root computation.
		for _, pos := range []int{0, n - 1, 2 * n, 3 * n, 4*n - 1} {
			b := good.Bytes()
			b[pos] ^= 0x01
			in := bytes.Clone(b)
			sk, err := NewPrivateKey(p, b)
			if err == nil || sk != nil {
				t.Errorf("%s: NewPrivateKey accepted a key with byte %d flipped", p, pos)
			}
			if !bytes.Equal(b, in) {
				t.Errorf("%s: NewPrivateKey modified its input", p)
			}
		}

		sk, err := NewPrivateKey(p, good.Bytes())
		if err != nil || !sk.Equal(good) {
			t.Errorf("%s: NewPrivateKey rejected a valid key: %v", p, err)
		}
	}
}
