package slhdsa

import (
	"crypto/rand"
	"testing"
)

// TestSignRejectsInconsistentSignature checks that Sign returns an error
// rather than a signature that does not verify. The inconsistency is
// simulated by corrupting PK.root inside the private key after construction,
// which NewPrivateKey would normally reject.
func TestSignRejectsInconsistentSignature(t *testing.T) {
	for _, p := range []*Params{SHA2_128f, SHAKE_128f} {
		t.Run(p.String(), func(t *testing.T) {
			sk, err := GenerateKey(rand.Reader, p)
			if err != nil {
				t.Fatalf("GenerateKey failed: %v", err)
			}
			if _, err := sk.Sign(nil, []byte("message"), nil); err != nil {
				t.Fatalf("Sign failed: %v", err)
			}

			sk.root[0] ^= 1
			sig, err := sk.Sign(nil, []byte("message"), nil)
			if err == nil {
				t.Error("Sign returned no error for a signature that does not verify")
			}
			if sig != nil {
				t.Error("Sign returned a signature along with the error")
			}
		})
	}
}
