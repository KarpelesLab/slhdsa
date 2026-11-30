package slhdsa

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"sync"
	"testing"
)

// These tests share one key between goroutines. Keys carry no mutable state,
// so every operation must behave exactly as it does single-threaded. Run them
// with -race.

const (
	concurrencyGoroutines = 8
	concurrencyIterations = 3
)

// concurrencyParams are fast parameter sets covering SHA-256 only (n=16),
// SHA-256 + SHA-512 (n=24) and SHAKE.
var concurrencyParams = []*Params{SHA2_128f, SHA2_192f, SHAKE_128f}

// runConcurrently runs fn in concurrencyGoroutines goroutines released at
// the same time, and reports the errors they return.
func runConcurrently(t *testing.T, fn func(g int) error) {
	t.Helper()
	var wg sync.WaitGroup
	start := make(chan struct{})
	errs := make(chan error, concurrencyGoroutines)
	for g := range concurrencyGoroutines {
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() {
				if r := recover(); r != nil {
					errs <- fmt.Errorf("goroutine %d: panic: %v", g, r)
				}
			}()
			<-start
			if err := fn(g); err != nil {
				errs <- fmt.Errorf("goroutine %d: %w", g, err)
			}
		}()
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

func TestConcurrentVerify(t *testing.T) {
	for _, p := range concurrencyParams {
		t.Run(p.String(), func(t *testing.T) {
			sk, err := GenerateKey(rand.Reader, p)
			if err != nil {
				t.Fatalf("GenerateKey failed: %v", err)
			}
			// A separately parsed key, so that nothing is shared with sk.
			pk, err := NewPublicKey(p, sk.Public().(*PublicKey).Bytes())
			if err != nil {
				t.Fatalf("NewPublicKey failed: %v", err)
			}

			msgs := make([][]byte, concurrencyGoroutines)
			sigs := make([][]byte, concurrencyGoroutines)
			for i := range msgs {
				msgs[i] = fmt.Appendf(nil, "concurrent verify message %d", i)
				if sigs[i], err = sk.Sign(nil, msgs[i], nil); err != nil {
					t.Fatalf("Sign failed: %v", err)
				}
			}

			runConcurrently(t, func(g int) error {
				for i := range concurrencyIterations * 4 {
					n := (g + i) % len(msgs)
					if !pk.Verify(sigs[n], msgs[n], nil) {
						return fmt.Errorf("valid signature %d rejected", n)
					}
					// A signature for another message must never be accepted.
					other := (n + 1) % len(msgs)
					if pk.Verify(sigs[n], msgs[other], nil) {
						return fmt.Errorf("signature %d accepted for message %d", n, other)
					}
				}
				return nil
			})
		})
	}
}

func TestConcurrentSignDeterministic(t *testing.T) {
	for _, p := range concurrencyParams {
		t.Run(p.String(), func(t *testing.T) {
			sk, err := GenerateKey(rand.Reader, p)
			if err != nil {
				t.Fatalf("GenerateKey failed: %v", err)
			}
			pk := sk.Public().(*PublicKey)

			// Single-threaded references. Two messages, so that concurrent
			// signers work on different FORS/WOTS+ instances at once.
			msgs := [][]byte{[]byte("concurrent sign message A"), []byte("concurrent sign message B")}
			refs := make([][]byte, len(msgs))
			for i, m := range msgs {
				if refs[i], err = sk.Sign(nil, m, nil); err != nil {
					t.Fatalf("Sign failed: %v", err)
				}
				if !pk.Verify(refs[i], m, nil) {
					t.Fatal("reference signature does not verify")
				}
			}

			runConcurrently(t, func(g int) error {
				for i := range concurrencyIterations {
					n := (g + i) % len(msgs)
					sig, err := sk.Sign(nil, msgs[n], nil)
					if err != nil {
						return err
					}
					if !bytes.Equal(sig, refs[n]) {
						return fmt.Errorf("deterministic signature of message %d differs from the single-threaded reference", n)
					}
				}
				return nil
			})
		})
	}
}

func TestConcurrentSignHedged(t *testing.T) {
	for _, p := range concurrencyParams {
		t.Run(p.String(), func(t *testing.T) {
			sk, err := GenerateKey(rand.Reader, p)
			if err != nil {
				t.Fatalf("GenerateKey failed: %v", err)
			}
			// Verify with an independent key object, single-threaded, after
			// all signers are done.
			pk, err := NewPublicKey(p, sk.Public().(*PublicKey).Bytes())
			if err != nil {
				t.Fatalf("NewPublicKey failed: %v", err)
			}

			msg := []byte("concurrent hedged message")
			sigs := make([][]byte, concurrencyGoroutines*concurrencyIterations)
			runConcurrently(t, func(g int) error {
				for i := range concurrencyIterations {
					sig, err := sk.Sign(rand.Reader, msg, nil)
					if err != nil {
						return err
					}
					sigs[g*concurrencyIterations+i] = sig
				}
				return nil
			})

			for i, sig := range sigs {
				if !pk.Verify(sig, msg, nil) {
					t.Errorf("hedged signature %d does not verify", i)
				}
			}
		})
	}
}

func TestConcurrentSignAndVerify(t *testing.T) {
	for _, p := range concurrencyParams {
		t.Run(p.String(), func(t *testing.T) {
			sk, err := GenerateKey(rand.Reader, p)
			if err != nil {
				t.Fatalf("GenerateKey failed: %v", err)
			}
			// The public key embedded in the private key.
			pk := sk.Public().(*PublicKey)

			msg := []byte("concurrent sign and verify message")
			opts := &Options{Context: []byte("ctx")}
			ref, err := sk.Sign(nil, msg, opts)
			if err != nil {
				t.Fatalf("Sign failed: %v", err)
			}

			runConcurrently(t, func(g int) error {
				for range concurrencyIterations {
					if g%2 == 0 {
						// Signers: deterministic and hedged, verified in place.
						sig, err := sk.Sign(nil, msg, opts)
						if err != nil {
							return err
						}
						if !bytes.Equal(sig, ref) {
							return fmt.Errorf("deterministic signature differs from the single-threaded reference")
						}
						sig, err = sk.Sign(rand.Reader, msg, opts)
						if err != nil {
							return err
						}
						if !pk.VerifyWithOptions(sig, msg, opts) {
							return fmt.Errorf("hedged signature does not verify")
						}
						continue
					}
					// Verifiers.
					for range 8 {
						if !pk.VerifyWithOptions(ref, msg, opts) {
							return fmt.Errorf("valid signature rejected")
						}
						if pk.Verify(ref, msg, nil) {
							return fmt.Errorf("signature accepted with the wrong context")
						}
					}
				}
				return nil
			})
		})
	}
}
