package slhdsa

import (
	"bytes"
	"compress/gzip"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
)

// FIPS-205 ACVP test vector structures

type acvpFile struct {
	Algorithm  string          `json:"algorithm"`
	Mode       string          `json:"mode"`
	Revision   string          `json:"revision"`
	TestGroups json.RawMessage `json:"testGroups"`
}

// KeyGen test structures
type keyGenGroup struct {
	TgID         int          `json:"tgId"`
	TestType     string       `json:"testType"`
	ParameterSet string       `json:"parameterSet"`
	Tests        []keyGenTest `json:"tests"`
}

type keyGenTest struct {
	TcID   int    `json:"tcId"`
	SkSeed string `json:"skSeed"`
	SkPrf  string `json:"skPrf"`
	PkSeed string `json:"pkSeed"`
}

type keyGenResult struct {
	TcID int    `json:"tcId"`
	Sk   string `json:"sk"`
	Pk   string `json:"pk"`
}

type keyGenResultGroup struct {
	TgID  int            `json:"tgId"`
	Tests []keyGenResult `json:"tests"`
}

// SigGen test structures
type sigGenGroup struct {
	TgID               int          `json:"tgId"`
	TestType           string       `json:"testType"`
	ParameterSet       string       `json:"parameterSet"`
	Deterministic      bool         `json:"deterministic"`
	SignatureInterface string       `json:"signatureInterface"`
	PreHash            string       `json:"preHash"`
	Tests              []sigGenTest `json:"tests"`
}

type sigGenTest struct {
	TcID                 int    `json:"tcId"`
	Sk                   string `json:"sk"`
	Message              string `json:"message"`
	Context              string `json:"context"`
	HashAlg              string `json:"hashAlg"`
	AdditionalRandomness string `json:"additionalRandomness,omitempty"`
}

type sigGenResult struct {
	TcID      int    `json:"tcId"`
	Signature string `json:"signature"`
}

type sigGenResultGroup struct {
	TgID  int            `json:"tgId"`
	Tests []sigGenResult `json:"tests"`
}

// SigVer test structures
type sigVerGroup struct {
	TgID               int          `json:"tgId"`
	TestType           string       `json:"testType"`
	ParameterSet       string       `json:"parameterSet"`
	SignatureInterface string       `json:"signatureInterface"`
	PreHash            string       `json:"preHash"`
	Tests              []sigVerTest `json:"tests"`
}

type sigVerTest struct {
	TcID      int    `json:"tcId"`
	Pk        string `json:"pk"`
	Message   string `json:"message"`
	Context   string `json:"context"`
	HashAlg   string `json:"hashAlg"`
	Signature string `json:"signature"`
}

type sigVerResult struct {
	TcID       int  `json:"tcId"`
	TestPassed bool `json:"testPassed"`
}

type sigVerResultGroup struct {
	TgID  int            `json:"tgId"`
	Tests []sigVerResult `json:"tests"`
}

func loadGzJSON(path string, v interface{}) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()

	gr, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gr.Close()

	return json.NewDecoder(gr).Decode(v)
}

// vectorsUnavailable handles a failure to load the ACVP test vectors. They
// are stored in git LFS, so a checkout without LFS has only pointer files.
// Locally that skips the test; in CI (CI set to a non-empty value) it is a
// failure, so a run can never pass without known-answer coverage.
func vectorsUnavailable(t *testing.T, err error) {
	t.Helper()
	if os.Getenv("CI") != "" {
		t.Fatalf("could not load ACVP test vectors (is git lfs enabled for this checkout?): %v", err)
	}
	t.Skipf("skipping: could not load ACVP test vectors; they are stored in git LFS, run `git lfs pull` to fetch them: %v", err)
}

func TestKeyGen(t *testing.T) {
	promptPath := filepath.Join("testdata", "SLH-DSA-keyGen-FIPS205", "prompt.json.gz")
	resultsPath := filepath.Join("testdata", "SLH-DSA-keyGen-FIPS205", "expectedResults.json.gz")

	var prompt acvpFile
	if err := loadGzJSON(promptPath, &prompt); err != nil {
		vectorsUnavailable(t, err)
	}

	var results acvpFile
	if err := loadGzJSON(resultsPath, &results); err != nil {
		t.Fatalf("Could not load expected results: %v", err)
	}

	var promptGroups []keyGenGroup
	if err := json.Unmarshal(prompt.TestGroups, &promptGroups); err != nil {
		t.Fatalf("Could not parse prompt groups: %v", err)
	}

	var resultGroups []keyGenResultGroup
	if err := json.Unmarshal(results.TestGroups, &resultGroups); err != nil {
		t.Fatalf("Could not parse result groups: %v", err)
	}

	// Build result lookup
	resultMap := make(map[int]map[int]keyGenResult)
	for _, rg := range resultGroups {
		resultMap[rg.TgID] = make(map[int]keyGenResult)
		for _, r := range rg.Tests {
			resultMap[rg.TgID][r.TcID] = r
		}
	}

	for _, group := range promptGroups {
		params := ParamsByName(group.ParameterSet)
		if params == nil {
			t.Errorf("Unsupported parameter set: %s", group.ParameterSet)
			continue
		}

		t.Run(group.ParameterSet, func(t *testing.T) {
			for _, test := range group.Tests {
				result, ok := resultMap[group.TgID][test.TcID]
				if !ok {
					t.Errorf("No result for test %d", test.TcID)
					continue
				}

				skSeed := mustHex(test.SkSeed)
				skPrf := mustHex(test.SkPrf)
				pkSeed := mustHex(test.PkSeed)
				expectedSk := mustHex(result.Sk)
				expectedPk := mustHex(result.Pk)

				// Build key bytes and parse
				keyBytes := make([]byte, 0, 4*params.n)
				keyBytes = append(keyBytes, skSeed...)
				keyBytes = append(keyBytes, skPrf...)
				keyBytes = append(keyBytes, pkSeed...)
				keyBytes = append(keyBytes, expectedSk[3*params.n:]...) // root from expected

				sk, err := NewPrivateKey(params, keyBytes)
				if err != nil {
					t.Errorf("Test %d: NewPrivateKey failed: %v", test.TcID, err)
					continue
				}

				gotSk := sk.Bytes()
				if !bytes.Equal(gotSk, expectedSk) {
					t.Errorf("Test %d: SK mismatch\ngot:  %x\nwant: %x", test.TcID, gotSk, expectedSk)
				}

				gotPk := sk.Public().(*PublicKey).Bytes()
				if !bytes.Equal(gotPk, expectedPk) {
					t.Errorf("Test %d: PK mismatch\ngot:  %x\nwant: %x", test.TcID, gotPk, expectedPk)
				}
			}
		})
	}
}

// mustHex decodes a hex string from the test vectors and panics on error.
func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(fmt.Sprintf("invalid hex in test vector: %v", err))
	}
	return b
}

// acvpPreHash returns the pre-hash function named by an ACVP hashAlg and the
// digest of m under it.
func acvpPreHash(name string, m []byte) (crypto.Hash, []byte) {
	switch name {
	case "SHA2-224":
		d := sha256.Sum224(m)
		return crypto.SHA224, d[:]
	case "SHA2-256":
		d := sha256.Sum256(m)
		return crypto.SHA256, d[:]
	case "SHA2-384":
		d := sha512.Sum384(m)
		return crypto.SHA384, d[:]
	case "SHA2-512":
		d := sha512.Sum512(m)
		return crypto.SHA512, d[:]
	case "SHA2-512/224":
		d := sha512.Sum512_224(m)
		return crypto.SHA512_224, d[:]
	case "SHA2-512/256":
		d := sha512.Sum512_256(m)
		return crypto.SHA512_256, d[:]
	case "SHA3-224":
		d := sha3.Sum224(m)
		return crypto.SHA3_224, d[:]
	case "SHA3-256":
		d := sha3.Sum256(m)
		return crypto.SHA3_256, d[:]
	case "SHA3-384":
		d := sha3.Sum384(m)
		return crypto.SHA3_384, d[:]
	case "SHA3-512":
		d := sha3.Sum512(m)
		return crypto.SHA3_512, d[:]
	case "SHAKE-128":
		return SHAKE128, sha3.SumSHAKE128(m, 32)
	case "SHAKE-256":
		return SHAKE256, sha3.SumSHAKE256(m, 64)
	}
	panic("unknown ACVP hashAlg: " + name)
}

// acvpGroupName names a sigGen/sigVer group for t.Run.
func acvpGroupName(paramSet, iface, preHash string, deterministic *bool) string {
	name := paramSet + "/" + iface
	if iface == "external" {
		name += "-" + preHash
	}
	if deterministic != nil {
		if *deterministic {
			name += "/deterministic"
		} else {
			name += "/hedged"
		}
	}
	return name
}

func TestSigGen(t *testing.T) {
	promptPath := filepath.Join("testdata", "SLH-DSA-sigGen-FIPS205", "prompt.json.gz")
	resultsPath := filepath.Join("testdata", "SLH-DSA-sigGen-FIPS205", "expectedResults.json.gz")

	var prompt acvpFile
	if err := loadGzJSON(promptPath, &prompt); err != nil {
		vectorsUnavailable(t, err)
	}

	var results acvpFile
	if err := loadGzJSON(resultsPath, &results); err != nil {
		t.Fatalf("Could not load expected results: %v", err)
	}

	var promptGroups []sigGenGroup
	if err := json.Unmarshal(prompt.TestGroups, &promptGroups); err != nil {
		t.Fatalf("Could not parse prompt groups: %v", err)
	}

	var resultGroups []sigGenResultGroup
	if err := json.Unmarshal(results.TestGroups, &resultGroups); err != nil {
		t.Fatalf("Could not parse result groups: %v", err)
	}

	resultMap := make(map[int]map[int]sigGenResult)
	for _, rg := range resultGroups {
		resultMap[rg.TgID] = make(map[int]sigGenResult)
		for _, r := range rg.Tests {
			resultMap[rg.TgID][r.TcID] = r
		}
	}

	for _, group := range promptGroups {
		params := ParamsByName(group.ParameterSet)
		if params == nil {
			t.Errorf("Unsupported parameter set: %s", group.ParameterSet)
			continue
		}

		name := acvpGroupName(group.ParameterSet, group.SignatureInterface, group.PreHash, &group.Deterministic)
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for _, test := range group.Tests {
				result, ok := resultMap[group.TgID][test.TcID]
				if !ok {
					t.Errorf("No result for test %d", test.TcID)
					continue
				}

				sk, err := NewPrivateKey(params, mustHex(test.Sk))
				if err != nil {
					t.Errorf("Test %d: NewPrivateKey failed: %v", test.TcID, err)
					continue
				}

				message := mustHex(test.Message)
				context := mustHex(test.Context)
				expectedSig := mustHex(result.Signature)

				var addRand []byte
				if !group.Deterministic {
					addRand = mustHex(test.AdditionalRandomness)
					if len(addRand) == 0 {
						t.Fatalf("Test %d: hedged test without additionalRandomness", test.TcID)
					}
				}

				var sig []byte
				switch {
				case group.SignatureInterface == "internal":
					// FIPS 205 Algorithm 19: slh_sign_internal(M, SK, addrnd)
					sig, err = sk.signInternal(nil, message, addRand)
				case group.PreHash == "pure":
					sig, err = sk.sign(message, context, 0, addRand)
				case group.PreHash == "preHash":
					h, digest := acvpPreHash(test.HashAlg, message)
					sig, err = sk.sign(digest, context, h, addRand)
				default:
					t.Fatalf("Unknown group type %q/%q", group.SignatureInterface, group.PreHash)
				}
				if err != nil {
					t.Errorf("Test %d: Sign failed: %v", test.TcID, err)
					continue
				}

				if !bytes.Equal(sig, expectedSig) {
					t.Errorf("Test %d: Signature mismatch\ngot:  %x...\nwant: %x...",
						test.TcID, sig[:min(64, len(sig))], expectedSig[:min(64, len(expectedSig))])
				}
			}
		})
	}
}

func TestSigVer(t *testing.T) {
	promptPath := filepath.Join("testdata", "SLH-DSA-sigVer-FIPS205", "prompt.json.gz")
	resultsPath := filepath.Join("testdata", "SLH-DSA-sigVer-FIPS205", "expectedResults.json.gz")

	var prompt acvpFile
	if err := loadGzJSON(promptPath, &prompt); err != nil {
		vectorsUnavailable(t, err)
	}

	var results acvpFile
	if err := loadGzJSON(resultsPath, &results); err != nil {
		t.Fatalf("Could not load expected results: %v", err)
	}

	var promptGroups []sigVerGroup
	if err := json.Unmarshal(prompt.TestGroups, &promptGroups); err != nil {
		t.Fatalf("Could not parse prompt groups: %v", err)
	}

	var resultGroups []sigVerResultGroup
	if err := json.Unmarshal(results.TestGroups, &resultGroups); err != nil {
		t.Fatalf("Could not parse result groups: %v", err)
	}

	resultMap := make(map[int]map[int]sigVerResult)
	for _, rg := range resultGroups {
		resultMap[rg.TgID] = make(map[int]sigVerResult)
		for _, r := range rg.Tests {
			resultMap[rg.TgID][r.TcID] = r
		}
	}

	for _, group := range promptGroups {
		params := ParamsByName(group.ParameterSet)
		if params == nil {
			t.Errorf("Unsupported parameter set: %s", group.ParameterSet)
			continue
		}

		name := acvpGroupName(group.ParameterSet, group.SignatureInterface, group.PreHash, nil)
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for _, test := range group.Tests {
				result, ok := resultMap[group.TgID][test.TcID]
				if !ok {
					t.Errorf("No result for test %d", test.TcID)
					continue
				}

				pk, err := NewPublicKey(params, mustHex(test.Pk))
				if err != nil {
					t.Errorf("Test %d: NewPublicKey failed: %v", test.TcID, err)
					continue
				}

				message := mustHex(test.Message)
				context := mustHex(test.Context)
				signature := mustHex(test.Signature)

				var valid bool
				switch {
				case group.SignatureInterface == "internal":
					// FIPS 205 Algorithm 20: slh_verify_internal(M, SIG, PK)
					valid = pk.verifyInternal(signature, nil, message)
				case group.PreHash == "pure":
					valid = pk.Verify(signature, message, context)
				case group.PreHash == "preHash":
					h, digest := acvpPreHash(test.HashAlg, message)
					valid = pk.VerifyWithOptions(signature, digest, &Options{Context: context, Hash: h})
				default:
					t.Fatalf("Unknown group type %q/%q", group.SignatureInterface, group.PreHash)
				}
				if valid != result.TestPassed {
					t.Errorf("Test %d: Verify returned %v, expected %v", test.TcID, valid, result.TestPassed)
				}
			}
		})
	}
}

// Basic functionality tests

func TestRoundTrip(t *testing.T) {
	params := []*Params{SHA2_128s, SHA2_128f, SHAKE_128s, SHAKE_128f}

	for _, p := range params {
		t.Run(p.String(), func(t *testing.T) {
			sk, err := GenerateKey(rand.Reader, p)
			if err != nil {
				t.Fatalf("GenerateKey failed: %v", err)
			}

			// Test key serialization round-trip
			sk2, err := NewPrivateKey(p, sk.Bytes())
			if err != nil {
				t.Fatalf("NewPrivateKey failed: %v", err)
			}
			if !sk.Equal(sk2) {
				t.Error("Private key round-trip failed")
			}

			pk := sk.Public().(*PublicKey)
			pk2, err := NewPublicKey(p, pk.Bytes())
			if err != nil {
				t.Fatalf("NewPublicKey failed: %v", err)
			}
			if !pk.Equal(pk2) {
				t.Error("Public key round-trip failed")
			}

			// Test sign/verify
			message := []byte("test message")
			sig, err := sk.Sign(nil, message, nil)
			if err != nil {
				t.Fatalf("Sign failed: %v", err)
			}

			if !pk.Verify(sig, message, nil) {
				t.Error("Verify failed on valid signature")
			}

			// Test with wrong message
			if pk.Verify(sig, []byte("wrong message"), nil) {
				t.Error("Verify should fail with wrong message")
			}

			// Test with corrupted signature
			badSig := make([]byte, len(sig))
			copy(badSig, sig)
			badSig[0] ^= 0xFF
			if pk.Verify(badSig, message, nil) {
				t.Error("Verify should fail with corrupted signature")
			}
		})
	}
}

func TestDeterministicSigning(t *testing.T) {
	sk, err := GenerateKey(rand.Reader, SHA2_128s)
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}

	message := []byte("test message")

	sig1, _ := sk.Sign(nil, message, nil)
	sig2, _ := sk.Sign(nil, message, nil)

	if !bytes.Equal(sig1, sig2) {
		t.Error("Deterministic signing should produce identical signatures")
	}
}

func TestContext(t *testing.T) {
	sk, err := GenerateKey(rand.Reader, SHA2_128s)
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}
	pk := sk.Public().(*PublicKey)

	message := []byte("test message")
	ctx := []byte("my-context")

	sig, err := sk.Sign(nil, message, &Options{Context: ctx})
	if err != nil {
		t.Fatalf("Sign failed: %v", err)
	}

	if !pk.Verify(sig, message, ctx) {
		t.Error("Verify failed with correct context")
	}

	if pk.Verify(sig, message, []byte("wrong-context")) {
		t.Error("Verify should fail with wrong context")
	}

	if pk.Verify(sig, message, nil) {
		t.Error("Verify should fail with no context")
	}
}

// FIPS 205 defines the message as M ∈ B*, so the empty message is valid input.
func TestEmptyMessage(t *testing.T) {
	for _, p := range []*Params{SHA2_128f, SHAKE_128f} {
		t.Run(p.String(), func(t *testing.T) {
			sk, err := GenerateKey(rand.Reader, p)
			if err != nil {
				t.Fatalf("GenerateKey failed: %v", err)
			}
			pk := sk.Public().(*PublicKey)

			for _, ctx := range [][]byte{nil, []byte("my-context")} {
				for _, msg := range [][]byte{nil, {}} {
					sig, err := sk.Sign(nil, msg, &Options{Context: ctx})
					if err != nil {
						t.Fatalf("Sign(empty, ctx=%q) failed: %v", ctx, err)
					}
					if !pk.Verify(sig, msg, ctx) {
						t.Errorf("Verify(empty, ctx=%q) failed on valid signature", ctx)
					}
					if !pk.Verify(sig, []byte{}, ctx) || !pk.Verify(sig, nil, ctx) {
						t.Errorf("nil and empty messages should be equivalent (ctx=%q)", ctx)
					}
					if pk.Verify(sig, []byte{0x00}, ctx) {
						t.Errorf("Verify should fail for non-empty message (ctx=%q)", ctx)
					}
				}
			}

			// Hedged signing with an empty message.
			sig, err := sk.Sign(rand.Reader, nil, nil)
			if err != nil {
				t.Fatalf("hedged Sign(empty) failed: %v", err)
			}
			if !pk.Verify(sig, nil, nil) {
				t.Error("Verify failed on hedged empty-message signature")
			}
		})
	}
}

// Benchmarks

func TestContextLength(t *testing.T) {
	sk, err := GenerateKey(rand.Reader, SHA2_128f)
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}
	pk := sk.Public().(*PublicKey)
	message := []byte("test message")
	digest := sha256.Sum256(message)

	// 255 bytes is the maximum and must work, in both modes.
	ctx := bytes.Repeat([]byte{0xAB}, 255)
	sig, err := sk.Sign(nil, message, &Options{Context: ctx})
	if err != nil {
		t.Fatalf("Sign with 255-byte context failed: %v", err)
	}
	if !pk.Verify(sig, message, ctx) {
		t.Error("Verify failed with 255-byte context")
	}
	phSig, err := sk.Sign(nil, digest[:], &Options{Context: ctx, Hash: crypto.SHA256})
	if err != nil {
		t.Fatalf("pre-hash Sign with 255-byte context failed: %v", err)
	}
	if !pk.VerifyWithOptions(phSig, digest[:], &Options{Context: ctx, Hash: crypto.SHA256}) {
		t.Error("pre-hash Verify failed with 255-byte context")
	}

	// 256 bytes must be rejected (FIPS 205 Algorithms 22-25, step 1).
	long := bytes.Repeat([]byte{0xAB}, 256)
	if _, err := sk.Sign(nil, message, &Options{Context: long}); err == nil {
		t.Error("Sign should reject a 256-byte context")
	}
	if _, err := sk.Sign(nil, digest[:], &Options{Context: long, Hash: crypto.SHA256}); err == nil {
		t.Error("pre-hash Sign should reject a 256-byte context")
	}
	if pk.Verify(sig, message, long) {
		t.Error("Verify should reject a 256-byte context")
	}
	if pk.VerifyWithOptions(phSig, digest[:], &Options{Context: long, Hash: crypto.SHA256}) {
		t.Error("pre-hash Verify should reject a 256-byte context")
	}
}

func TestPreHash(t *testing.T) {
	sk, err := GenerateKey(rand.Reader, SHAKE_128f)
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}
	pk := sk.Public().(*PublicKey)
	message := []byte("test message")
	ctx := []byte("my-context")

	for _, name := range []string{
		"SHA2-224", "SHA2-256", "SHA2-384", "SHA2-512", "SHA2-512/224", "SHA2-512/256",
		"SHA3-224", "SHA3-256", "SHA3-384", "SHA3-512", "SHAKE-128", "SHAKE-256",
	} {
		h, digest := acvpPreHash(name, message)
		opts := &Options{Context: ctx, Hash: h}

		sig, err := sk.Sign(rand.Reader, digest, opts)
		if err != nil {
			t.Errorf("%s: Sign failed: %v", name, err)
			continue
		}
		if !pk.VerifyWithOptions(sig, digest, opts) {
			t.Errorf("%s: VerifyWithOptions failed on valid signature", name)
		}

		// The domain separator keeps pure and pre-hash signatures apart.
		if pk.Verify(sig, digest, ctx) {
			t.Errorf("%s: pre-hash signature verified as pure", name)
		}
		pureSig, _ := sk.Sign(nil, digest, &Options{Context: ctx})
		if pk.VerifyWithOptions(pureSig, digest, opts) {
			t.Errorf("%s: pure signature verified as pre-hash", name)
		}

		// The OID binds the hash function, and the context still applies.
		other := crypto.SHA512
		if h == crypto.SHA512 {
			other = SHAKE256
		}
		if len(digest) == 64 && pk.VerifyWithOptions(sig, digest, &Options{Context: ctx, Hash: other}) {
			t.Errorf("%s: signature verified under a different hash function", name)
		}
		if pk.VerifyWithOptions(sig, digest, &Options{Hash: h}) {
			t.Errorf("%s: signature verified without its context", name)
		}

		// Wrong digest length.
		if _, err := sk.Sign(nil, digest[1:], opts); err == nil {
			t.Errorf("%s: Sign should reject a short digest", name)
		}
		if _, err := sk.Sign(nil, append(digest, 0), opts); err == nil {
			t.Errorf("%s: Sign should reject a long digest", name)
		}
		if pk.VerifyWithOptions(sig, digest[1:], opts) {
			t.Errorf("%s: VerifyWithOptions should reject a short digest", name)
		}
	}
}

func TestPreHashSignerOpts(t *testing.T) {
	sk, err := GenerateKey(rand.Reader, SHA2_128f)
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}
	pk := sk.Public().(*PublicKey)
	digest := sha512.Sum384([]byte("test message"))

	// A plain crypto.Hash is a valid crypto.SignerOpts.
	sig, err := sk.Sign(nil, digest[:], crypto.SHA384)
	if err != nil {
		t.Fatalf("Sign with crypto.SHA384 opts failed: %v", err)
	}
	if !pk.VerifyWithOptions(sig, digest[:], &Options{Hash: crypto.SHA384}) {
		t.Error("VerifyWithOptions failed on signature made with crypto.SHA384 opts")
	}
	sig2, _ := sk.Sign(nil, digest[:], &Options{Hash: crypto.SHA384})
	if !bytes.Equal(sig, sig2) {
		t.Error("crypto.SHA384 and &Options{Hash: crypto.SHA384} should give the same signature")
	}

	// A nil *Options means pure SLH-DSA with no context.
	var nilOpts *Options
	if nilOpts.HashFunc() != 0 {
		t.Error("nil *Options should report HashFunc() == 0")
	}
	sig3, err := sk.Sign(nil, digest[:], nilOpts)
	if err != nil {
		t.Fatalf("Sign with nil *Options failed: %v", err)
	}
	if !pk.Verify(sig3, digest[:], nil) || !pk.VerifyWithOptions(sig3, digest[:], nil) {
		t.Error("signature made with nil *Options should verify as pure SLH-DSA")
	}
}

func TestPreHashUnsupported(t *testing.T) {
	sk, err := GenerateKey(rand.Reader, SHA2_128f)
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}
	pk := sk.Public().(*PublicKey)
	digest := make([]byte, 32)
	sig, _ := sk.Sign(nil, digest, &Options{Hash: crypto.SHA256})

	for _, h := range []crypto.Hash{crypto.MD5, crypto.SHA1, crypto.MD5SHA1, crypto.RIPEMD160, crypto.BLAKE2b_256, crypto.BLAKE2s_256, SHAKE256 + 1} {
		if _, err := sk.Sign(nil, digest, &Options{Hash: h}); err == nil {
			t.Errorf("Sign should reject pre-hash function %v", h)
		}
		if _, err := sk.Sign(nil, digest, h); err == nil {
			t.Errorf("Sign should reject %v as crypto.SignerOpts", h)
		}
		if pk.VerifyWithOptions(sig, digest, &Options{Hash: h}) {
			t.Errorf("VerifyWithOptions should reject pre-hash function %v", h)
		}
	}
}

// errReader fails the test if signing consumes entropy.
type errReader struct{ t *testing.T }

func (r errReader) Read([]byte) (int, error) {
	r.t.Error("Sign read entropy before rejecting invalid options")
	return 0, io.ErrUnexpectedEOF
}

func TestSignValidatesBeforeReadingRand(t *testing.T) {
	sk, err := GenerateKey(rand.Reader, SHA2_128f)
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}
	r := errReader{t}
	sk.Sign(r, []byte("m"), &Options{Context: make([]byte, 256)})
	sk.Sign(r, []byte("m"), crypto.MD5)
	sk.Sign(r, []byte("short"), crypto.SHA256)
}

func BenchmarkKeyGen(b *testing.B) {
	benchmarks := []struct {
		name   string
		params *Params
	}{
		{"SHA2-128s", SHA2_128s},
		{"SHA2-128f", SHA2_128f},
		{"SHAKE-128s", SHAKE_128s},
		{"SHAKE-128f", SHAKE_128f},
	}

	for _, bm := range benchmarks {
		b.Run(bm.name, func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				_, err := GenerateKey(rand.Reader, bm.params)
				if err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkSign(b *testing.B) {
	benchmarks := []struct {
		name   string
		params *Params
	}{
		{"SHA2-128s", SHA2_128s},
		{"SHA2-128f", SHA2_128f},
		{"SHAKE-128s", SHAKE_128s},
		{"SHAKE-128f", SHAKE_128f},
	}

	message := []byte("benchmark message")

	for _, bm := range benchmarks {
		b.Run(bm.name, func(b *testing.B) {
			sk, _ := GenerateKey(rand.Reader, bm.params)
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				_, err := sk.Sign(nil, message, nil)
				if err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkVerify(b *testing.B) {
	benchmarks := []struct {
		name   string
		params *Params
	}{
		{"SHA2-128s", SHA2_128s},
		{"SHA2-128f", SHA2_128f},
		{"SHAKE-128s", SHAKE_128s},
		{"SHAKE-128f", SHAKE_128f},
	}

	message := []byte("benchmark message")

	for _, bm := range benchmarks {
		b.Run(bm.name, func(b *testing.B) {
			sk, _ := GenerateKey(rand.Reader, bm.params)
			pk := sk.Public().(*PublicKey)
			sig, _ := sk.Sign(nil, message, nil)
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if !pk.Verify(sig, message, nil) {
					b.Fatal("verification failed")
				}
			}
		})
	}
}
