// Generates X-Wing HPKE test vectors with Go's standard library
// (crypto/hpke, Go 1.26 or newer), for the suite a key created with
// DecryptionAlgorithm.xWing decrypts: KEM X-Wing (0x647a), HKDF-SHA256
// (0x0001), AES-256-GCM (0x0002), base mode, payload = enc || ciphertext.
//
// Usage:
//
//	go run tool/gen_xwing_vectors.go > test/fixtures/xwing/go_vectors.json
//	go run tool/gen_xwing_vectors.go open <seedHex> <infoHex|-> <payloadHex>
//
// The open mode prints the plaintext as hex (or "-" when it is empty): it
// cross-checks payloads sealed by the Dart code and the other generators.
// The seeds are fixed test data, not secrets.
package main

import (
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/mlkem"
	"crypto/sha3"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"runtime"
)

func must[T any](value T, err error) T {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	return value
}

func unhex(s string) []byte {
	if s == "-" {
		return nil
	}
	return must(hex.DecodeString(s))
}

func sequence(length int, value func(int) byte) []byte {
	out := make([]byte, length)
	for i := range out {
		out[i] = value(i)
	}
	return out
}

// sharedSecret decapsulates enc by hand, from the X-Wing draft's definition
// and Go's ML-KEM, X25519 and SHA-3: an answer that doesn't come from
// crypto/hpke's own X-Wing code.
func sharedSecret(seed, enc []byte) []byte {
	expanded := sha3.SumSHAKE256(seed, 96)
	dk := must(mlkem.NewDecapsulationKey768(expanded[:64]))
	ssM := must(dk.Decapsulate(enc[:1088]))
	skX := must(ecdh.X25519().NewPrivateKey(expanded[64:]))
	ssX := must(skX.ECDH(must(ecdh.X25519().NewPublicKey(enc[1088:]))))
	input := append([]byte{}, ssM...)
	input = append(input, ssX...)
	input = append(input, enc[1088:]...)
	input = append(input, skX.PublicKey().Bytes()...)
	input = append(input, `\.//^\`...)
	digest := sha3.Sum256(input)
	return digest[:]
}

type testCase struct {
	Seed         string `json:"seed"`
	PublicKey    string `json:"publicKey"`
	Info         string `json:"info"`
	Plaintext    string `json:"plaintext"`
	Payload      string `json:"payload"`
	SharedSecret string `json:"sharedSecret"`
}

func main() {
	kem, kdf, aead := hpke.MLKEM768X25519(), hpke.HKDFSHA256(), hpke.AES256GCM()

	if len(os.Args) == 5 && os.Args[1] == "open" {
		key := must(kem.NewPrivateKey(unhex(os.Args[2])))
		plaintext := must(hpke.Open(key, kdf, aead, unhex(os.Args[3]), unhex(os.Args[4])))
		if len(plaintext) == 0 {
			fmt.Println("-")
		} else {
			fmt.Println(hex.EncodeToString(plaintext))
		}
		return
	}

	seedA := sequence(32, func(i int) byte { return byte(i) })
	seedB := sequence(32, func(i int) byte { return byte(255 - i) })
	inputs := []struct{ seed, info, plaintext []byte }{
		{seedA, nil, []byte("hello X-Wing")},
		{seedA, []byte("biometric_signature/test"), []byte{0x00, 0xff, 0xfe, 0x80}},
		{seedB, nil, nil},
		{seedB, sequence(64, func(i int) byte { return byte(i) }), sequence(300, func(i int) byte { return byte(i * 7) })},
	}
	cases := []testCase{}
	for _, in := range inputs {
		key := must(kem.NewPrivateKey(in.seed))
		payload := must(hpke.Seal(key.PublicKey(), kdf, aead, in.info, in.plaintext))
		cases = append(cases, testCase{
			Seed:         hex.EncodeToString(in.seed),
			PublicKey:    hex.EncodeToString(key.PublicKey().Bytes()),
			Info:         hex.EncodeToString(in.info),
			Plaintext:    hex.EncodeToString(in.plaintext),
			Payload:      hex.EncodeToString(payload),
			SharedSecret: hex.EncodeToString(sharedSecret(in.seed, payload[:1120])),
		})
	}
	out := map[string]any{
		"generator": "tool/gen_xwing_vectors.go, crypto/hpke of " + runtime.Version(),
		"suite":     map[string]int{"kem": 0x647a, "kdf": 1, "aead": 2},
		"cases":     cases,
	}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	must(0, encoder.Encode(out))
}
