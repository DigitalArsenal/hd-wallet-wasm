// Go 1.26 standard-library cross-check for wasm/test/pqc.e2e.mjs.
//
// Reads one JSON request on stdin and writes one JSON answer on stdout, using
// only crypto/mlkem, crypto/ecdh, crypto/sha3 and crypto/hpke
// (hpke.MLKEM768X25519(), a.k.a. X-Wing). Go orders the hybrid public key and
// ciphertext ML-KEM first; SDS v1.318.0 orders them X25519 first, so the
// caller converts.
package main

import (
	"bytes"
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

type request struct {
	MlKemSeed        string `json:"mlKemSeed"`        // 64 B d || z
	X25519Private    string `json:"x25519Private"`    // 32 B
	HybridCiphertext string `json:"hybridCiphertext"` // Go order: ML-KEM ct || X25519 eph pk
	HpkeInfo         string `json:"hpkeInfo"`
	ExportContext    string `json:"exportContext"`
}

type answer struct {
	GoVersion            string `json:"goVersion"`
	MlKemPublicKey       string `json:"mlKemPublicKey"`
	HybridPublicKey      string `json:"hybridPublicKey"`      // Go order
	XWingSharedSecret    string `json:"xwingSharedSecret"`    // combiner recomputed from crypto/mlkem + crypto/ecdh
	RecipientExport      string `json:"recipientExport"`      // hpke.NewRecipient over the given ciphertext
	SenderEnc            string `json:"senderEnc"`            // hpke.NewSender to the same key, Go order
	SenderExport         string `json:"senderExport"`
	SenderRecipientMatch bool   `json:"senderRecipientMatch"` // Go's own sender/recipient agree
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func unhex(s string) []byte {
	b, err := hex.DecodeString(s)
	must(err)
	return b
}

func main() {
	var req request
	must(json.NewDecoder(os.Stdin).Decode(&req))

	dk, err := mlkem.NewDecapsulationKey768(unhex(req.MlKemSeed))
	must(err)
	xsk, err := ecdh.X25519().NewPrivateKey(unhex(req.X25519Private))
	must(err)

	priv, err := hpke.NewHybridPrivateKey(dk, xsk)
	must(err)
	if priv.KEM().ID() != hpke.MLKEM768X25519().ID() {
		must(fmt.Errorf("hybrid key is not MLKEM768X25519"))
	}
	pubBytes := priv.PublicKey().Bytes()

	// X-Wing combiner from the primitives, over the caller's ciphertext.
	ct := unhex(req.HybridCiphertext)
	ctM, ctX := ct[:mlkem.CiphertextSize768], ct[mlkem.CiphertextSize768:]
	ssM, err := dk.Decapsulate(ctM)
	must(err)
	eph, err := ecdh.X25519().NewPublicKey(ctX)
	must(err)
	ssX, err := xsk.ECDH(eph)
	must(err)
	h := sha3.New256()
	h.Write(ssM)
	h.Write(ssX)
	h.Write(ctX)
	h.Write(xsk.PublicKey().Bytes())
	h.Write([]byte(`\./` + `/^\`))
	xwing := h.Sum(nil)

	// crypto/hpke itself: a recipient over the caller's ciphertext, and a
	// fresh sender the caller decapsulates.
	info := []byte(req.HpkeInfo)
	r, err := hpke.NewRecipient(ct, priv, hpke.HKDFSHA256(), hpke.ExportOnly(), info)
	must(err)
	recipientExport, err := r.Export(req.ExportContext, 32)
	must(err)
	pub, err := hpke.MLKEM768X25519().NewPublicKey(pubBytes)
	must(err)
	enc, s, err := hpke.NewSender(pub, hpke.HKDFSHA256(), hpke.ExportOnly(), info)
	must(err)
	senderExport, err := s.Export(req.ExportContext, 32)
	must(err)
	r2, err := hpke.NewRecipient(enc, priv, hpke.HKDFSHA256(), hpke.ExportOnly(), info)
	must(err)
	recipient2, err := r2.Export(req.ExportContext, 32)
	must(err)

	must(json.NewEncoder(os.Stdout).Encode(answer{
		GoVersion:            runtime.Version(),
		MlKemPublicKey:       hex.EncodeToString(dk.EncapsulationKey().Bytes()),
		HybridPublicKey:      hex.EncodeToString(pubBytes),
		XWingSharedSecret:    hex.EncodeToString(xwing),
		RecipientExport:      hex.EncodeToString(recipientExport),
		SenderEnc:            hex.EncodeToString(enc),
		SenderExport:         hex.EncodeToString(senderExport),
		SenderRecipientMatch: bytes.Equal(senderExport, recipient2),
	}))
}
