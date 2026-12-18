// CIRCL consumes public test data from the Python XML adapter.
package main

import (
	"encoding/json"
	"github.com/cloudflare/circl/kem"
	"github.com/cloudflare/circl/kem/mlkem/mlkem1024"
	"github.com/cloudflare/circl/kem/mlkem/mlkem512"
	"github.com/cloudflare/circl/kem/mlkem/mlkem768"
	"github.com/cloudflare/circl/kem/xwing"
	"github.com/cloudflare/circl/sign"
	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
	"os"
)

type Case struct {
	ID, Algorithm                                     string
	PK, Message, Context, Signature, Seed, Ciphertext []byte
}
type Result struct {
	ID                               string
	Verified, WrongContext, Tampered bool
	PK, Secret, FreshCT, FreshSecret []byte
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}
func main() {
	signatures := map[string]sign.Scheme{"ml-dsa-44": mldsa44.Scheme(), "ml-dsa-65": mldsa65.Scheme(), "ml-dsa-87": mldsa87.Scheme()}
	kems := map[string]kem.Scheme{"ml-kem-512": mlkem512.Scheme(), "ml-kem-768": mlkem768.Scheme(), "ml-kem-1024": mlkem1024.Scheme(), "x-wing": xwing.Scheme()}
	var cases []Case
	check(json.NewDecoder(os.Stdin).Decode(&cases))
	var results []Result
	for _, v := range cases {
		r := Result{ID: v.ID}
		if alg, ok := signatures[v.Algorithm]; ok {
			pk, err := alg.UnmarshalBinaryPublicKey(v.PK)
			check(err)
			opts := &sign.SignatureOpts{Context: string(v.Context)}
			r.Verified = alg.Verify(pk, v.Message, v.Signature, opts)
			r.WrongContext = alg.Verify(pk, v.Message, v.Signature, &sign.SignatureOpts{Context: "wrong"})
			v.Signature[0] ^= 1
			r.Tampered = alg.Verify(pk, v.Message, v.Signature, opts)
		} else {
			alg := kems[v.Algorithm]
			pk, sk := alg.DeriveKeyPair(v.Seed)
			var err error
			r.PK, err = pk.MarshalBinary()
			check(err)
			r.Secret, err = alg.Decapsulate(sk, v.Ciphertext)
			check(err)
			r.FreshCT, r.FreshSecret, err = alg.Encapsulate(pk)
			check(err)
		}
		results = append(results, r)
	}
	check(json.NewEncoder(os.Stdout).Encode(results))
}
