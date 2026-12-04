// Stock goxmldsig URI-dispatch audit; RSA certificate deliberately supplies
// trust for dispatch probes only. PQ rows are NOT actual PQ-key verification.
package main

import (
 "crypto/x509"
 "encoding/json"
 "encoding/pem"
 "fmt"
 "os"
 "path/filepath"
 "runtime"
 "strings"
 "github.com/beevik/etree"
 dsig "github.com/russellhaering/goxmldsig"
)

func main() {
 dir := os.Args[1]
 data, err := os.ReadFile(filepath.Join(dir, "control.crt")); if err != nil { panic(err) }
 block, _ := pem.Decode(data); cert, err := x509.ParseCertificate(block.Bytes); if err != nil { panic(err) }
 ctx := dsig.NewDefaultValidationContext(&dsig.MemoryX509CertificateStore{Roots: []*x509.Certificate{cert}})
 ctx.IdAttribute = "ID"
 verify := func(name string) error {
  doc := etree.NewDocument(); if err := doc.ReadFromFile(filepath.Join(dir, name+".xml")); err != nil { return err }
  _, err := ctx.Validate(doc.Root()); return err
 }
 if err := verify("rsa-control"); err != nil { panic(err) }
 if verify("rsa-control-tampered") == nil { panic("accepted tampering") }
 data, err = os.ReadFile(filepath.Join(dir,"manifest.json")); if err != nil { panic(err) }
 var rows []map[string]interface{}; if err := json.Unmarshal(data,&rows); err != nil { panic(err) }
 for _, row := range rows {
  err := verify(row["id"].(string))
  row["result"] = "verified"
  if err != nil { row["result"] = "error"; row["diagnostic"] = err.Error(); if strings.Contains(err.Error(),"Unknown signature method:") { row["result"] = "unsupported" } }
 }
 result := map[string]interface{}{"runtime":runtime.Version(),"scope":"URI dispatch with RSA control certificate; not PQ key import or PQ verification", "classical_tampering_rejected":true,"results":rows}
 encoded, _ := json.MarshalIndent(result,"","  "); fmt.Println(string(encoded))
}
