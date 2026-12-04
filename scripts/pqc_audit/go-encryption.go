package main
import (
 "crypto/x509"
 "encoding/json"
 "encoding/pem"
 "fmt"
 "os"
 "path/filepath"
 "github.com/beevik/etree"
 "github.com/crewjam/saml/xmlenc"
)
func main() {
 dir:=os.Args[1]
 data,err:=os.ReadFile(filepath.Join(dir,"control-private.pem")); if err!=nil {panic(err)}
 block,_:=pem.Decode(data); key,err:=x509.ParsePKCS8PrivateKey(block.Bytes);if err!=nil {panic(err)}
 doc:=etree.NewDocument();if err:=doc.ReadFromFile(filepath.Join(dir,"rsa-encryption-control.xml"));err!=nil {panic(err)}
 value,err:=xmlenc.Decrypt(key,doc.Root());if err!=nil {panic(err)}
 if string(value)!="PUBLIC encryption control" {panic("wrong plaintext")}
 rows:=[]map[string]string{}
 for _,name:=range []string{"ml-kem-512","ml-kem-768","ml-kem-1024"} {
  uri:="http://www.w3.org/2026/08/xmldsig-more#"+name
  el:=etree.NewElement("EncryptedKey");el.CreateElement("EncryptionMethod").CreateAttr("Algorithm",uri)
  _,err:=xmlenc.Decrypt(key,el)
  row:=map[string]string{"uri":uri,"result":"unexpected-acceptance"}
  if err!=nil {row["result"]="error";row["diagnostic"]=err.Error();if _,ok:=err.(xmlenc.ErrAlgorithmNotImplemented);ok {row["result"]="unsupported"}}
  rows=append(rows,row)
 }
 result:=map[string]interface{}{"scope":"Key transport URI dispatch; not actual KEM decapsulation","classical_node_to_go":true,"results":rows}
 out,_:=json.MarshalIndent(result,"","  ");fmt.Println(string(out))
}
