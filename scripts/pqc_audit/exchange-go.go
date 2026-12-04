package main
import (
 "crypto/mlkem"
 "crypto/rand"
 "crypto/x509"
 "encoding/json"
 "encoding/pem"
 "fmt"
 "os"
 "path/filepath"
 "strings"
 "github.com/beevik/etree"
 "github.com/crewjam/saml/xmlenc"
)
type Case struct {ID,File,Key,Plaintext,Tampered string;WrongKey string `json:"wrong_key"`}
func main(){
 dir:=os.Args[1]
 read:=func(name string)[]byte{data,err:=os.ReadFile(filepath.Join(dir,name));if err!=nil{panic(err)};return data}
 var cases []Case;if err:=json.Unmarshal(read("encryption-manifest.json"),&cases);err!=nil{panic(err)}
 consume:=func(row Case,file string,wrong bool)([]byte,error){
  var key interface{}
  if strings.HasPrefix(row.ID,"ml-kem") {
   seed:=read("ml-kem-768-seed.bin");if wrong{seed=make([]byte,64);if _,err:=rand.Read(seed);err!=nil{return nil,err}}
   var err error;key,err=mlkem.NewDecapsulationKey768(seed);if err!=nil{return nil,err}
  }else{
   name:=row.Key;if wrong{name=row.WrongKey};block,_:=pem.Decode(read(name));if block==nil{return nil,fmt.Errorf("invalid PEM")}
   var err error;key,err=x509.ParsePKCS8PrivateKey(block.Bytes);if err!=nil{return nil,err}
  }
  doc:=etree.NewDocument();if err:=doc.ReadFromBytes(read(file));err!=nil{return nil,err}
  return xmlenc.Decrypt(key,doc.Root())
 }
 rows:=[]map[string]interface{}{};control:=false
 for _,row:=range cases{
  result:=map[string]interface{}{"id":row.ID,"operation":"decrypt","actual_pq_key":strings.HasPrefix(row.ID,"ml-kem")}
  plaintext,err:=consume(row,row.File,false)
  if err!=nil {result["result"]="rejected";result["diagnostic"]=err.Error();rows=append(rows,result);continue}
  if string(plaintext)!=row.Plaintext{panic("wrong plaintext")}
  if _,err:=consume(row,row.File,true);err==nil{panic("wrong key accepted")}
  if row.Tampered!=""{if _,err:=consume(row,row.Tampered,false);err==nil{panic("tampering accepted")}}
  result["result"]="decrypted";result["wrong_key_rejected"]=true;result["tampered_rejected"]=row.Tampered!="";rows=append(rows,result)
  if row.ID=="rsa-gcm"{control=true}
 }
 if !control{panic("classical control failed")};data,_:=json.MarshalIndent(map[string]interface{}{"library":"crewjam/xmlenc","results":rows},"","  ");fmt.Println(string(data))
}
