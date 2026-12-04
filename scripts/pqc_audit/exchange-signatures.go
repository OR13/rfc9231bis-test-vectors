package main
import (
 "crypto/x509"
 "encoding/json"
 "encoding/pem"
 "fmt"
 "os"
 "path/filepath"
 "github.com/beevik/etree"
 dsig "github.com/russellhaering/goxmldsig"
)
func main(){
 dir:=os.Args[1];rows:=[]map[string]interface{}{}
 verify:=func(id string,tampered bool)error{
  name:="control.crt";if id!="rsa-control"{name="ml-dsa-65.crt"}
  bytes,err:=os.ReadFile(filepath.Join(dir,name));if err!=nil{return err};block,_:=pem.Decode(bytes);if block==nil{return fmt.Errorf("invalid PEM")}
  cert,err:=x509.ParseCertificate(block.Bytes);if err!=nil{return fmt.Errorf("actual certificate import: %w",err)}
  ctx:=dsig.NewDefaultValidationContext(&dsig.MemoryX509CertificateStore{Roots:[]*x509.Certificate{cert}});ctx.IdAttribute="ID"
  file:=id+".xml";if tampered{file=id+"-tampered.xml"}
  doc:=etree.NewDocument();if err:=doc.ReadFromFile(filepath.Join(dir,file));err!=nil{return err}
  _,err=ctx.Validate(doc.Root());return err
 }
 for _,id:=range []string{"rsa-control","ml-dsa-65-empty"}{
  row:=map[string]interface{}{"id":id,"operation":"verify","actual_pq_key":id!="rsa-control"}
  err:=verify(id,false)
  if err!=nil{row["result"]="rejected";row["diagnostic"]=err.Error()}else{
   if verify(id,true)==nil{panic("tampering accepted")};row["result"]="verified";row["tampered_rejected"]=true
  };rows=append(rows,row)
 }
 if rows[0]["result"]!="verified"{panic(rows)}
 data,_:=json.MarshalIndent(map[string]interface{}{"library":"goxmldsig","results":rows},"","  ");fmt.Println(string(data))
}
