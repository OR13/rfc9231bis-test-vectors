using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Text.Json;
using System.Xml;

string dir=args[0];
string Read(string name)=>File.ReadAllText(Path.Combine(dir,name));
XmlDocument Load(string name){var d=new XmlDocument{PreserveWhitespace=true,XmlResolver=null};d.LoadXml(Read(name));return d;}
var results=new List<Dictionary<string,object>>();
foreach(var id in new[]{"rsa-control","ml-dsa-65-empty"}){
    var row=new Dictionary<string,object>{{"id",id},{"operation","verify"},{"actual_pq_key",id.StartsWith("ml-dsa")}};
    try {
        var doc=Load(id+".xml");var sig=new SignedXml(doc);
        sig.LoadXml((XmlElement)doc.GetElementsByTagName("Signature",SignedXml.XmlDsigNamespaceUrl)[0]);
        using var cert=X509CertificateLoader.LoadCertificateFromFile(Path.Combine(dir,id=="rsa-control"?"control.crt":"ml-dsa-65.crt"));
        if(!sig.CheckSignature(cert,true))throw new CryptographicException("Signature verification returned false");
        row["result"]="verified";
    }catch(Exception ex){row["result"]="rejected";row["diagnostic"]=ex.GetType().Name+": "+ex.Message;}
    results.Add(row);
}
var cases=JsonSerializer.Deserialize<List<Dictionary<string,string>>>(Read("encryption-manifest.json"));
string Decrypt(Dictionary<string,string> c,string file,string keyFile){
    var doc=Load(file);var encrypted=new EncryptedXml(doc);
    using var rsa=RSA.Create();
    if(c["id"].StartsWith("ml-kem")){
        // Actual PQ key import and the stock EncryptedXml key-mapping API.
        // No RSA substitute and no custom XML algorithm registration.
        using var kem=MLKem.ImportFromPem(Read(keyFile));
        encrypted.AddKeyNameMapping("recipient",kem);
        encrypted.DecryptDocument();
    }else{
        rsa.ImportFromPem(Read(keyFile));encrypted.AddKeyNameMapping("recipient",rsa);encrypted.DecryptDocument();
    }
    return doc.DocumentElement.OuterXml;
}
foreach(var c in cases){
    var row=new Dictionary<string,object>{{"id",c["id"]},{"operation","decrypt"},{"actual_pq_key",c["id"].StartsWith("ml-kem")}};
    string plaintext;
    try{plaintext=Decrypt(c,c["file"],c["key"]);}
    catch(Exception ex){row["result"]="rejected";row["diagnostic"]=ex.GetType().Name+": "+ex.Message;results.Add(row);continue;}
    if(plaintext!=c["plaintext"])throw new Exception("Wrong plaintext: "+plaintext);
    bool rejected=false;try{Decrypt(c,c["file"],c["wrong_key"]);}catch{rejected=true;}
    if(!rejected)throw new Exception("Wrong key accepted");
    row["result"]="decrypted";row["wrong_key_rejected"]=true;results.Add(row);
}
if(!results.Any(r=>(string)r["id"]=="rsa-cbc"&&(string)r["result"]=="decrypted") ||
   !results.Any(r=>(string)r["id"]=="rsa-control"&&(string)r["result"]=="verified"))throw new Exception("Classical controls failed: "+JsonSerializer.Serialize(results));
Console.WriteLine(JsonSerializer.Serialize(new{runtime=Environment.Version.ToString(),mldsa_supported=MLDsa.IsSupported,mlkem_supported=MLKem.IsSupported,results},new JsonSerializerOptions{WriteIndented=true}));
