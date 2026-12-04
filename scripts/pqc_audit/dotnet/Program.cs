using System.Security.Cryptography;
using System.Security.Cryptography.Xml;
using System.Text.Json;
using System.Xml;

var dir = args[0];
using var rsa = RSA.Create();
rsa.ImportFromPem(File.ReadAllText(Path.Combine(dir,"control-public.pem")));
bool Verify(string id) {
    var doc = new XmlDocument { PreserveWhitespace = true, XmlResolver = null };
    doc.Load(Path.Combine(dir,id+".xml"));
    var signed = new SignedXml(doc);
    signed.LoadXml((XmlElement)doc.GetElementsByTagName("Signature",SignedXml.XmlDsigNamespaceUrl)[0]);
    return signed.CheckSignature(rsa);
}
if (!Verify("rsa-control") || Verify("rsa-control-tampered")) throw new Exception("classical control failed");
var cases = JsonSerializer.Deserialize<List<Dictionary<string,string>>>(File.ReadAllText(Path.Combine(dir,"manifest.json")));
foreach (var row in cases) {
    try { row["result"] = Verify(row["id"]) ? "verified" : "verification-failed"; }
    catch (CryptographicException ex) {
        row["result"] = ex.Message.Contains("SignatureDescription") ? "unsupported" : "error";
        row["diagnostic"] = ex.Message;
    }
}
Console.WriteLine(JsonSerializer.Serialize(new {runtime=Environment.Version.ToString(), library=typeof(SignedXml).Assembly.FullName,
    scope="Stock URI dispatch with RSA control key; not PQ key import or PQ verification", classical_tampering_rejected=true, results=cases},new JsonSerializerOptions{WriteIndented=true}));
