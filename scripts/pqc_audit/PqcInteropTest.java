package org.apache.xml.security.test.dom.signature;

import java.nio.file.*;
import java.security.*;
import java.security.spec.*;
import java.util.Base64;
import org.apache.xml.security.Init;
import org.apache.xml.security.signature.XMLSignature;
import org.apache.xml.security.utils.XMLUtils;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;
import org.w3c.dom.*;

/** Public corpus fixtures; uses the library's native XML verification/signing. */
class PqcInteropTest {
    static final String DS = "http://www.w3.org/2000/09/xmldsig#";
    static byte[] der(Path path) throws Exception {
        return Base64.getMimeDecoder().decode(Files.readString(path)
            .replaceAll("-----[^-]+-----", ""));
    }
    static Document read(Path path) throws Exception {
        try (var in = Files.newInputStream(path)) {
            Document doc = XMLUtils.read(in, false);
            ((Element) doc.getElementsByTagName("Payload").item(0)).setIdAttribute("Id", true);
            return doc;
        }
    }
    static XMLSignature signature(Document doc) throws Exception {
        return new XMLSignature((Element)doc.getElementsByTagNameNS(DS, "Signature").item(0), "", true);
    }
    @Test void corpus() throws Exception {
        Init.init();
        Path dir = Path.of(System.getProperty("interop.dir"));
        StringBuilder report = new StringBuilder("id\tresult\tdiagnostic\n");
        for (String line : Files.readAllLines(dir.resolve("cases.tsv"))) {
            String[] fields = line.split("\t"); String id = fields[0], algorithm = fields[1];
            boolean context = fields[2].equals("context");
            KeyFactory factory = KeyFactory.getInstance(algorithm);
            PublicKey pub = factory.generatePublic(new X509EncodedKeySpec(der(dir.resolve(id+"-public.pem"))));
            Document doc = read(dir.resolve(id+".xml"));
            if (context) {
                try {
                    assertFalse(signature(doc).checkSignatureValue(pub), "unexpected context acceptance");
                    report.append(id+"\trejected-context\tfalse\n");
                } catch (org.apache.xml.security.exceptions.XMLSecurityException e) {
                    report.append(id+"\trejected-context\t"+e.getMessage().replace('\n',' ')+"\n");
                }
                continue;
            }
            assertTrue(signature(doc).checkSignatureValue(pub), id);
            Document bad = read(dir.resolve(id+".xml"));
            bad.getElementsByTagName("Payload").item(0).setTextContent("tampered");
            assertFalse(signature(bad).checkSignatureValue(pub));
            bad = read(dir.resolve(id+".xml"));
            Element sv = (Element) bad.getElementsByTagNameNS(DS,"SignatureValue").item(0);
            byte[] bytes = Base64.getMimeDecoder().decode(sv.getTextContent()); bytes[0] ^= 1;
            sv.setTextContent(Base64.getEncoder().encodeToString(bytes));
            assertFalse(signature(bad).checkSignatureValue(pub));
            KeyPairGenerator gen = KeyPairGenerator.getInstance(algorithm);
            if (algorithm.equals("RSA")) { gen.initialize(2048); }
            KeyPair reverseKey = gen.generateKeyPair();
            assertFalse(signature(doc).checkSignatureValue(reverseKey.getPublic()));
            XMLSignature signer = signature(doc);
            // Parsed manifests lazily instantiate references; load before signing.
            signer.getSignedInfo().item(0);
            signer.sign(reverseKey.getPrivate());
            assertTrue(signature(doc).checkSignatureValue(reverseKey.getPublic()));
            Files.writeString(dir.resolve(id+"-reverse-public.pem"), "-----BEGIN PUBLIC KEY-----\n"
                +Base64.getMimeEncoder(64,new byte[]{'\n'}).encodeToString(reverseKey.getPublic().getEncoded())
                +"\n-----END PUBLIC KEY-----\n");
            try (var out = Files.newOutputStream(dir.resolve(id+"-reverse.xml"))) { XMLUtils.outputDOM(doc,out); }
            report.append(id+"\tverified-and-resigned\tpayload/signature/wrong-key rejected\n");
        }
        Files.writeString(dir.resolve("java-results.tsv"),report.toString());
    }
}
