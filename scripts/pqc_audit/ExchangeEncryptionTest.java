package org.apache.xml.security.test.dom.encryption;

import java.nio.file.*;
import java.security.*;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Base64;
import javax.xml.parsers.DocumentBuilderFactory;
import org.apache.xml.security.Init;
import org.apache.xml.security.encryption.XMLCipher;
import org.apache.xml.security.encryption.XMLEncryptionException;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class ExchangeEncryptionTest {
    byte[] decrypt(Path file,Path keyFile,String algorithm) throws Exception {
        byte[] der=Base64.getMimeDecoder().decode(Files.readString(keyFile).replaceAll("-----[^-]+-----",""));
        var key=KeyFactory.getInstance(algorithm,"BC").generatePrivate(new PKCS8EncodedKeySpec(der));
        var factory=DocumentBuilderFactory.newInstance();factory.setNamespaceAware(true);
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl",true);
        var doc=factory.newDocumentBuilder().parse(file.toFile());
        var cipher=XMLCipher.getInstance();cipher.init(XMLCipher.DECRYPT_MODE,null);
        var data=cipher.loadEncryptedData(doc,doc.getDocumentElement());
        var unwrap=XMLCipher.getInstance();unwrap.init(XMLCipher.UNWRAP_MODE,key);
        var cek=unwrap.decryptKey(data.getKeyInfo().itemEncryptedKey(0),data.getEncryptionMethod().getAlgorithm());
        cipher.init(XMLCipher.DECRYPT_MODE,cek);return cipher.decryptToByteArray(doc.getDocumentElement());
    }
    @Test void exchanges() throws Exception {
        boolean added=Security.addProvider(new BouncyCastleProvider())!=-1;
        try {
            Init.init();Path dir=Path.of(System.getProperty("exchange.dir"));
            StringBuilder rows=new StringBuilder("id\tresult\tdiagnostic\n");
            for(String id:new String[]{"rsa-gcm","rsa-cbc","ml-kem-direct","ml-kem-ghc"}){
                boolean pq=id.startsWith("ml-kem");String alg=pq?"ML-KEM-768":"RSA";
                Path key=dir.resolve(pq?"ml-kem-768-private.pem":"control-private.pem");
                Path file=dir.resolve(id+".xml");
                if(id.equals("ml-kem-direct")){
                    var error=assertThrows(XMLEncryptionException.class,()->decrypt(file,key,alg));
                    assertTrue(error.toString().contains("unwrap data must be at least 16 bytes"),error.toString());
                    rows.append(id+"\trejected\t"+error.toString().replace('\n',' ')+"\n");continue;
                }
                String expected=id.equals("ml-kem-ghc")?"<Interop>python-to-santuario-ml-kem-768</Interop>":"<Interop>PUBLIC cross-stack encryption</Interop>";
                assertEquals(expected,new String(decrypt(file,key,alg),java.nio.charset.StandardCharsets.UTF_8));
                Path wrong=dir.resolve(pq?"ml-kem-768-wrong.pem":"rsa-wrong.pem");
                assertThrows(XMLEncryptionException.class,()->decrypt(file,wrong,alg));
                if(!id.equals("rsa-cbc"))assertThrows(XMLEncryptionException.class,()->decrypt(dir.resolve(id+"-tampered.xml"),key,alg));
                rows.append(id+"\tdecrypted\twrong key and applicable GCM tampering rejected\n");
            }
            Files.writeString(dir.resolve("santuario-encryption.tsv"),rows.toString());
        }finally{if(added)Security.removeProvider("BC");}
    }
}
