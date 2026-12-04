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

class CrossProfileTest {
    byte[] decrypt(Path file, PrivateKey key) throws Exception {
        var factory=DocumentBuilderFactory.newInstance();factory.setNamespaceAware(true);
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl",true);
        var doc=factory.newDocumentBuilder().parse(file.toFile());
        var cipher=XMLCipher.getInstance();cipher.init(XMLCipher.DECRYPT_MODE,null);
        var data=cipher.loadEncryptedData(doc,doc.getDocumentElement());
        var unwrap=XMLCipher.getInstance();unwrap.init(XMLCipher.UNWRAP_MODE,key);
        var cek=unwrap.decryptKey(data.getKeyInfo().itemEncryptedKey(0),data.getEncryptionMethod().getAlgorithm());
        cipher.init(XMLCipher.DECRYPT_MODE,cek);
        return cipher.decryptToByteArray(doc.getDocumentElement());
    }
    @Test void directProfile() throws Exception {
        boolean added=Security.addProvider(new BouncyCastleProvider())!=-1;
        try {
            Init.init();Path dir=Path.of(System.getProperty("cross.dir"));
            byte[] der=Base64.getMimeDecoder().decode(Files.readString(dir.resolve("recipient.pem")).replaceAll("-----[^-]+-----",""));
            var key=KeyFactory.getInstance("ML-KEM-768","BC").generatePrivate(new PKCS8EncodedKeySpec(der));
            assertEquals("<Interop>santuario-to-python-ml-kem-768</Interop>",new String(decrypt(Path.of(System.getProperty("cross.control")),key),java.nio.charset.StandardCharsets.UTF_8));
            var error=assertThrows(XMLEncryptionException.class,()->decrypt(dir.resolve("native.xml"),key));
            Files.writeString(dir.resolve("santuario-direct-rejection.txt"),error.toString()+"\n");
        } finally {if(added)Security.removeProvider("BC");}
    }
}
