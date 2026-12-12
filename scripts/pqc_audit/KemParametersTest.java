package org.apache.xml.security.test.dom.encryption;

import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.*;
import java.security.spec.X509EncodedKeySpec;
import javax.crypto.KeyGenerator;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.transform.TransformerFactory;
import javax.xml.transform.dom.DOMSource;
import javax.xml.transform.stream.StreamResult;
import org.apache.xml.security.Init;
import org.apache.xml.security.encryption.XMLCipher;
import org.apache.xml.security.encryption.XMLEncryptionException;
import org.apache.xml.security.encryption.params.HKDFParams;
import org.apache.xml.security.encryption.params.KeyEncapsulationParameters;
import org.apache.xml.security.keys.KeyInfo;
import org.apache.xml.security.signature.XMLSignature;
import org.apache.xml.security.utils.EncryptionConstants;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import static org.junit.jupiter.api.Assertions.*;

/** Fresh complete GHC messages, consumed and produced through native DOM APIs. */
class KemParametersTest {
    @ParameterizedTest @ValueSource(ints={512,768,1024})
    void exchange(int parameter) throws Exception {
        boolean added=Security.addProvider(new BouncyCastleProvider())!=-1;
        try {
            Init.init();
            Path dir=Path.of(System.getProperty("kem.parameters.dir"),String.valueOf(parameter));
            String algorithm="ML-KEM-"+parameter;
            Path key=dir.resolve("recipient.pem");
            var consumer=new ExchangeEncryptionTest();
            assertArrayEquals(("<Interop>python-to-santuario-ml-kem-"+parameter+"</Interop>").getBytes(StandardCharsets.UTF_8),
                consumer.decrypt(dir.resolve("valid.xml"),key,algorithm));
            assertThrows(XMLEncryptionException.class,()->consumer.decrypt(dir.resolve("valid.xml"),dir.resolve("wrong.pem"),algorithm));
            for(String mutation:new String[]{"encapsulation","wrap","tag"})
                assertThrows(XMLEncryptionException.class,()->consumer.decrypt(dir.resolve("tampered-"+mutation+".xml"),key,algorithm));

            var recipient=KeyFactory.getInstance(algorithm,"BC").generatePublic(new X509EncodedKeySpec(Files.readAllBytes(dir.resolve("recipient.der"))));
            var factory=DocumentBuilderFactory.newInstance();factory.setNamespaceAware(true);
            var doc=factory.newDocumentBuilder().newDocument();var payload=doc.createElement("Interop");
            payload.setTextContent("java-to-python-ml-kem-"+parameter);doc.appendChild(payload);
            var gen=KeyGenerator.getInstance("AES");gen.init(256);var cek=gen.generateKey();
            var hkdf=HKDFParams.createBuilder(256,XMLSignature.ALGO_ID_MAC_HMAC_SHA256)
                .salt("santuario-test-salt".getBytes(StandardCharsets.US_ASCII))
                .info("xmlenc-interop-v1".getBytes(StandardCharsets.US_ASCII)).build();
            String uri="http://www.w3.org/2026/08/xmldsig-more#ml-kem-"+parameter;
            var parameters=new KeyEncapsulationParameters(uri,hkdf);
            var wrapper=XMLCipher.getInstance(EncryptionConstants.ALGO_ID_KEYWRAP_AES256);wrapper.init(XMLCipher.WRAP_MODE,recipient);
            var info=new KeyInfo(doc);info.add(wrapper.encryptKey(doc,cek,parameters,null));
            var cipher=XMLCipher.getInstance(XMLCipher.AES_256_GCM);cipher.init(XMLCipher.ENCRYPT_MODE,cek);cipher.getEncryptedData().setKeyInfo(info);
            var encrypted=cipher.doFinal(doc,payload,false);
            try(var out=Files.newOutputStream(dir.resolve("java.xml"))){
                TransformerFactory.newInstance().newTransformer().transform(new DOMSource(encrypted),new StreamResult(out));
            }
        } finally { if(added)Security.removeProvider("BC"); }
    }
}
