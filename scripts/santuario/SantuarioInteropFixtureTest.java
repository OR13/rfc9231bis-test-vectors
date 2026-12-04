package org.apache.xml.security.test.dom.encryption;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Security;
import java.security.spec.X509EncodedKeySpec;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.transform.TransformerFactory;
import javax.xml.transform.dom.DOMSource;
import javax.xml.transform.stream.StreamResult;
import org.apache.xml.security.Init;
import org.apache.xml.security.encryption.XMLCipher;
import org.apache.xml.security.encryption.params.HKDFParams;
import org.apache.xml.security.encryption.params.KeyEncapsulationParameters;
import org.apache.xml.security.keys.KeyInfo;
import org.apache.xml.security.signature.XMLSignature;
import org.apache.xml.security.utils.EncryptionConstants;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.Test;

/** Synthetic fixture producer; the private test key stays on the Python side. */
class SantuarioInteropFixtureTest {
    @Test
    void exportMlKem768() throws Exception {
        Path directory = Path.of(System.getProperty("santuario.interop.dir"));
        boolean addedProvider = Security.addProvider(new BouncyCastleProvider()) != -1;
        try {
            Init.init();
            PublicKey recipient = KeyFactory.getInstance("ML-KEM-768", "BC").generatePublic(
                    new X509EncodedKeySpec(Files.readAllBytes(directory.resolve("recipient.der"))));
            var factory = DocumentBuilderFactory.newInstance();
            factory.setNamespaceAware(true);
            var document = factory.newDocumentBuilder().newDocument();
            var payload = document.createElement("Interop");
            payload.setTextContent("santuario-to-python-ml-kem-768");
            document.appendChild(payload);

            KeyGenerator aes = KeyGenerator.getInstance("AES");
            aes.init(256);
            SecretKey cek = aes.generateKey();
            var hkdf = HKDFParams.createBuilder(256, XMLSignature.ALGO_ID_MAC_HMAC_SHA256)
                    .salt("santuario-test-salt".getBytes(StandardCharsets.US_ASCII))
                    .info("xmlenc-interop-v1".getBytes(StandardCharsets.US_ASCII))
                    .build();
            var parameters = new KeyEncapsulationParameters(
                    EncryptionConstants.ALGO_ID_KEYTRANSPORT_MLKEM_768, hkdf);
            XMLCipher wrapper = XMLCipher.getInstance(EncryptionConstants.ALGO_ID_KEYWRAP_AES256);
            wrapper.init(XMLCipher.WRAP_MODE, recipient);
            var keyInfo = new KeyInfo(document);
            keyInfo.add(wrapper.encryptKey(document, cek, parameters, null));

            XMLCipher cipher = XMLCipher.getInstance(XMLCipher.AES_256_GCM);
            cipher.init(XMLCipher.ENCRYPT_MODE, cek);
            cipher.getEncryptedData().setKeyInfo(keyInfo);
            var ciphertext = cipher.doFinal(document, payload, false);
            try (var output = Files.newOutputStream(directory.resolve("ml-kem-768.xml"))) {
                TransformerFactory.newInstance().newTransformer().transform(
                        new DOMSource(ciphertext), new StreamResult(output));
            }
        } finally {
            if (addedProvider) {
                Security.removeProvider("BC");
            }
        }
    }
}
