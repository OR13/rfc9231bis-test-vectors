package org.apache.xml.security.test.dom.encryption;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.Security;
import javax.xml.parsers.DocumentBuilderFactory;
import org.apache.xml.security.Init;
import org.apache.xml.security.encryption.XMLCipher;
import org.apache.xml.security.encryption.XMLEncryptionException;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class PythonReverseInteropTest {
    private static Path dir;
    private static PrivateKey recipient;
    private static PrivateKey wrongRecipient;
    private static boolean addedProvider;

    @BeforeAll
    static void generate() throws Exception {
        addedProvider = Security.addProvider(new BouncyCastleProvider()) != -1;
        Init.init();
        dir = Path.of(System.getProperty("interop.dir"));
        var gen = KeyPairGenerator.getInstance("ML-KEM-768", "BC");
        var keypair = gen.generateKeyPair();
        recipient = keypair.getPrivate();
        wrongRecipient = gen.generateKeyPair().getPrivate();
        Files.write(dir.resolve("recipient.der"), keypair.getPublic().getEncoded());
        var process = new ProcessBuilder(System.getProperty("interop.python"),
            dir.resolve("produce_reverse_fixture.py").toString(), dir.toString()).inheritIO().start();
        if (!process.waitFor(30, TimeUnit.SECONDS)) {
            process.destroyForcibly();
            fail("Python fixture producer timed out");
        }
        assertEquals(0, process.exitValue(), "Python fixture producer failed");
    }

    @AfterAll
    static void restoreProvider() {
        if (addedProvider) {
            Security.removeProvider("BC");
        }
    }

    private byte[] decrypt(String file, PrivateKey key) throws Exception {
        var factory = DocumentBuilderFactory.newInstance();
        factory.setNamespaceAware(true);
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        var doc = factory.newDocumentBuilder().parse(dir.resolve(file + ".xml").toFile());
        var root = doc.getDocumentElement();
        var reader = XMLCipher.getInstance();
        reader.init(XMLCipher.DECRYPT_MODE, null);
        var data = reader.loadEncryptedData(doc, root);
        var unwrap = XMLCipher.getInstance();
        unwrap.init(XMLCipher.UNWRAP_MODE, key);
        var cek = unwrap.decryptKey(data.getKeyInfo().itemEncryptedKey(0),
            data.getEncryptionMethod().getAlgorithm());
        reader.init(XMLCipher.DECRYPT_MODE, cek);
        return reader.decryptToByteArray(root);
    }

    @Test void exactPlaintext() throws Exception {
        assertArrayEquals("<Interop>python-to-santuario-ml-kem-768</Interop>"
            .getBytes(StandardCharsets.US_ASCII), decrypt("valid", recipient));
    }
    @Test void rejectWrongRecipient() {
        assertThrows(XMLEncryptionException.class, () -> decrypt("valid", wrongRecipient));
    }
    @Test void rejectChangedEncapsulation() {
        assertThrows(XMLEncryptionException.class, () -> decrypt("tampered-encapsulation", recipient));
    }
    @Test void rejectChangedWrappedKey() {
        assertThrows(XMLEncryptionException.class, () -> decrypt("tampered-wrap", recipient));
    }
    @Test void rejectChangedGcmTag() {
        assertThrows(XMLEncryptionException.class, () -> decrypt("tampered-tag", recipient));
    }
}
