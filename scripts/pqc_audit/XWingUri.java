import org.apache.xml.security.utils.KeyUtils;
import org.apache.xml.security.encryption.XMLEncryptionException;

class XWingUri {
    public static void main(String[] args) throws Exception {
        String prefix = "http://www.w3.org/2026/08/xmldsig-more#";
        KeyUtils.validateKemAlgorithm(prefix + "ml-kem-768");
        try {
            KeyUtils.validateKemAlgorithm(prefix + "x-wing");
            System.out.println("accepted");
        } catch (XMLEncryptionException e) {
            System.out.println("rejected");
        }
    }
}
