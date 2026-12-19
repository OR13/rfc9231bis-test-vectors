import org.apache.xml.security.utils.KeyUtils;
import org.apache.xml.security.encryption.XMLEncryptionException;

/** URI checks only. No key transport or decryption is performed. */
class ClassicalGhc {
    public static void main(String[] args) throws Exception {
        String ml = "http://www.w3.org/2026/08/xmldsig-more#ml-kem-768";
        KeyUtils.validateKemAlgorithm(ml);
        System.out.println("{\"control\":\"" + ml + "\",\"uris\":{");
        for (String method : new String[]{"rsaes-kem", "ecies-kem"}) {
            String uri = "http://www.w3.org/2010/xmlsec-ghc#" + method;
            String result = "accepted";
            try {
                KeyUtils.validateKemAlgorithm(uri);
            } catch (XMLEncryptionException e) {
                result = "rejected";
            }
            System.out.println("\"" + uri + "\":\"" + result + "\"" + (method.equals("rsaes-kem") ? "," : ""));
        }
        System.out.println("}}");
    }
}
