import java.io.*;
import java.security.*;
import java.security.spec.*;
import java.util.Base64;
import javax.crypto.*;
import javax.crypto.spec.*;
import org.bouncycastle.crypto.kems.*;
import org.bouncycastle.crypto.params.*;
import org.bouncycastle.crypto.signers.MLDSASigner;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.pqc.crypto.xwing.*;

class BouncyChecks {
    static final Provider BC = new BouncyCastleProvider();
    static byte[] decode(String value) { return Base64.getDecoder().decode(value); }
    static String encode(byte[] value) { return Base64.getEncoder().encodeToString(value); }

    static boolean verify(MLDSAPublicKeyParameters pk, byte[] msg, byte[] ctx, byte[] sig) {
        var verifier = new MLDSASigner();
        verifier.init(false, new ParametersWithContext(pk, ctx));
        verifier.update(msg, 0, msg.length);
        return verifier.verifySignature(sig);
    }

    static void check(String[] f) throws Exception {
        String id = f[0], alg = f[1];
        if (alg.startsWith("ml-dsa-")) {
            var params = switch (alg) {
                case "ml-dsa-44" -> MLDSAParameters.ml_dsa_44;
                case "ml-dsa-65" -> MLDSAParameters.ml_dsa_65;
                case "ml-dsa-87" -> MLDSAParameters.ml_dsa_87;
                default -> throw new IllegalArgumentException(alg);
            };
            var key = new MLDSAPublicKeyParameters(params, decode(f[2]));
            byte[] msg = decode(f[3]), context = decode(f[4]), sig = decode(f[5]);
            if (!verify(key, msg, context, sig) || verify(key, msg, new byte[]{1}, sig))
                throw new AssertionError(id);
            sig[0] ^= 1;
            if (verify(key, msg, context, sig)) throw new AssertionError(id);
        } else if (alg.equals("rsa-sha256")) {
            var key = KeyFactory.getInstance("RSA", BC).generatePublic(new X509EncodedKeySpec(decode(f[2])));
            var verifier = Signature.getInstance("SHA256withRSA", BC);
            verifier.initVerify(key);
            byte[] msg = decode(f[3]), sig = decode(f[4]);
            verifier.update(msg);
            if (!verifier.verify(sig)) throw new AssertionError(id);
            sig[0] ^= 1;
            verifier.update(msg);
            if (verifier.verify(sig)) throw new AssertionError(id);
        } else if (alg.equals("rsa-gcm")) {
            var key = KeyFactory.getInstance("RSA", BC).generatePrivate(new PKCS8EncodedKeySpec(decode(f[2])));
            var oaep = Cipher.getInstance("RSA/ECB/OAEPWithSHA-1AndMGF1Padding", BC);
            oaep.init(Cipher.DECRYPT_MODE, key);
            var aes = new SecretKeySpec(oaep.doFinal(decode(f[3])), "AES");
            byte[] data = decode(f[4]);
            var gcm = Cipher.getInstance("AES/GCM/NoPadding", BC);
            for (int i = 0; i < 2; i++) {
                gcm.init(Cipher.DECRYPT_MODE, aes, new GCMParameterSpec(128, data, 0, 12));
                try {
                    byte[] clear = gcm.doFinal(data, 12, data.length - 12);
                    if (i != 0 || !MessageDigest.isEqual(clear, decode(f[5]))) throw new AssertionError(id);
                } catch (AEADBadTagException e) {
                    if (i == 0) throw e;
                }
                data[data.length-1] ^= 1;
            }
        } else {
            byte[] seed = decode(f[2]), ct = decode(f[3]), pk, secret;
            org.bouncycastle.crypto.SecretWithEncapsulation fresh;
            if (alg.equals("x-wing")) {
                var key = new XWingPrivateKeyParameters(seed);
                pk = key.getPublicKeyParameters().getEncoded();
                secret = new XWingKEMExtractor(key).extractSecret(ct);
                fresh = new XWingKEMGenerator(new SecureRandom()).generateEncapsulated(key.getPublicKeyParameters());
            } else {
                var params = switch (alg) {
                    case "ml-kem-512" -> MLKEMParameters.ml_kem_512;
                    case "ml-kem-768" -> MLKEMParameters.ml_kem_768;
                    case "ml-kem-1024" -> MLKEMParameters.ml_kem_1024;
                    default -> throw new IllegalArgumentException(alg);
                };
                var key = new MLKEMPrivateKeyParameters(params, seed);
                pk = key.getPublicKey();
                secret = new MLKEMExtractor(key).extractSecret(ct);
                fresh = new MLKEMGenerator(new SecureRandom()).generateEncapsulated(key.getPublicKeyParameters());
            }
            System.out.println(String.join("\t", id, encode(pk), encode(secret),
                encode(fresh.getEncapsulation()), encode(fresh.getSecret())));
            return;
        }
        System.out.println(id);
    }

    public static void main(String[] args) throws Exception {
        var reader = new BufferedReader(new InputStreamReader(System.in));
        for (String line; (line = reader.readLine()) != null;) check(line.split("\t", -1));
    }
}
