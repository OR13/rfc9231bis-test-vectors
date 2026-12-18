import java.security.SecureRandom;
import java.util.HexFormat;
import java.util.Arrays;
import org.bouncycastle.pqc.crypto.xwing.*;

class XWingInterop {
    public static void main(String[] args) {
        var hex = HexFormat.of();
        var key = new XWingPrivateKeyParameters(hex.parseHex(args[0]));
        var pk = key.getPublicKeyParameters();
        if (!Arrays.equals(pk.getEncoded(), hex.parseHex(args[1])))
            throw new IllegalArgumentException("public key mismatch");
        var ss = new XWingKEMExtractor(key).extractSecret(hex.parseHex(args[2]));
        var fresh = new XWingKEMGenerator(new SecureRandom()).generateEncapsulated(pk);
        System.out.println(hex.formatHex(ss));
        System.out.println(hex.formatHex(fresh.getEncapsulation()));
        System.out.println(hex.formatHex(fresh.getSecret()));
    }
}
