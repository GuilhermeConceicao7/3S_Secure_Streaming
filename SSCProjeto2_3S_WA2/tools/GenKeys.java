import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;

/**
 * Prints a new EC P-256 key pair in Base64 (PKCS#8 private / X.509 public).
 * Used for the admin key and the AS's ECIES key. The XML tags are the WA1
 * format: the Stream Server now uses a PKCS#12 keystore (scripts/gen-pki.ps1).
 */
public class GenKeys {
    public static void main(String[] args) throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair kp = kpg.generateKeyPair();
        System.out.println("<!-- sservercrypto.config (secret!) -->");
        System.out.println("<ServerIdentity><PrivateKey>"
                + Base64.getEncoder().encodeToString(kp.getPrivate().getEncoded()) + "</PrivateKey></ServerIdentity>");
        System.out.println("<!-- proxycrypto.config -->");
        System.out.println("<TrustedServer><PublicKey>"
                + Base64.getEncoder().encodeToString(kp.getPublic().getEncoded()) + "</PublicKey></TrustedServer>");
    }
}
