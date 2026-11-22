import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;

/**
 * Prints a new ECDSA P-256 server identity as XML snippets for the two config
 * files.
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
