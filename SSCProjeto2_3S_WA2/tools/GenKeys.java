import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.Base64;

/** Prints a new Ed25519 server identity as XML snippets for the two config files. */
public class GenKeys {
    public static void main(String[] args) throws Exception {
        KeyPair kp = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        System.out.println("<!-- sservercrypto.config (secret!) -->");
        System.out.println("<ServerIdentity><PrivateKey>" + Base64.getEncoder().encodeToString(kp.getPrivate().getEncoded()) + "</PrivateKey></ServerIdentity>");
        System.out.println("<!-- proxycrypto.config -->");
        System.out.println("<TrustedServer><PublicKey>" + Base64.getEncoder().encodeToString(kp.getPublic().getEncoded()) + "</PublicKey></TrustedServer>");
    }
}
