import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.spec.ChaCha20ParameterSpec;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Protects ONE message with the negotiated AEAD suite (one instance per direction, one key per direction).
 * A new random 12-byte nonce (IV) is used for every message and sent in front of the ciphertext:
 *   IV || ciphertext + 16-byte tag      (the aad = version | release | type | sequence number is authenticated too)
 * The non-AEAD branches (CBC/CTR + HMAC, plain ChaCha20) are left over from WA1 and are never used now.
 */
public class Crypto {
    private static SecureRandom random = new SecureRandom();

    private Config.Suite suite;
    private SecretKeySpec key;
    private byte[] macKey;

    public Crypto(Config.Suite suite, byte[] encKey, byte[] macKey) {
        this.suite = suite;
        this.key = new SecretKeySpec(encKey, suite.alg.equals("AES") ? "AES" : "ChaCha20");
        this.macKey = macKey;
    }

    private Cipher cipher(int mode, byte[] iv) throws Exception {
        Cipher c = Cipher.getInstance(suite.transformation());           // e.g. "AES/GCM/NoPadding" (as in the labs)
        if (suite.mode.equals("GCM")) c.init(mode, key, new GCMParameterSpec(128, iv));
        else if (suite.alg.equals("ChaCha20") && !suite.aead()) c.init(mode, key, new ChaCha20ParameterSpec(iv, 1));   // WA1 leftover: plain ChaCha20 (never used now)
        else c.init(mode, key, new IvParameterSpec(iv));
        return c;
    }

    public byte[] seal(byte[] aad, byte[] plaintext) throws Exception {
        byte[] iv = new byte[suite.ivLen()];
        random.nextBytes(iv);
        Cipher c = cipher(Cipher.ENCRYPT_MODE, iv);
        if (suite.aead()) c.updateAAD(aad);
        byte[] msg = Utils.concat(iv, c.doFinal(plaintext));
        if (suite.aead()) return msg;
        return Utils.concat(msg, Utils.hmac(suite.macJca(), macKey, aad, msg));
    }

    public byte[] open(byte[] aad, byte[] sealed) throws Exception {
        int tagLen = suite.aead() ? 0 : suite.macLen();
        if (sealed.length < suite.ivLen() + tagLen + 1) throw new Exception("message too short");
        byte[] msg = Arrays.copyOf(sealed, sealed.length - tagLen);
        if (!suite.aead()) {
            byte[] tag = Arrays.copyOfRange(sealed, msg.length, sealed.length);
            if (!MessageDigest.isEqual(tag, Utils.hmac(suite.macJca(), macKey, aad, msg)))
                throw new Exception("MAC verification failed");
        }
        byte[] iv = Arrays.copyOf(msg, suite.ivLen());
        Cipher c = cipher(Cipher.DECRYPT_MODE, iv);
        if (suite.aead()) c.updateAAD(aad);
        try {
            return c.doFinal(msg, iv.length, msg.length - iv.length);
        } catch (Exception e) {
            throw new Exception("decryption/authentication failed");
        }
    }
}
