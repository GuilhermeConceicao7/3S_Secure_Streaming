import java.io.ByteArrayOutputStream;
import java.security.MessageDigest;
import java.util.Base64;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Auxiliar functions (toHex is the one from the labs; the others are small
 * crypto helpers).
 */
public class Utils {
    private static String digits = "0123456789abcdef";

    /** Hexadecimal string of the first 'length' bytes of data (from the labs). */
    public static String toHex(byte[] data, int length) {
        StringBuffer buf = new StringBuffer();
        for (int i = 0; i != length; i++) {
            int v = data[i] & 0xff;
            buf.append(digits.charAt(v >> 4));
            buf.append(digits.charAt(v & 0xf));
        }
        return buf.toString();
    }

    public static String toHex(byte[] data) {
        return toHex(data, data.length);
    }

    public static byte[] fromBase64(String s) {
        return Base64.getDecoder().decode(s.replaceAll("\\s", ""));
    }

    public static byte[] concat(byte[]... parts) throws Exception {
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        for (byte[] p : parts)
            o.write(p);
        return o.toByteArray();
    }

    public static byte[] sha256(byte[]... parts) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        for (byte[] p : parts)
            md.update(p);
        return md.digest();
    }

    /**
     * HMAC over the concatenation of parts. alg is a JCA name, e.g. "HmacSHA256".
     */
    public static byte[] hmac(String alg, byte[] key, byte[]... parts) throws Exception {
        Mac m = Mac.getInstance(alg);
        m.init(new SecretKeySpec(key, alg));
        for (byte[] p : parts)
            m.update(p);
        return m.doFinal();
    }

    /**
     * Key derivation (HKDF, RFC 5869) with the HMAC given (the suite's hash:
     * HmacSHA256 or HmacSHA384): len bytes from the DH secret, bound to the salt
     * (hash of the handshake) and to the label ("enc c2s" / "enc s2c").
     */
    public static byte[] kdf(String hmacAlg, byte[] secret, byte[] salt, String label, int len) throws Exception {
        byte[] prk = hmac(hmacAlg, salt, secret); // extract
        byte[] out = new byte[len], t = new byte[0];
        for (int pos = 0, i = 1; pos < len; i++) { // expand
            t = hmac(hmacAlg, prk, t, label.getBytes(), new byte[] { (byte) i });
            int n = Math.min(t.length, len - pos);
            System.arraycopy(t, 0, out, pos, n);
            pos += n;
        }
        return out;
    }

    /** Writes len(2 bytes) | bytes. */
    public static void writeBytes(java.io.DataOutputStream out, byte[] b) throws java.io.IOException {
        out.writeShort(b.length);
        out.write(b);
    }

    /**
     * Reads len(2 bytes) | bytes, refusing more than 'max' bytes (a forged length
     * cannot exhaust memory).
     */
    public static byte[] readBytes(java.io.DataInputStream in, int max) throws java.io.IOException {
        int len = in.readUnsignedShort();
        if (len > max)
            throw new java.io.IOException("field too long: " + len);
        return in.readNBytes(len);
    }

    /** A secret (keystore password): the environment variable if set, else the config value (demo only). */
    static char[] secret(String env, String fallback) {
        String v = System.getenv(env);
        if (v == null)
            v = fallback;
        if (v == null || v.isBlank())
            throw new IllegalArgumentException("set " + env + " (or the password in the config)");
        return v.trim().toCharArray();
    }
}
