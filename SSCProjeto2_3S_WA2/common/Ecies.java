import java.nio.ByteBuffer;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.KeyFactory;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

public class Ecies {
  private static final SecureRandom random = new SecureRandom();

  public static byte[] encrypt(PublicKey recipient, byte[] plaintext, byte[] aad) throws Exception {
    KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
    kpg.initialize(new ECGenParameterSpec("secp256r1"));
    KeyPair eph = kpg.generateKeyPair(); // new for every message
    byte[] epk = eph.getPublic().getEncoded();
    byte[] key = deriveKey(eph.getPrivate(), recipient, epk);

    byte[] iv = new byte[12];
    random.nextBytes(iv);
    Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
    c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, iv));
    c.updateAAD(aad);
    byte[] ct = c.doFinal(plaintext);
    return ByteBuffer.allocate(2 + epk.length + iv.length + ct.length)
        .putShort((short) epk.length).put(epk).put(iv).put(ct).array();
  }

  public static byte[] decrypt(PrivateKey recipientKey, byte[] message, byte[] aad) throws Exception {
    ByteBuffer b = ByteBuffer.wrap(message);
    byte[] epk = new byte[b.getShort()];
    b.get(epk);
    byte[] iv = new byte[12];
    b.get(iv);
    byte[] ct = new byte[b.remaining()];
    b.get(ct);
    PublicKey ephemeral = KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(epk));
    byte[] key = deriveKey(recipientKey, ephemeral, epk);

    Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
    c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, iv));
    c.updateAAD(aad);
    return c.doFinal(ct); // throws if anything was modified
  }

  /**
   * ECDH secret -> AES-256 key; the ephemeral public key is the HKDF salt (binds
   * the key to this message).
   */
  private static byte[] deriveKey(PrivateKey mine, PublicKey theirs, byte[] epk) throws Exception {
    KeyAgreement ka = KeyAgreement.getInstance("ECDH");
    ka.init(mine);
    ka.doPhase(theirs, true);
    return Utils.kdf("HmacSHA256", ka.generateSecret(), epk, "3S ECIES", 32);
  }
}