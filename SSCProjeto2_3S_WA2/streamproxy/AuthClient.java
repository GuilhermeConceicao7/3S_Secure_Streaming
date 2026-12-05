import com.nimbusds.jwt.JWTClaimsSet;
import java.io.FileInputStream;
import java.net.Socket;
import java.nio.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.*;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.*;

public class AuthClient {
  static final long RENEW_MARGIN_S = 15;
  private static final SecureRandom random = new SecureRandom();

  private final Properties cfg = new Properties();
  private final char[] password; // kept in memory to renew the token (known limitation: a refresh token would avoid it)
  private final long validity;

  private final java.security.cert.X509Certificate ca;
  private final PublicKey asEncKey;
  private final PrivateKey userKey;
  private final byte[] userPublicKey, userChain;

  private String token;
  private long expiry;

  public AuthClient(String cfgFile, char[] password) throws Exception {
    try (FileInputStream in = new FileInputStream(cfgFile)) {
      cfg.load(in);
    }
    KeyFactory kf = KeyFactory.getInstance("EC");

    asEncKey = kf.generatePublic(new X509EncodedKeySpec(Utils.fromBase64(get("asEncPublicKey"))));
    ca = Pki.readCert(get("caCert"));
    char[] kpw = AuthConfig.secret("USER_KEYSTORE_PW", cfg.getProperty("userKeystorePassword"));
    java.security.KeyStore ks = Pki.keystore(get("userKeystore"), kpw);
    String alias = get("userKeystoreAlias");
    userKey = Pki.privateKey(ks, alias, kpw);
    java.util.List<java.security.cert.X509Certificate> chain = Pki.chain(ks, alias);
    userPublicKey = chain.get(0).getPublicKey().getEncoded();
    userChain = Pki.encode(chain);
    Arrays.fill(kpw, '\0');
    validity = Long.parseLong(get("validity"));
    this.password = password;
  }

  public String user() {
    return get("email");
  }

  public synchronized String getToken() throws Exception {
    long now = System.currentTimeMillis() / 1000;
    if (token == null || now >= expiry - RENEW_MARGIN_S)
      authenticate();
    return token;
  }

  /**
   * The two-message exchange with the AS (Claiming Credential -> token or signed
   * error).
   */
  private void authenticate() throws Exception {
    AuthRequest r = new AuthRequest();
    r.email = get("email");
    r.username = get("username");
    r.attrs = get("attrs");
    r.proxyId = get("proxyId");
    r.audience = get("audience");
    r.nonce = new byte[32];
    random.nextBytes(r.nonce);
    r.notBefore = System.currentTimeMillis() / 1000;
    r.notAfter = r.notBefore + validity;

    ByteBuffer bb = StandardCharsets.UTF_8.encode(CharBuffer.wrap(password));
    byte[] pw = new byte[bb.remaining()];
    bb.get(pw);
    try {
      r.encPassword = Ecies.encrypt(asEncKey, pw, r.nonce); // aad = nonce
    } finally {
      Arrays.fill(pw, (byte) 0);
    }
    r.publicKey = userPublicKey;
    r.certChain = userChain;
    r.sign(userKey);

    AuthResponse res;
    try (Socket s = new Socket(get("asHost"), Integer.parseInt(get("asPort")))) {
      s.setSoTimeout(15000);
      r.toMsg().send(s.getOutputStream());
      res = AuthResponse.parse(Msg.receive(s.getInputStream(), Msg.MAX_HANDSHAKE));
    }
    PublicKey asSignKey;
    try {
      asSignKey = Pki.validate(Pki.decode(res.certChain), ca, get("asName")); // our CA, CN=3S-AS
    } catch (Exception e) {
      throw new SecurityException("AS certificate rejected: " + e.getMessage());
    }

    if (!res.ok) {
      if (!res.verifyError(asSignKey) || !MessageDigest.isEqual(res.nonce, r.nonce))
        throw new SecurityException("invalid answer from the AS (forged or replayed error)");
      throw new SecurityException("authentication failed (AS: " + res.message + ")");
    }
    JWTClaimsSet c = Jwt.verify(res.token, asSignKey); // ES256, signed by the AS
    String expectedNonce = Base64.getUrlEncoder().withoutPadding().encodeToString(Utils.sha256(r.nonce));
    if (!expectedNonce.equals(c.getStringClaim("nonce")))
      throw new SecurityException("token is not for this request (replayed?)");
    if (!r.email.equals(c.getSubject()))
      throw new SecurityException("token issued for another user");
    if (c.getAudience() == null || !c.getAudience().contains(r.audience))
      throw new SecurityException("token issued for another service");

    token = res.token;
    expiry = c.getExpirationTime().getTime() / 1000;
    System.out.println("[auth] new token for " + r.email + ", valid until " + c.getExpirationTime());
  }

  private String get(String k) {
    String v = cfg.getProperty(k);
    if (v == null || v.isBlank())
      throw new IllegalArgumentException("proxyauth config needs " + k);
    return v.trim();
  }

  public byte[] sign(byte[]... parts) throws Exception {
    Signature s = Signature.getInstance("SHA256withECDSA");
    s.initSign(userKey);
    for (byte[] p : parts)
      s.update(p);
    return s.sign();
  }
}