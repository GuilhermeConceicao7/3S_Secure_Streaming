import java.io.*;
import java.security.*;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Properties;

public class AuthConfig {
  public int port, threads;
  public String usersFile;
  public PrivateKey signKey; // ECDSA P-256: signs tokens and responses
  public PrivateKey encKey; // EC P-256 for ECIES: decrypts passwords sent to the AS (a different key from
                            // signKey)
  public PublicKey adminKey; // ECDSA P-256: only MGMT requests signed with the admin's key are accepted

  public String issuer;
  public java.util.Set<String> audiences;

  public java.util.List<java.security.cert.X509Certificate> signChain; // CN=3S-AS, sent with every signed answer
  public byte[] signChainBytes; // encoded once
  public java.security.cert.X509Certificate ca;

  public int rateLimit;

  public static AuthConfig load(String file) throws Exception {
    Properties p = new Properties();
    try (FileInputStream in = new FileInputStream(file)) {
      p.load(in);
    }
    AuthConfig c = new AuthConfig();
    c.port = Integer.parseInt(p.getProperty("port", "8090").trim());
    c.threads = Integer.parseInt(p.getProperty("threads", "32").trim());
    c.usersFile = p.getProperty("usersFile", "authserver/users.db").trim();
    KeyFactory kf = KeyFactory.getInstance("EC");
    c.encKey = kf.generatePrivate(new PKCS8EncodedKeySpec(Utils.fromBase64(required(p, "encPrivateKey"))));
    c.adminKey = kf.generatePublic(new X509EncodedKeySpec(Utils.fromBase64(required(p, "adminPublicKey"))));
    c.issuer = p.getProperty("issuer", "3S-AS").trim();
    char[] pw = secret("AS_KEYSTORE_PW", p.getProperty("keystorePassword"));
    java.security.KeyStore ks = Pki.keystore(required(p, "keystore"), pw);
    String alias = p.getProperty("keystoreAlias", "as").trim();
    c.signKey = Pki.privateKey(ks, alias, pw);
    c.signChain = Pki.chain(ks, alias);
    c.signChainBytes = Pki.encode(c.signChain);
    java.util.Arrays.fill(pw, '\0');
    c.ca = Pki.readCert(required(p, "caCert"));
    c.rateLimit = Integer.parseInt(p.getProperty("rateLimitPerMinute", "60").trim());
    try {
      Pki.validate(c.signChain, c.ca, c.issuer);
    } catch (Exception e) {
      System.out.println("[as] WARNING: our certificate is not valid for '" + c.issuer + "': " + e.getMessage());
    }
    c.audiences = java.util.Set.of(p.getProperty("audiences", "3S-StreamServer").trim().split("\\s*,\\s*"));
    return c;
  }

  private static String required(Properties p, String key) {
    String v = p.getProperty(key);
    if (v == null || v.isBlank())
      throw new IllegalArgumentException("authserver config needs " + key);
    return v.trim();
  }

  static char[] secret(String env, String fallback) {
    String v = System.getenv(env);
    if (v == null)
      v = fallback;
    if (v == null || v.isBlank())
      throw new IllegalArgumentException("set " + env + " (or the password in the config)");
    return v.trim().toCharArray();
  }
}