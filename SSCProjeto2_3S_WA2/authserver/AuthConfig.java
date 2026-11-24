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
    c.signKey = kf.generatePrivate(new PKCS8EncodedKeySpec(Utils.fromBase64(required(p, "signPrivateKey"))));
    c.encKey = kf.generatePrivate(new PKCS8EncodedKeySpec(Utils.fromBase64(required(p, "encPrivateKey"))));
    c.adminKey = kf.generatePublic(new X509EncodedKeySpec(Utils.fromBase64(required(p, "adminPublicKey"))));
    c.issuer = p.getProperty("issuer", "3S-AS").trim();
    c.audiences = java.util.Set.of(p.getProperty("audiences", "3S-StreamServer").trim().split("\\s*,\\s*"));
    return c;
  }

  private static String required(Properties p, String key) {
    String v = p.getProperty(key);
    if (v == null || v.isBlank())
      throw new IllegalArgumentException("authserver config needs " + key);
    return v.trim();
  }
}