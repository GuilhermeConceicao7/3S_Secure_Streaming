import com.nimbusds.jwt.JWTClaimsSet;
import java.io.*;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.*;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.Properties;

/**
 * Test client of the authentication protocol (does what the Proxy will do in
 * step 4).
 * Usage: java AuthTest [config=config/proxyauth.properties] [mode]
 * modes: ok (default) | validity=N | replay | wrongkey | attr=k=v
 */
public class AuthTest {
  static Properties cfg = new Properties();
  static SecureRandom random = new SecureRandom();

  public static void main(String[] args) throws Exception {
    String cfgFile = args.length > 0 ? args[0] : "config/proxyauth.properties";
    String mode = args.length > 1 ? args[1] : "ok";
    try (FileInputStream in = new FileInputStream(cfgFile)) {
      cfg.load(in);
    }

    // ---- 1. Claiming Credential
    AuthRequest r = new AuthRequest();
    r.email = get("email");
    r.username = get("username");
    r.attrs = mode.startsWith("attr=") ? mode.substring(5) : get("attrs");
    r.proxyId = get("proxyId");
    r.audience = get("audience");
    r.nonce = new byte[32];
    random.nextBytes(r.nonce);
    long validity = mode.startsWith("validity=") ? Long.parseLong(mode.substring(9)) : Long.parseLong(get("validity"));
    r.notBefore = System.currentTimeMillis() / 1000;
    r.notAfter = r.notBefore + validity;

    char[] pw = readPassword("Password for " + r.email + ": ");
    ByteBuffer bb = StandardCharsets.UTF_8.encode(CharBuffer.wrap(pw));
    byte[] pwBytes = new byte[bb.remaining()];
    bb.get(pwBytes);
    r.encPassword = Ecies.encrypt(publicKey(get("asEncPublicKey")), pwBytes, r.nonce); // aad = nonce
    java.util.Arrays.fill(pw, '\0');
    java.util.Arrays.fill(pwBytes, (byte) 0);

    r.publicKey = Files.readAllBytes(Path.of(get("userPublicKey")));
    PrivateKey userKey = KeyFactory.getInstance("EC")
        .generatePrivate(new PKCS8EncodedKeySpec(Files.readAllBytes(Path.of(get("userPrivateKey")))));
    if (mode.equals("wrongkey")) { // attacker: right password, but not the user's key
      KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
      kpg.initialize(new ECGenParameterSpec("secp256r1"));
      userKey = kpg.generateKeyPair().getPrivate();
    }
    r.sign(userKey);
    Msg request = r.toMsg();

    // ---- 2. send it (twice in replay mode: the second one is an attacker
    // re-sending a captured request)
    check(r, exchange(request));
    if (mode.equals("replay")) {
      System.out.println("--- replaying the same request");
      check(r, exchange(request));
    }
  }

  static AuthResponse exchange(Msg request) throws Exception {
    try (Socket s = new Socket(get("asHost"), Integer.parseInt(get("asPort")))) {
      s.setSoTimeout(15000);
      request.send(s.getOutputStream());
      return AuthResponse.parse(Msg.receive(s.getInputStream()));
    }
  }

  /** What the Proxy must check in the answer before trusting it. */
  static void check(AuthRequest r, AuthResponse res) throws Exception {
    PublicKey asKey = publicKey(get("asSignPublicKey"));
    if (!res.ok) {
      if (!res.verifyError(asKey))
        throw new SecurityException("error not signed by the AS");
      if (!MessageDigest.isEqual(res.nonce, r.nonce))
        throw new SecurityException("error is not for this request");
      System.out.println("AUTH_ERR (signed by the AS): " + res.message);
      return;
    }
    JWTClaimsSet c = Jwt.verify(res.token, asKey); // ES256 + AS signature
    String expectedNonce = Base64.getUrlEncoder().withoutPadding().encodeToString(Utils.sha256(r.nonce));
    if (!expectedNonce.equals(c.getStringClaim("nonce")))
      throw new SecurityException("token is not for this request");
    if (!r.email.equals(c.getSubject()))
      throw new SecurityException("token for another user");
    if (c.getAudience() == null || !c.getAudience().contains(r.audience))
      throw new SecurityException("token for another service");
    System.out
        .println("TOKEN OK: sub=" + c.getSubject() + " aud=" + c.getAudience() + " proxy=" + c.getStringClaim("proxy")
            + " nbf=" + c.getNotBeforeTime() + " exp=" + c.getExpirationTime());
    System.out.println(res.token);
  }

  static String get(String k) {
    String v = cfg.getProperty(k);
    if (v == null || v.isBlank())
      throw new IllegalArgumentException("config needs " + k);
    return v.trim();
  }

  static PublicKey publicKey(String b64) throws Exception {
    return KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(Utils.fromBase64(b64)));
  }

  static char[] readPassword(String prompt) throws IOException {
    Console c = System.console();
    if (c != null)
      return c.readPassword(prompt);
    System.err.print(prompt);
    String line = new BufferedReader(new InputStreamReader(System.in)).readLine();
    if (line == null)
      throw new IOException("no password given");
    return line.toCharArray();
  }
}