import java.io.*;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.spec.X509EncodedKeySpec;
import java.security.interfaces.ECPublicKey;
import java.util.*;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import com.nimbusds.jwt.JWTClaimsSet;

import java.security.*;

/**
 * Authentication Server (AS) of 3S+.
 * MGMT API: register / modify / delete users (requests signed by the admin,
 * passwords sent with ECIES)
 * AUTH API: two-message authentication protocol -> signed token (JWT) or error
 * Usage: java AuthServer [config=config/authserver.properties]
 */
public class AuthServer {
  static AuthConfig cfg;
  static UserStore users;
  static final long MAX_SKEW_MS = 60_000; // MGMT requests older or newer than this are rejected
  static final NonceCache mgmtNonces = new NonceCache(MAX_SKEW_MS * 2);

  static final long AUTH_SKEW_S = 30;
  static final long MIN_VALIDITY_S = 30, MAX_VALIDITY_S = 150;
  static final NonceCache authNonces = new NonceCache(2 * AUTH_SKEW_S * 1000);
  static final SecureRandom random = new SecureRandom();

  static RateLimiter limiter;

  public static void main(String[] args) throws Exception {
    cfg = AuthConfig.load(args.length > 0 ? args[0] : "config/authserver.properties");
    users = new UserStore(cfg.usersFile);
    ExecutorService pool = Executors.newFixedThreadPool(cfg.threads);
    limiter = new RateLimiter(cfg.rateLimit);

    try (ServerSocket server = new ServerSocket(cfg.port)) {
      System.out.println(
          "3S authentication server on port " + cfg.port + "  (" + users.size() + " users in " + cfg.usersFile + ")");
      while (true) {
        Socket client = server.accept();
        pool.submit(() -> handle(client));
      }
    }
  }

  /** One request per connection: read it, dispatch by type, answer. */
  static void handle(Socket socket) {
    try (socket) {
      socket.setSoTimeout(15000);
      String ip = socket.getInetAddress().getHostAddress();
      if (!limiter.allow(ip)) {
        System.out.println("[as] rate limit exceeded for " + ip);
        Msg.sendAlert(socket.getOutputStream(), "too many requests, try later");
        return;
      }
      InputStream in = socket.getInputStream();
      OutputStream out = socket.getOutputStream();
      Msg m = Msg.receive(in, Msg.MAX_HANDSHAKE);
      try {
        switch (m.type) {
          case Msg.MGMT_REGISTER, Msg.MGMT_MODIFY, Msg.MGMT_DELETE -> handleMgmt(m, out);
          case Msg.AUTH_REQ -> handleAuth(m, out);
          default -> throw new IOException("unexpected message type " + m.type);
        }
      } catch (Exception e) {
        System.out.println("[as] request rejected: " + e.getMessage());
        Msg.sendAlert(out, "request rejected");
      }
    } catch (Exception e) {
      // client disconnected or sent a malformed message
    }
  }

  static void handleMgmt(Msg m, OutputStream out) throws Exception {
    MgmtRequest r = MgmtRequest.parse(m);
    MgmtResult res = new MgmtResult();
    res.nonce = r.nonce;
    try {
      if (Math.abs(System.currentTimeMillis() - r.timestamp) > MAX_SKEW_MS)
        throw new SecurityException("request expired or clock skew too large");
      if (!r.verify(cfg.adminKey))
        throw new SecurityException("bad administrator signature");
      if (r.nonce.length != 16 || !mgmtNonces.fresh(r.nonce))
        throw new SecurityException("replayed request");

      res.message = switch (r.type) {
        case Msg.MGMT_REGISTER -> register(r);
        case Msg.MGMT_MODIFY -> modify(r);
        default -> delete(r);
      };
      res.ok = true;
      System.out.println("[as] " + res.message);
    } catch (Exception e) {
      res.ok = false;
      res.message = e instanceof SecurityException ? "request rejected" : e.getMessage();
      System.out.println("[as] management request rejected: " + e.getMessage());
    }
    res.sign(cfg.signKey);
    res.toMsg().send(out);
  }

  static String register(MgmtRequest r) throws Exception {
    if (r.publicKey.length == 0 || r.encPassword.length == 0)
      throw new IllegalArgumentException("register needs a public key and a password");
    UserRecord u = new UserRecord();
    u.email = r.email;
    u.username = r.username;
    u.attrs = parseAttrs(r.attrs);
    if (r.maxFails > 0)
      u.maxFails = r.maxFails;
    u.publicKey = checkPublicKey(r.publicKey);
    setPassword(u, r);
    users.add(u);
    return "registered " + u.email;
  }

  /**
   * Changes only the fields present in the request; the email is the immutable
   * identifier.
   */
  static String modify(MgmtRequest r) throws Exception {
    UserRecord u = users.find(r.email);
    if (u == null)
      throw new IllegalArgumentException("unknown user: " + r.email);
    if (!r.username.isEmpty())
      u.username = r.username;
    if (!r.attrs.isEmpty())
      u.attrs = parseAttrs(r.attrs);
    if (r.maxFails > 0)
      u.maxFails = r.maxFails;
    if (r.publicKey.length > 0)
      u.publicKey = checkPublicKey(r.publicKey);
    if (r.encPassword.length > 0)
      setPassword(u, r);
    if (!r.status.isEmpty()) {
      if (!r.status.equals("ACTIVE") && !r.status.equals("BLOCKED"))
        throw new IllegalArgumentException("status must be ACTIVE or BLOCKED");
      u.blocked = r.status.equals("BLOCKED");
      if (!u.blocked)
        u.fails = 0;
    }
    users.update(u);
    return "modified " + u.email;
  }

  static String delete(MgmtRequest r) throws Exception {
    users.remove(r.email);
    return "deleted " + r.email;
  }

  static void setPassword(UserRecord u, MgmtRequest r) throws Exception {
    byte[] pw = Ecies.decrypt(cfg.encKey, r.encPassword, r.nonce);
    char[] chars = new String(pw, StandardCharsets.UTF_8).toCharArray();
    try {
      if (chars.length < 8)
        throw new IllegalArgumentException("password must have at least 8 characters");
      u.salt = PasswordHash.newSalt();
      u.pwParams = PasswordHash.DEFAULT_PARAMS;
      u.pwHash = PasswordHash.hash(chars, u.salt, u.pwParams);
    } finally {
      Arrays.fill(pw, (byte) 0);
      Arrays.fill(chars, '\0');
    }
  }

  static byte[] checkPublicKey(byte[] encoded) throws Exception {
    PublicKey k = KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(encoded));
    if (!(k instanceof ECPublicKey ec) || ec.getParams().getCurve().getField().getFieldSize() != 256)
      throw new IllegalArgumentException("public key must be EC P-256");
    return encoded;
  }

  static Map<String, String> parseAttrs(String s) {
    Map<String, String> m = new LinkedHashMap<>();
    if (!s.isEmpty())
      for (String kv : s.split("\\|")) {
        String[] p = kv.split("=", 2);
        if (p.length != 2)
          throw new IllegalArgumentException("attributes must be k=v|k=v");
        m.put(p[0], p[1]);
      }
    return m;
  }

  /**
   * AUTH API: Claiming Credential -> token (AUTH_RESP) or a signed, generic error
   * (AUTH_ERR).
   */
  static void handleAuth(Msg m, OutputStream out) throws Exception {
    AuthRequest r = AuthRequest.parse(m);
    AuthResponse res;
    try {
      res = AuthResponse.success(authenticate(r), cfg.signChainBytes);
      System.out.println("[as] authenticated " + r.email + " (proxy " + r.proxyId + ", aud " + r.audience + ")");
    } catch (Exception e) {
      System.out.println("[as] authentication of '" + r.email + "' failed: " + e.getMessage());
      res = AuthResponse.error(r.nonce, "authentication failed", cfg.signKey, cfg.signChainBytes);
    }
    res.toMsg().send(out);
  }

  /**
   * All checks, cheapest first; returns the signed token. Only failures AFTER the
   * user's signature is verified (username, attributes, password) count towards
   * the account threshold: before that, anyone who knows the email could block
   * the account (and without the user's key nobody ever reaches the password check).
   */
  static String authenticate(AuthRequest r) throws Exception {
    long now = System.currentTimeMillis() / 1000;

    long validity = r.notAfter - r.notBefore;
    if (validity < MIN_VALIDITY_S || validity > MAX_VALIDITY_S)
      throw new SecurityException("validity must be 30..150 s (got " + validity + ")");
    if (Math.abs(now - r.notBefore) > AUTH_SKEW_S)
      throw new SecurityException("notBefore too far from the AS clock");
    if (!cfg.audiences.contains(r.audience))
      throw new SecurityException("unknown audience " + r.audience);
    if (r.nonce.length != 32)
      throw new SecurityException("nonce must have 32 bytes");

    UserRecord u = users.find(r.email);
    if (u == null)
      throw new SecurityException("unknown user");
    if (u.blocked)
      throw new SecurityException("account blocked");

    PublicKey certified;
    try {
      certified = Pki.validate(Pki.decode(r.certChain), cfg.ca, r.email);
    } catch (Exception e) {
      throw new SecurityException("user certificate rejected: " + e.getMessage());
    }
    if (!MessageDigest.isEqual(certified.getEncoded(), u.publicKey))
      throw new SecurityException("user certificate does not certify the registered key");

    if (!MessageDigest.isEqual(r.publicKey, u.publicKey))
      throw new SecurityException("public key differs from the registered one");
    PublicKey registered = KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(u.publicKey));
    if (!r.verify(registered))
      throw new SecurityException("bad user signature");

    if (!authNonces.fresh(r.nonce))
      throw new SecurityException("replayed request");

    if (!r.username.equals(u.username))
      throw fail(u, "username does not match");
    Map<String, String> claimed = parseAttrs(r.attrs);
    if (claimed.isEmpty())
      throw fail(u, "at least one attribute is required");
    for (Map.Entry<String, String> e : claimed.entrySet())
      if (!e.getValue().equals(u.attrs.get(e.getKey())))
        throw fail(u, "attribute " + e.getKey() + " does not match");

    if (!passwordMatches(u, r))
      throw fail(u, "wrong password");

    users.recordSuccess(u.email);
    return issueToken(r, u, now);
  }

  /**
   * Counts the failure (and maybe blocks the account); returns the exception to
   * throw.
   */
  static SecurityException fail(UserRecord u, String why) throws IOException {
    boolean blocked = users.recordFailure(u.email);
    return new SecurityException(why + (blocked ? " -> account BLOCKED" : ""));
  }

  static boolean passwordMatches(UserRecord u, AuthRequest r) throws Exception {
    byte[] pw;
    try {
      pw = Ecies.decrypt(cfg.encKey, r.encPassword, r.nonce);
    } catch (Exception e) {
      return false;
    }
    char[] chars = new String(pw, StandardCharsets.UTF_8).toCharArray();
    try {
      return MessageDigest.isEqual(u.pwHash, PasswordHash.hash(chars, u.salt, u.pwParams));
    } finally {
      Arrays.fill(pw, (byte) 0);
      Arrays.fill(chars, '\0');
    }
  }

  /** Authentication-Proof Credential: JWT signed by the AS (ES256). */
  static String issueToken(AuthRequest r, UserRecord u, long now) throws Exception {
    byte[] jti = new byte[16];
    random.nextBytes(jti);
    Base64.Encoder b64url = Base64.getUrlEncoder().withoutPadding();
    JWTClaimsSet c = new JWTClaimsSet.Builder()
        .issuer(cfg.issuer) // who issued it
        .subject(u.email) // the authenticated user
        .audience(r.audience) // the only service that may accept it
        .issueTime(new Date(now * 1000))
        .notBeforeTime(new Date(r.notBefore * 1000)) // validity requested in the
        .expirationTime(new Date(r.notAfter * 1000)) // Claiming Credential (30..150 s)
        .jwtID(b64url.encodeToString(jti)) // unique id of this token
        .claim("nonce", b64url.encodeToString(Utils.sha256(r.nonce))) // binds the token to the request
        .claim("cnf", Base64.getEncoder().encodeToString(u.publicKey)) // the user's key
        .claim("proxy", r.proxyId) // the Proxy instance
        .claim("username", u.username)
        .build();
    return Jwt.create(c, cfg.signKey);
  }

}