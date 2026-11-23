import java.io.*;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.security.interfaces.ECPublicKey;
import java.util.*;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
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
  static final long MAX_SKEW_MS = 60_000; // requests older or nwere are rejected
  static final NonceCache mgmtNonces = new NonceCache(MAX_SKEW_MS * 2);

  public static void main(String[] args) throws Exception {
    cfg = AuthConfig.load(args.length > 0 ? args[0] : "config/authserver.properties");
    users = new UserStore(cfg.usersFile);
    ExecutorService pool = Executors.newFixedThreadPool(cfg.threads);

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
      InputStream in = socket.getInputStream();
      OutputStream out = socket.getOutputStream();
      Msg m = Msg.receive(in);
      try {
        switch (m.type) {
          case Msg.MGMT_REGISTER, Msg.MGMT_MODIFY, Msg.MGMT_DELETE -> handleMgmt(m, out);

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
}