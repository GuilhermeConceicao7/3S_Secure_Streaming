
import java.io.*;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.*;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.*;

/**
 * Administrator client of the MGMT API: registers / modifies / deletes users on
 * the AS.
 * Usage: java AdminClient [-c config/admin.properties] <command> ...
 * register <email> <username> <attrs k=v|k=v or -> [maxFails] asks for the
 * password, creates keysDir/<email>.key and .pub
 * modify <email> [username=..] [attrs=k=v|k=v] [maxFails=N]
 * [status=ACTIVE|BLOCKED] [password] [newkey] [cert=file.crt]
 * delete <email>
 */
public class AdminClient {
  static Properties cfg = new Properties();
  static SecureRandom random = new SecureRandom();

  public static void main(String[] args) throws Exception {
    List<String> a = new ArrayList<>(List.of(args));
    String cfgFile = "config/admin.properties";
    if (a.size() >= 2 && a.get(0).equals("-c")) {
      cfgFile = a.get(1);
      a = a.subList(2, a.size());
    }
    if (a.size() < 2) {
      usage();
      return;
    }
    try (FileInputStream in = new FileInputStream(cfgFile)) {
      cfg.load(in);
    }

    MgmtRequest r = new MgmtRequest();
    r.email = a.get(1);
    KeyPair newUserKey = null;
    boolean askPassword = false;
    switch (a.get(0)) {
      case "register" -> {
        if (a.size() < 4) {
          usage();
          return;
        }
        r.type = Msg.MGMT_REGISTER;
        r.username = a.get(2);
        r.attrs = a.get(3).equals("-") ? "" : a.get(3);
        if (a.size() > 4)
          r.maxFails = Integer.parseInt(a.get(4));
        newUserKey = newKeyPair();
        r.publicKey = newUserKey.getPublic().getEncoded();
        askPassword = true;
      }
      case "modify" -> {
        r.type = Msg.MGMT_MODIFY;
        for (String opt : a.subList(2, a.size())) {
          String[] kv = opt.split("=", 2);
          switch (kv[0]) {
            case "username" -> r.username = kv[1];
            case "attrs" -> r.attrs = kv[1];
            case "maxFails" -> r.maxFails = Integer.parseInt(kv[1]);
            case "status" -> r.status = kv[1];
            case "password" -> askPassword = true;
            case "newkey" -> {
              newUserKey = newKeyPair();
              r.publicKey = newUserKey.getPublic().getEncoded();
            }
            case "cert" -> r.publicKey = Pki.readCert(kv[1]).getPublicKey().getEncoded();
            default -> throw new IllegalArgumentException("unknown option " + opt);
          }
        }
      }
      case "delete" -> r.type = Msg.MGMT_DELETE;
      default -> {
        usage();
        return;
      }
    }

    r.timestamp = System.currentTimeMillis();
    r.nonce = new byte[16];
    random.nextBytes(r.nonce);
    if (askPassword) {
      char[] pw = readPassword("Password for " + r.email + ": ");
      ByteBuffer bb = StandardCharsets.UTF_8.encode(CharBuffer.wrap(pw));
      byte[] pwBytes = new byte[bb.remaining()];
      bb.get(pwBytes);
      r.encPassword = Ecies.encrypt(publicKey("asEncPublicKey"), pwBytes, r.nonce);
      Arrays.fill(pw, '\0');
      Arrays.fill(pwBytes, (byte) 0);
    }
    r.sign(privateKey("adminPrivateKey"));

    MgmtResult res;
    try (Socket s = new Socket(cfg.getProperty("asHost", "localhost").trim(),
        Integer.parseInt(cfg.getProperty("asPort", "8090").trim()))) {
      s.setSoTimeout(15000);
      r.toMsg().send(s.getOutputStream());
      res = MgmtResult.parse(Msg.receive(s.getInputStream(), Msg.MAX_HANDSHAKE));
    }
    if (!res.verify(
        Pki.validate(java.util.List.of(Pki.readCert(required("asCert"))), Pki.readCert(required("caCert")), "3S-AS")))
      throw new SecurityException("answer not signed by the AS");
    if (!MessageDigest.isEqual(res.nonce, r.nonce))
      throw new SecurityException("answer is not for this request (replay?)");
    System.out.println((res.ok ? "OK: " : "ERROR: ") + res.message);

    if (res.ok && newUserKey != null) {
      Path f = Paths.get(cfg.getProperty("keysDir", "keys").trim(), r.email + ".key");
      Files.createDirectories(f.getParent());
      Files.write(f, newUserKey.getPrivate().getEncoded());
      Path pub = f.resolveSibling(r.email + ".pub");
      Files.write(pub, newUserKey.getPublic().getEncoded());
      System.out.println("user's private key saved in " + f + " (give it to the user; keep it secret)");
    }
  }

  static KeyPair newKeyPair() throws Exception {
    KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
    kpg.initialize(new ECGenParameterSpec("secp256r1"));
    return kpg.generateKeyPair();
  }

  static PrivateKey privateKey(String name) throws Exception {
    return KeyFactory.getInstance("EC").generatePrivate(new PKCS8EncodedKeySpec(Utils.fromBase64(required(name))));
  }

  static PublicKey publicKey(String name) throws Exception {
    return KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(Utils.fromBase64(required(name))));
  }

  static String required(String name) {
    String v = cfg.getProperty(name);
    if (v == null || v.isBlank())
      throw new IllegalArgumentException("admin config needs " + name);
    return v.trim();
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

  static void usage() {
    System.out.println("""
        usage: java AdminClient [-c config/admin.properties] <command> ...
          register <email> <username> <attrs k=v|k=v or -> [maxFails]
          modify   <email> [username=..] [attrs=k=v|k=v] [maxFails=N] [status=ACTIVE|BLOCKED] [password] [newkey]
          delete   <email>""");
  }
}