import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;

public class UserRecord {
  public String email;
  public String username;
  public Map<String, String> attrs = new LinkedHashMap<>();
  public boolean blocked;
  public int maxFails = 5;
  public int fails;
  public byte[] pwHash, salt;
  public String pwParams; // (t=3,m=65536,p=2)
  public byte[] publicKey;
  public String certPath = "-";

  public String toLine() {
    StringBuilder a = new StringBuilder();
    for (Map.Entry<String, String> e : attrs.entrySet()) {
      if (a.length() > 0)
        a.append('|');
      a.append(e.getKey()).append('=').append(e.getValue());
    }
    Base64.Encoder b = Base64.getEncoder();
    return String.join(";", email, username, a.length() == 0 ? "-" : a.toString(), blocked ? "BLOCKED" : "ACTIVE",
        Integer.toString(maxFails), Integer.toString(fails), b.encodeToString(pwHash), b.encodeToString(salt),
        pwParams, b.encodeToString(publicKey), certPath);
  }

  public static UserRecord parse(String line) {
    String[] f = line.split(";", -1);
    if (f.length != 11)
      throw new IllegalArgumentException("corrupted users.db line");
    UserRecord u = new UserRecord();
    u.email = f[0];
    u.username = f[1];
    if (!f[2].equals("-"))
      for (String kv : f[2].split("\\|")) {
        String[] p = kv.split("=", 2);
        u.attrs.put(p[0], p[1]);
      }
    u.blocked = f[3].equals("BLOCKED");
    u.maxFails = Integer.parseInt(f[4]);
    u.fails = Integer.parseInt(f[5]);
    Base64.Decoder d = Base64.getDecoder();
    u.pwHash = d.decode(f[6]);
    u.salt = d.decode(f[7]);
    u.pwParams = f[8];
    u.publicKey = d.decode(f[9]);
    u.certPath = f[10];
    return u;
  }

  public UserRecord copy() {
    return parse(toLine());
  }

  public void validate() {
    check("email", email);
    check("username", username);
    for (Map.Entry<String, String> e : attrs.entrySet()) {
      check("attribute name", e.getKey());
      check("attribute value", e.getValue());
    }
    if (maxFails < 1)
      throw new IllegalArgumentException("maxFails must be >= 1");
    if (pwHash == null || salt == null || pwParams == null || publicKey == null)
      throw new IllegalArgumentException("incomplete user record");
  }

  private static void check(String what, String v) {
    if (v == null || v.isEmpty() || v.matches("(?s).*[;|=\\r\\n].*"))
      throw new IllegalArgumentException("invalid " + what);
  }
}
