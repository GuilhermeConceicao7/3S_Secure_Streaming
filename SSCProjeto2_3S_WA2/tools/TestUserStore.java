import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.spec.ECGenParameterSpec;

/** Quick local test of UserStore + PasswordHash (no network). */
public class TestUserStore {
  public static void main(String[] args) throws Exception {
    String db = "authserver/users-test.db";
    Files.deleteIfExists(Path.of(db));
    UserStore s = new UserStore(db);

    KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
    kpg.initialize(new ECGenParameterSpec("secp256r1"));
    UserRecord u = new UserRecord();
    u.email = "alice@nova.pt";
    u.username = "alice";
    u.attrs.put("dob", "2001-03-04");
    u.salt = PasswordHash.newSalt();
    u.pwParams = PasswordHash.DEFAULT_PARAMS;
    u.pwHash = PasswordHash.hash("olaolaola".toCharArray(), u.salt, u.pwParams);
    u.publicKey = kpg.generateKeyPair().getPublic().getEncoded();
    s.add(u);

    UserRecord r = new UserStore(db).find("alice@nova.pt"); // reloaded from disk
    System.out.println("found: " + r.email + " " + r.username + " " + r.attrs);
    System.out.println("right password: "
        + MessageDigest.isEqual(r.pwHash, PasswordHash.hash("olaolaola".toCharArray(), r.salt, r.pwParams)));
    System.out.println("wrong password: "
        + MessageDigest.isEqual(r.pwHash, PasswordHash.hash("errada".toCharArray(), r.salt, r.pwParams)));

    r.fails = 2;
    s.update(r);
    System.out.println("fails after update: " + new UserStore(db).find("alice@nova.pt").fails);

    try {
      u.username = "evil;BLOCKED";
      s.add(u);
    } catch (IllegalArgumentException e) {
      System.out.println("injection rejected: " + e.getMessage());
    }

    s.remove("alice@nova.pt");
    System.out.println("after remove: " + s.find("alice@nova.pt"));
  }
}