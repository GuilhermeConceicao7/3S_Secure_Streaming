import java.security.SecureRandom;
import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.params.Argon2Parameters;

/**
 * Password verifiers with Argon2id (BouncyCastle). Slow and
 * memory-hard: resists offline guessing.
 */
public class PasswordHash {
  public static final String DEFAULT_PARAMS = "t=3,m=65536,p=2";
  private static final SecureRandom random = new SecureRandom();

  public static byte[] newSalt() {
    byte[] s = new byte[16];
    random.nextBytes(s);
    return s;
  }

  public static byte[] hash(char[] password, byte[] salt, String params) {
    int t = 3, m = 65536, p = 2;
    for (String kv : params.split(",")) {
      String[] x = kv.split("=");
      int v = Integer.parseInt(x[1].trim());
      switch (x[0].trim()) {
        case "t" -> t = v;
        case "m" -> m = v;
        case "p" -> p = v;
        default -> throw new IllegalArgumentException("bad Argon2 parameter " + kv);
      }
    }
    Argon2Parameters a = new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
        .withVersion(Argon2Parameters.ARGON2_VERSION_13)
        .withIterations(t).withMemoryAsKB(m).withParallelism(p).withSalt(salt).build();
    Argon2BytesGenerator gen = new Argon2BytesGenerator();
    gen.init(a);
    byte[] out = new byte[32];
    gen.generateBytes(password, out);
    return out;
  }
}
