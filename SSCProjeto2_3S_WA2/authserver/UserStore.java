import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public class UserStore {
  private final Path file;
  private final Map<String, UserRecord> users = new LinkedHashMap<>();

  public UserStore(String file) throws IOException {
    this.file = Paths.get(file);
    if (Files.exists(this.file))
      for (String line : Files.readAllLines(this.file, StandardCharsets.UTF_8))
        if (!line.isBlank() && !line.startsWith("#")) {
          UserRecord u = UserRecord.parse(line);
          users.put(u.email, u);
        }
  }

  public synchronized int size() {
    return users.size();
  }

  public synchronized UserRecord find(String email) {
    UserRecord u = users.get(email);
    return u == null ? null : u.copy();
  }

  public synchronized void add(UserRecord u) throws IOException {
    u.validate();
    if (users.containsKey(u.email))
      throw new IllegalArgumentException("user already exists: " + u.email);
    users.put(u.email, u.copy());
    save();
  }

  public synchronized void update(UserRecord u) throws IOException {
    u.validate();
    if (!users.containsKey(u.email))
      throw new IllegalArgumentException("unknown user: " + u.email);
    users.put(u.email, u.copy());
    save();
  }

  public synchronized void remove(String email) throws IOException {
    if (users.remove(email) == null)
      throw new IllegalArgumentException("unknown user: " + email);
    save();
  }

  /**
   * Rewrites the whole users.db: writes a temporary file and renames it
   * atomically,
   * so a crash in the middle never leaves a half-written users.db.
   * Cost grows with the number of users (fine for this prototype); a real
   * deployment
   * would use a transactional database that updates only the changed row.
   */
  private void save() throws IOException {
    List<String> lines = new ArrayList<>();
    lines.add("# email;username;attrs;status;maxFails;fails;argon2Hash;salt;argon2Params;ecdsaPublicKey;certPath");
    for (UserRecord u : users.values())
      lines.add(u.toLine());
    Path dir = file.toAbsolutePath().getParent();
    Files.createDirectories(dir);
    Path tmp = dir.resolve(file.getFileName() + ".tmp");
    Files.write(tmp, lines, StandardCharsets.UTF_8);
    Files.move(tmp, file, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
  }

  /**
   * One more failed attempt; blocks the account at the threshold. Returns true if
   * the account is now blocked.
   */
  public synchronized boolean recordFailure(String email) throws IOException {
    UserRecord u = users.get(email);
    if (u == null)
      return false;
    u.fails++;
    if (u.fails >= u.maxFails)
      u.blocked = true;
    save();
    return u.blocked;
  }

  /**
   * Successful authentication: resets the counter (writes only if it changed).
   */
  public synchronized void recordSuccess(String email) throws IOException {
    UserRecord u = users.get(email);
    if (u != null && u.fails != 0) {
      u.fails = 0;
      save();
    }
  }
}