import java.util.Base64;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Remembers nonces for a while: a nonce seen twice inside the window = replay.
 * Thread-safe.
 */
public class NonceCache {
  private final ConcurrentHashMap<String, Long> seen = new ConcurrentHashMap<>();
  private final long windowMs;

  public NonceCache(long windowMs) {
    this.windowMs = windowMs;
  }

  /**
   * true if the nonce is new (and remembers it); false if it was already used
   * (replay).
   */
  public boolean fresh(byte[] nonce) {
    long now = System.currentTimeMillis();
    seen.values().removeIf(expiry -> expiry < now); // forget nonces older than the window
    return seen.putIfAbsent(Base64.getEncoder().encodeToString(nonce), now + windowMs) == null;
  }
}