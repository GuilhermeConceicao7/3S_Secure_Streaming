import java.util.concurrent.ConcurrentHashMap;

/**
 * At most 'max' requests per client IP in each 60-second window (fixed window).
 * Thread-safe.
 */
public class RateLimiter {
  private final int max;
  private final ConcurrentHashMap<String, long[]> windows = new ConcurrentHashMap<>(); // ip -> {windowStartMs, count}

  public RateLimiter(int maxPerMinute) {
    this.max = maxPerMinute;
  }

  public boolean allow(String ip) {
    long now = System.currentTimeMillis();
    long[] w = windows.compute(ip, (k, v) -> {
      if (v == null || now - v[0] >= 60_000)
        return new long[] { now, 1 };
      v[1]++;
      return v;
    });
    if (windows.size() > 10_000)
      windows.values().removeIf(v -> now - v[0] >= 60_000);
    return w[1] <= max;
  }
}