import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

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
}