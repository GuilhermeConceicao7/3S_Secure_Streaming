import java.io.InputStream;
import java.io.OutputStream;
import java.net.ServerSocket;
import java.net.Socket;

/**
 * Active man-in-the-middle for the security tests: sits between proxy and
 * server and attacks the
 * server->proxy direction.
 * Usage: java AttackProxy <listenPort> <serverHost> <serverPort> <mode> [n]
 * server -> proxy modes: pass | flip-data | flip-accept | drop | dup | swap |
 * truncate | replay-old (n = which DATA message; 1 = metadata)
 * proxy -> server modes: flip-hello | downgrade | ecb-hello | flip-request
 */
public class AttackProxy {
    public static void main(String[] a) throws Exception {
        int listen = Integer.parseInt(a[0]), port = Integer.parseInt(a[2]);
        String host = a[1], mode = a[3];
        int n = a.length > 4 ? Integer.parseInt(a[4]) : 5;
        try (ServerSocket ss = new ServerSocket(listen)) {
            System.out.println("AttackProxy " + mode + " " + n);
            while (true) {
                Socket c = ss.accept();
                new Thread(() -> {
                    try (c; Socket s = new Socket(host, port)) {
                        new Thread(() -> { // proxy -> server (attacked only by the *-hello / downgrade / flip-request
                                           // modes)
                            try {
                                attackUp(c.getInputStream(), s.getOutputStream(), mode);
                            } catch (Exception e) {
                            }
                        }).start();
                        attack(s.getInputStream(), c.getOutputStream(), mode, n);
                    } catch (Exception e) {
                    }
                }).start();
            }
        }
    }

    /**
     * proxy -> server direction. Messages: 1st = HELLO, 2nd = REQUEST (everything
     * else passes untouched).
     * flip-hello : flips one bit of the proxy's ECDHE value in HELLO
     * downgrade : rewrites the proposed suite AES-256 -> AES-128 inside HELLO (the
     * server accepts it!)
     * ecb-hello : forges a proposal of AES/ECB/PKCS5Padding (a proxy refuses to
     * propose it by itself)
     * flip-request : flips one bit of the encrypted REQUEST
     */
    static void attackUp(InputStream in, OutputStream out, String mode) throws Exception {
        int count = 0;
        while (true) {
            Msg m = Msg.receive(in);
            count++;
            if (count == 1 && mode.equals("flip-hello"))
                m.payload[m.payload.length - 1] ^= 1;
            if (count == 1 && mode.equals("downgrade"))
                m.payload = rewriteSuites(m.payload, l -> java.util.List.of("TLS_AES_128_GCM_SHA256"));
            if (count == 1 && mode.equals("ecb-hello"))
                m.payload = rewriteSuites(m.payload, l -> java.util.List.of("TLS_AES_128_ECB_SHA256"));
            if (count == 2 && mode.equals("flip-request"))
                m.payload[m.payload.length - 1] ^= 1;
            m.send(out);
        }
    }

    /**
     * HELLO payload = SEQX(8) | NP(32) | n | n x UTF(suite) | rest : replaces the
     * list of suites and keeps the rest.
     */
    static byte[] rewriteSuites(byte[] hello, java.util.function.UnaryOperator<java.util.List<String>> f)
            throws Exception {
        java.io.DataInputStream d = new java.io.DataInputStream(new java.io.ByteArrayInputStream(hello));
        byte[] head = d.readNBytes(8 + 32);
        int n = d.readUnsignedByte();
        java.util.List<String> suites = new java.util.ArrayList<>();
        for (int i = 0; i < n; i++)
            suites.add(d.readUTF());
        byte[] rest = d.readAllBytes();
        java.util.List<String> out = f.apply(suites);
        java.io.ByteArrayOutputStream b = new java.io.ByteArrayOutputStream();
        java.io.DataOutputStream o = new java.io.DataOutputStream(b);
        o.write(head);
        o.writeByte(out.size());
        for (String s : out)
            o.writeUTF(s);
        o.write(rest);
        return b.toByteArray();
    }

    static void attack(InputStream in, OutputStream out, String mode, int n) throws Exception {
        int count = 0;
        Msg first = null, held = null;
        while (true) {
            Msg m;
            try {
                m = Msg.receive(in);
            } catch (java.io.IOException e) { // an alert from the server must reach the proxy
                if (e.getMessage() != null && e.getMessage().startsWith("alert from peer: "))
                    Msg.sendAlert(out, e.getMessage().substring("alert from peer: ".length()));
                throw e;
            }
            if (m.type == Msg.ACCEPT && mode.equals("flip-accept"))
                m.payload[m.payload.length / 2] ^= 1;
            if (m.type == Msg.DATA) {
                count++;
                if (count == 1)
                    first = m;
                if (count == n) {
                    switch (mode) {
                        case "flip-data":
                            m.payload[m.payload.length - 1] ^= 1;
                            break;
                        case "drop":
                            continue;
                        case "dup":
                            m.send(out);
                            break;
                        case "swap":
                            held = m;
                            continue;
                        case "truncate":
                            return;
                        case "replay-old":
                            first.send(out);
                            continue;
                    }
                } else if (count == n + 1 && held != null) {
                    m.send(out);
                    held.send(out);
                    held = null;
                    continue;
                }
            }
            m.send(out);
            if (m.type == Msg.END)
                return;
        }
    }
}
