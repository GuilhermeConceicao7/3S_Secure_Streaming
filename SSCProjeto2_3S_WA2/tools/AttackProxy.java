import java.io.*;
import java.net.ServerSocket;
import java.net.Socket;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;

/**
 * Active man-in-the-middle for the security tests: sits between proxy and
 * server and attacks one direction (chosen by the mode).
 * Usage: java AttackProxy <listenPort> <serverHost> <serverPort> <mode> [n]
 * server -> proxy modes: pass | flip-data | flip-accept | drop | dup | swap |
 * truncate | replay-old (n = which DATA message; 1 = metadata)
 * proxy -> server modes: flip-hello | downgrade | ecb-hello | flip-request |
 * flip-token | stolen-token | replay-hello | big-hello | expired-hello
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
                        new Thread(() -> { // proxy -> server (attacked only by the proxy -> server
                                           // modes)
                            try {
                                attackUp(c.getInputStream(), s.getOutputStream(), mode, host, port);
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
     * flip-hello : flips the last bit of HELLO (the proxy's signature)
     * downgrade : rewrites the proposed suites to AES-128 only (detected: the
     * proxy's signature covers the list)
     * ecb-hello : forges a proposal of TLS_AES_128_ECB_SHA256 (no such suite; a
     * proxy refuses to propose it by itself)
     * flip-request : flips one bit of the encrypted REQUEST
     * flip-token / stolen-token / replay-hello / big-hello: see the methods below
     * expired-hello : like replay-hello, but resends the HELLO 40 s later, after
     * the token expired (the proxy asks for 30 s tokens; the server allows 5 s)
     */
    static void attackUp(InputStream in, OutputStream out, String mode, String host, int port) throws Exception {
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
            if (count == 1 && mode.equals("flip-token"))
                flipToken(m.payload);
            if (count == 1 && mode.equals("stolen-token"))
                m.payload = resignHello(m.payload);
            if (count == 1 && mode.equals("big-hello"))
                m = new Msg(Msg.HELLO, new byte[100_000]);
            m.send(out);
            if (count == 1 && mode.equals("replay-hello"))
                replayLater(m, host, port, 500);
            if (count == 1 && mode.equals("expired-hello"))
                replayLater(m, host, port, 40_000);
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

    /**
     * HELLO = SEQX(8) | NP(32) | n | n x UTF(suite) | len | ECDHE | UTF(token) |
     * len | signature.
     * Returns { where the token starts, where the signature starts } (both at their
     * 2-byte length).
     */
    static int[] helloOffsets(byte[] hello) throws IOException {
        DataInputStream d = new DataInputStream(new ByteArrayInputStream(hello));
        d.readNBytes(8 + 32);
        int n = d.readUnsignedByte();
        for (int i = 0; i < n; i++)
            d.readUTF();
        d.readNBytes(d.readUnsignedShort());
        int tokenAt = hello.length - d.available();
        d.readUTF();
        int sigAt = hello.length - d.available();
        return new int[] { tokenAt, sigAt };
    }

    /**
     * Changes one character of the JWT's signature part (header.payload.SIGNATURE).
     */
    static void flipToken(byte[] hello) throws IOException {
        int lastDot = helloOffsets(hello)[1] - 1;
        while (hello[lastDot] != '.')
            lastDot--;
        int i = lastDot + 5;
        hello[i] = (byte) (hello[i] == 'A' ? 'B' : 'A');
    }

    /**
     * Stolen token: keeps alice's token but signs the HELLO with the attacker's own
     * key.
     */
    static byte[] resignHello(byte[] hello) throws Exception {
        int sigAt = helloOffsets(hello)[1];
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec("secp256r1"));
        Signature s = Signature.getInstance("SHA256withECDSA");
        s.initSign(kpg.generateKeyPair().getPrivate());
        s.update("3S proxy signature".getBytes());
        s.update(hello, 0, sigAt);
        byte[] sig = s.sign();
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        DataOutputStream o = new DataOutputStream(b);
        o.write(hello, 0, sigAt);
        o.writeShort(sig.length);
        o.write(sig);
        return b.toByteArray();
    }

    /**
     * Replay: delayMs later, sends a copy of the captured HELLO on a new
     * connection.
     */
    static void replayLater(Msg hello, String host, int port, long delayMs) {
        new Thread(() -> {
            try {
                Thread.sleep(delayMs);
                try (Socket s = new Socket(host, port)) {
                    hello.send(s.getOutputStream());
                    Msg.receive(s.getInputStream());
                    System.out.println("replayed HELLO ACCEPTED by the server (BAD)");
                }
            } catch (Exception e) {
                System.out.println("replayed HELLO -> " + e.getMessage());
            }
        }).start();
    }
}
