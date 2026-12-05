import java.io.*;

import java.net.ServerSocket;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Locale;
import java.util.concurrent.Executors;
import javax.crypto.KeyAgreement;

/**
 * Secure Proxy: serves a small page at "/" and relays GET /video/<file> from
 * the browser to the Secure Stream
 * Server through the 3S secure channel (one secure session per browser request,
 * so Range requests / seeking work).
 * The encrypted blocks are decrypted here and the media is forwarded to the
 * browser block by block.
 * At startup it asks for the user's password and authenticates with the AS
 * (AuthClient); the token is renewed before it expires and sent in every T1.
 * After each session it prints the statistics required by the assignment.
 */
public class ProxySocketServer {

    static final byte[] SIG_LABEL = "3S server signature".getBytes();
    static final byte[] PROXY_SIG_LABEL = "3S proxy signature".getBytes();
    static SecureRandom random = new SecureRandom();
    static Config cfg;

    static AuthClient auth;

    static final String INDEX_HTML = """
            <!doctype html>
            <html><head><meta charset="utf-8"><title>3S - Secure Streaming</title></head>
            <body style="font-family:sans-serif;max-width:900px;margin:2rem auto">
              <h1>MP4 streamed through the 3S Secure Proxy</h1>
              <p>File: <input id="f" value="1.mp4">
                 <button onclick="load()">Load</button></p>
              <video id="v" controls preload="metadata" style="width:100%"></video>
              <script>
                function load() {
                  const v = document.getElementById('v');
                  v.src = '/video/' + encodeURIComponent(document.getElementById('f').value);
                  v.load();
                }
                load();
              </script>
            </body></html>
            """;

    public static void main(String[] args) throws Exception {
        int port = args.length > 0 ? Integer.parseInt(args[0]) : 8080;
        String serverHost = args.length > 1 ? args[1] : "localhost";
        int serverPort = args.length > 2 ? Integer.parseInt(args[2]) : 8081;
        cfg = Config.load(args.length > 3 ? args[3] : "config/proxycrypto.config");
        if (cfg.ca == null || cfg.trustedServerName == null)
            throw new Exception("config needs <TrustedCA> and <TrustedServer><Name>");

        String authCfg = args.length > 4 ? args[4] : "config/proxyauth.properties";
        char[] password = readPassword("Password for the user in " + authCfg + ": ");
        auth = new AuthClient(authCfg, password);
        long tAuth = System.nanoTime();
        auth.getToken();
        System.out.println(
                String.format(Locale.ROOT, "[auth] token obtained in %.1f ms", (System.nanoTime() - tAuth) / 1e6));

        try (ServerSocket server = new ServerSocket(port)) {
            System.out.println(
                    "Secure proxy on http://localhost:" + port + "/  ->  3S server " + serverHost + ":" + serverPort);
            System.out.println("proposed suite: " + cfg.suites);
            var pool = Executors.newFixedThreadPool(64);
            while (true) {
                Socket client = server.accept();
                pool.submit(() -> handle(client, serverHost, serverPort));
            }
        }
    }

    // ------------------------------------------------------------------ HTTP side
    // (as in the original proxy)

    static void handle(Socket browser, String serverHost, int serverPort) {
        try (browser) {
            InputStream in = browser.getInputStream();
            OutputStream out = browser.getOutputStream();

            String requestLine = HttpUtil.readLine(in);
            if (requestLine == null || !requestLine.startsWith("GET ")) {
                writeSimpleStatus(out, 400, "Bad Request");
                return;
            }
            String path = requestLine.split(" ")[1];

            String rangeHeader = null;
            String line;
            while ((line = HttpUtil.readLine(in)) != null && !line.isEmpty()) {
                int c = line.indexOf(':');
                if (c > 0 && line.substring(0, c).equalsIgnoreCase("Range")) {
                    rangeHeader = line.substring(c + 1).trim();
                }
            }

            if (path.equals("/") || path.isEmpty()) {
                servePage(out);
                return;
            }
            if (!path.startsWith("/video/")) {
                writeSimpleStatus(out, 404, "Not Found");
                return;
            }
            String name = java.net.URLDecoder.decode(path.substring("/video/".length()), StandardCharsets.UTF_8);
            relayFromServer(out, serverHost, serverPort, name, rangeHeader);
        } catch (IOException e) {
            // browser disconnected: nothing to do
        }
    }

    static void servePage(OutputStream out) throws IOException {
        byte[] page = INDEX_HTML.getBytes(StandardCharsets.UTF_8);
        String headers = "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: " + page.length
                + "\r\nConnection: close\r\n\r\n";
        out.write(headers.getBytes(StandardCharsets.US_ASCII));
        out.write(page);
        out.flush();
    }

    static void writeSimpleStatus(OutputStream out, int code, String reason) throws IOException {
        String resp = "HTTP/1.1 " + code + " " + reason + "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        out.write(resp.getBytes(StandardCharsets.US_ASCII));
        out.flush();
    }

    // ------------------------------------------------------------------ secure
    // side

    /**
     * Receiving side of the channel: checks sequence numbers, decrypts and verifies
     * every message.
     */
    static class SecureStream {
        Crypto crypto;
        long expected; // next sequence number we accept
        long wireBytes; // bytes received from the server after the handshake (headers included)

        /**
         * Decrypted payload of the next DATA message; null after the (verified) END
         * message.
         */
        byte[] next(InputStream in) throws Exception {
            Msg m = Msg.receive(in);
            wireBytes += 9 + m.payload.length;
            if (m.type != Msg.DATA && m.type != Msg.END)
                throw new IOException("unexpected message type " + m.type);
            if (m.payload.length < 8)
                throw new IOException("message too short");
            long seq = ByteBuffer.wrap(m.payload, 0, 8).getLong();
            if (seq != expected)
                throw new IOException(seq < expected ? "replayed / duplicated / reordered block" : "missing block(s)");
            byte[] plain = crypto.open(Msg.aad(m.type, seq), Arrays.copyOfRange(m.payload, 8, m.payload.length));
            expected++;
            if (m.type == Msg.END) {
                DataInputStream d = new DataInputStream(new ByteArrayInputStream(plain));
                if (d.readLong() != seq || !d.readUTF().equals("END"))
                    throw new IOException("malformed END block");
                return null;
            }
            return plain;
        }
    }

    static SecureStream handshake(InputStream in, OutputStream out, String media, String range, String token)
            throws Exception {

        long seqx = random.nextLong();
        byte[] np = new byte[32];
        random.nextBytes(np);
        KeyPair kp = KeyPairGenerator.getInstance(cfg.keyAgreement).generateKeyPair();

        // ---- T1: SEQX | NP | suite | ECDHE(proxy) | token | user sign
        ByteArrayOutputStream bo = new ByteArrayOutputStream();
        DataOutputStream o = new DataOutputStream(bo);
        o.writeLong(seqx);
        o.write(np);
        o.writeByte(cfg.suites.size());
        for (Config.Suite su : cfg.suites)
            o.writeUTF(su.pcc());
        o.writeShort(kp.getPublic().getEncoded().length);
        o.write(kp.getPublic().getEncoded());
        o.writeUTF(token);
        byte[] proxySig = auth.sign(PROXY_SIG_LABEL, bo.toByteArray());
        o.writeShort(proxySig.length);
        o.write(proxySig);
        Msg t1 = new Msg(Msg.HELLO, bo.toByteArray());
        t1.send(out);

        // ---- T2: check the server's signature BEFORE trusting its ECDHE value (stops
        // man-in-the-middle)
        Msg t2 = Msg.receive(in, Msg.MAX_HANDSHAKE);
        if (t2.type != Msg.ACCEPT)
            throw new IOException("expected ACCEPT");
        ByteArrayInputStream bais = new ByteArrayInputStream(t2.payload);
        DataInputStream d = new DataInputStream(bais);
        long seqy;
        byte[] srv, dhServer;
        String confirmed;
        try {
            seqy = d.readLong();
            srv = d.readNBytes(32);
            confirmed = d.readUTF();
            dhServer = d.readNBytes(d.readUnsignedShort());
            int bodyLen = t2.payload.length - bais.available();
            byte[] signature = d.readNBytes(d.readUnsignedShort());
            byte[] chainBytes = Utils.readBytes(d, 16384);
            if (d.available() != 0)
                throw new IOException("malformed ACCEPT");
            PublicKey serverKey;
            try {
                serverKey = Pki.validate(Pki.decode(chainBytes), cfg.ca, cfg.trustedServerName); // our CA,
                                                                                                 // CN=3S-StreamServer
            } catch (Exception e) {
                throw new IOException("server certificate rejected: " + e.getMessage());
            }
            Signature sig = Signature.getInstance("SHA256withECDSA");
            sig.initVerify(serverKey);
            sig.update(SIG_LABEL);
            sig.update(Utils.sha256(t1.bytes()));
            sig.update(t2.payload, 0, bodyLen);
            if (!sig.verify(signature))
                throw new IOException("server signature invalid (possible man-in-the-middle)");
        } catch (IOException e) {
            if (e.getMessage() != null && e.getMessage().startsWith("server "))
                throw e;
            throw new IOException("malformed ACCEPT");
        }
        Config.Suite suite = Config.Suite.parse(confirmed);
        if (!cfg.suites.contains(suite))
            throw new IOException("server chose a suite we did not propose: " + suite);

        KeyAgreement ka = KeyAgreement.getInstance(cfg.keyAgreement);
        ka.init(kp.getPrivate());
        ka.doPhase(KeyFactory.getInstance(cfg.keyAgreement).generatePublic(new X509EncodedKeySpec(dhServer)), true);
        byte[] secret = ka.generateSecret();

        // ---- session keys (one set per direction)
        byte[] salt = Utils.sha256(t1.bytes(), t2.bytes());
        int k = suite.keyBits / 8;
        Crypto toServer = new Crypto(suite, Utils.kdf(suite.kdfHmac, secret, salt, "enc c2s", k), null);
        SecureStream s = new SecureStream();
        s.crypto = new Crypto(suite, Utils.kdf(suite.kdfHmac, secret, salt, "enc s2c", k), null);

        // ---- T3: SEQZ | SHA256(SRV) | media | range (encrypted)
        long seqz = seqy + 1;
        bo = new ByteArrayOutputStream();
        o = new DataOutputStream(bo);
        o.writeLong(seqz);
        o.write(Utils.sha256(srv));
        o.writeUTF(media);
        o.writeUTF(range == null ? "" : range);
        new Msg(Msg.REQUEST, toServer.seal(Msg.aad(Msg.REQUEST, seqz), bo.toByteArray())).send(out);
        s.expected = seqz + 1;
        return s;
    }

    static void relayFromServer(OutputStream browserOut, String host, int port, String name, String range)
            throws IOException {
        long t0 = System.nanoTime(), tFirst = 0, tLast = 0;
        long received = 0, forwarded = 0, bytes = 0, announced = 0;
        double handshakeMs = 0;
        double authMs = 0;
        String error = null;
        SecureStream s = null;
        boolean headersSent = false, aborted = false;
        try (Socket server = new Socket(host, port)) {
            String token = auth.getToken();
            long tAuth = System.nanoTime();
            authMs = (tAuth - t0) / 1e6;
            server.setSoTimeout(30000);
            InputStream in = server.getInputStream();
            s = handshake(in, server.getOutputStream(), name, range, token);
            handshakeMs = (System.nanoTime() - t0) / 1e6;

            // first protected message: status | total size | start | end
            ByteBuffer meta = ByteBuffer.wrap(s.next(in));
            int status = meta.getInt();
            long total = meta.getLong(), start = meta.getLong(), end = meta.getLong();
            if (status != 200 && status != 206) {
                while (s.next(in) != null) {
                    /* read until END */ }
                writeSimpleStatus(browserOut, status, status == 404 ? "Not Found" : "Range Not Satisfiable");
                return;
            }
            announced = end - start + 1;
            StringBuilder resp = new StringBuilder();
            resp.append("HTTP/1.1 ").append(status).append(status == 206 ? " Partial Content" : " OK").append("\r\n")
                    .append("Content-Type: video/mp4\r\nAccept-Ranges: bytes\r\n");
            if (status == 206)
                resp.append("Content-Range: bytes ").append(start).append('-').append(end).append('/').append(total)
                        .append("\r\n");
            resp.append("Content-Length: ").append(announced).append("\r\nConnection: close\r\n\r\n");
            browserOut.write(resp.toString().getBytes(StandardCharsets.US_ASCII));
            headersSent = true;

            byte[] block;
            while ((block = s.next(in)) != null) {
                if (tFirst == 0)
                    tFirst = System.nanoTime();
                received++;
                bytes += block.length;
                if (bytes > announced)
                    throw new IOException("more data than announced");
                try {
                    browserOut.write(block); // decrypted and verified: forward to the browser
                    browserOut.flush();
                } catch (IOException e) {
                    aborted = true; // the browser cancelled the request (seek): not a security problem
                    throw e;
                }
                forwarded++;
                tLast = System.nanoTime();
            }
            if (bytes != announced)
                throw new IOException("stream shorter than announced");
        } catch (Exception e) {
            error = e.getMessage() != null ? e.getMessage()
                    : "connection closed before the stream was complete (" + e.getClass().getSimpleName() + ")";
            if (!headersSent)
                writeSimpleStatus(browserOut, 502, "Bad Gateway"); // else: closing the socket truncates the stream
        } finally {
            if (s == null) {
                System.out.println("[session] FAILED " + name + " | " + error);
            } else {
                double secs = Math.max(tLast - tFirst, 1) / 1e9;
                double overhead = bytes == 0 ? 0 : 100.0 * (s.wireBytes - bytes) / bytes;
                System.out.println(String.format(Locale.ROOT,
                        "[session] %s %s user=%s range=%s | encrypted blocks received=%d, decrypted+forwarded=%d | media bytes=%d (original requested=%d) | received from server=%d bytes (+%.2f%%) | auth=%1f ms, handshake=%.1f ms, streaming=%.3f s, throughput=%.2f MB/s%s",
                        error == null ? "OK" : aborted ? "ABORTED-BY-BROWSER" : "FAILED", name, auth.user(), range,
                        received,
                        forwarded, bytes, announced,
                        s.wireBytes, overhead, authMs, handshakeMs, secs, bytes / secs / 1e6,
                        error == null ? "" : " | " + error));
            }
        }
    }

    static char[] readPassword(String prompt) throws IOException {
        java.io.Console c = System.console();
        if (c != null)
            return c.readPassword(prompt);
        System.err.print(prompt);
        String line = new java.io.BufferedReader(new java.io.InputStreamReader(System.in)).readLine();
        if (line == null)
            throw new IOException("no password given");
        return line.toCharArray();
    }
}
