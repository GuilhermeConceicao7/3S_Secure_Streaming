import java.io.*;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.*;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.Executors;
import javax.crypto.KeyAgreement;

import com.nimbusds.jwt.JWTClaimsSet;

/**
 * Secure Stream Server: streams the MP4 files of mediaDir to Secure Proxies
 * over the 3S secure channel.
 * (Same structure as the original StreamServer: Range support, blocks read with
 * RandomAccessFile; connections handled by a fixed thread pool.)
 *
 * Handshake (see README):
 * T1 HELLO proxy->server SEQX | NP | n | n x suite | ECDHE(proxy) | token (JWT
 * from the AS) | proxy signature (with the key in the token's cnf claim)
 * T2 ACCEPT server->proxy SEQX+1 | SRV | chosen suite | ECDHE(server) |
 * SHA256withECDSA signature over SHA256(T1) + these fields | server
 * certificate chain
 * T3 REQUEST proxy->server encrypted: SEQX+2 | SHA256(SRV) | media | range
 * then T4 DATA blocks (encrypted, sequence numbers) and finally T5 END.
 *
 * Usage: java StreamServer [port=8081] [mediaDir=media]
 * [config=config/sservercrypto.config]
 */
public class StreamServer {

    static final byte[] SIG_LABEL = "3S server signature".getBytes();
    static SecureRandom random = new SecureRandom();

    static final byte[] PROXY_SIG_LABEL = "3S proxy signature".getBytes();
    static final long TOKEN_SKEW_S = 5;
    static final NonceCache helloNonces = new NonceCache((150 + 2 * TOKEN_SKEW_S) * 1000);

    /**
     * What the handshake produces: the channel (server->proxy direction) and the
     * request.
     */
    static class Request {
        Config.Suite suite;
        Crypto crypto;
        long seq; // next sequence number to use
        String media, range;
        String user;
    }

    public static void main(String[] args) throws Exception {
        int port = args.length > 0 ? Integer.parseInt(args[0]) : 8081;
        Path root = Paths.get(args.length > 1 ? args[1] : "media").toAbsolutePath().normalize();
        Config cfg = Config.load(args.length > 2 ? args[2] : "config/sservercrypto.config");
        if (cfg.serverPrivateKey == null)
            throw new Exception("config needs <ServerIdentity> (keystore, alias, password)");
        if (cfg.asPublicKey == null || cfg.serverName == null)
            throw new Exception("config needs <TrustedAS><Certificate> and <ServerName>");

        try (ServerSocket server = new ServerSocket(port)) {
            System.out.println(
                    "3S stream server on port " + port + "  (dir: " + root + ", block size " + cfg.blockSize + ")");
            System.out.println("accepted suites: " + cfg.suites + "  key agreement: " + cfg.keyAgreement);
            var pool = Executors.newFixedThreadPool(64);
            while (true) {
                Socket client = server.accept();
                pool.submit(() -> handle(client, root, cfg));
            }
        }
    }

    static void handle(Socket socket, Path root, Config cfg) {
        try (socket) {
            socket.setSoTimeout(30000);
            InputStream in = socket.getInputStream();
            OutputStream out = socket.getOutputStream();
            Request req;
            try {
                req = handshake(in, out, cfg);
            } catch (Exception e) {
                String why = e.getMessage() != null ? e.getMessage()
                        : "peer closed the connection (" + e.getClass().getSimpleName() + ")";
                System.out.println("[server] handshake rejected: " + why);
                Msg.sendAlert(out, why);
                return;
            }
            serveFile(out, root, req, cfg.blockSize);
        } catch (Exception e) {
            // proxy disconnected mid-stream: normal on seek/close
        }
    }

    static Request handshake(InputStream in, OutputStream out, Config cfg) throws Exception {
        // ---- T1
        Msg t1 = Msg.receive(in, Msg.MAX_HANDSHAKE);
        if (t1.type != Msg.HELLO)
            throw new IOException("expected HELLO");
        DataInputStream d = new DataInputStream(new ByteArrayInputStream(t1.payload));
        long seqx = d.readLong();
        byte[] np = d.readNBytes(32);
        int n = d.readUnsignedByte();
        if (n < 1 || n > Config.MAX_PROPOSED_SUITES)
            throw new IOException("bad number of proposed suites: " + n);
        List<Config.Suite> proposed = new ArrayList<>();
        for (int i = 0; i < n; i++) {
            try {
                proposed.add(Config.Suite.parse(d.readUTF()));
            } catch (IllegalArgumentException e) {
                // unknown suite name: ignore it (as TLS does) and look at the others
            }
        }
        byte[] dhProxy = d.readNBytes(d.readUnsignedShort());
        String token = d.readUTF();
        int signedLen = t1.payload.length - d.available(); // everything before the signature
        byte[] proxySig = d.readNBytes(d.readUnsignedShort());
        if (np.length != 32 || d.available() != 0)
            throw new IOException("malformed HELLO");

        // cheap checks first; ECDHE (the expensive part) only for an authenticated,
        // fresh HELLO
        Config.Suite suite = cfg.choose(proposed);
        if (suite == null)
            throw new IOException("no common cipher suite (proposed " + proposed + ")");
        String user = checkToken(token, t1.payload, signedLen, proxySig, cfg);
        if (!helloNonces.fresh(np))
            throw new IOException("replayed HELLO");

        // ---- ECDHE: fresh key pair for this session
        KeyPair kp = KeyPairGenerator.getInstance(cfg.keyAgreement).generateKeyPair();
        KeyAgreement ka = KeyAgreement.getInstance(cfg.keyAgreement);
        ka.init(kp.getPrivate());
        ka.doPhase(KeyFactory.getInstance(cfg.keyAgreement).generatePublic(new X509EncodedKeySpec(dhProxy)), true);
        byte[] secret = ka.generateSecret();

        // ---- T2: signed with the server's long-term key => the proxy knows the ECDHE
        // value really comes from the server
        byte[] srv = new byte[32];
        random.nextBytes(srv);
        ByteArrayOutputStream bo = new ByteArrayOutputStream();
        DataOutputStream o = new DataOutputStream(bo);
        o.writeLong(seqx + 1);
        o.write(srv);
        o.writeUTF(suite.pcc());
        o.writeShort(kp.getPublic().getEncoded().length);
        o.write(kp.getPublic().getEncoded());
        byte[] body = bo.toByteArray();
        Signature sig = Signature.getInstance("SHA256withECDSA");
        sig.initSign(cfg.serverPrivateKey);
        sig.update(SIG_LABEL);
        sig.update(Utils.sha256(t1.bytes()));
        sig.update(body);
        byte[] signature = sig.sign();
        o.writeShort(signature.length);
        o.write(signature);
        Utils.writeBytes(o, cfg.serverChainBytes);
        Msg t2 = new Msg(Msg.ACCEPT, bo.toByteArray());
        t2.send(out);

        // ---- session keys (one set per direction)
        byte[] salt = Utils.sha256(t1.bytes(), t2.bytes());
        int k = suite.keyBits / 8;
        Crypto fromProxy = new Crypto(suite, Utils.kdf(suite.kdfHmac, secret, salt, "enc c2s", k), null);
        Request req = new Request();
        req.suite = suite;
        req.user = user;
        req.crypto = new Crypto(suite, Utils.kdf(suite.kdfHmac, secret, salt, "enc s2c", k), null);

        // ---- T3
        Msg t3 = Msg.receive(in);
        if (t3.type != Msg.REQUEST)
            throw new IOException("expected REQUEST");
        d = new DataInputStream(new ByteArrayInputStream(fromProxy.open(Msg.aad(Msg.REQUEST, seqx + 2), t3.payload)));
        long seqz = d.readLong();
        byte[] answer = d.readNBytes(32);
        req.media = d.readUTF();
        req.range = d.readUTF();
        if (seqz != seqx + 2)
            throw new IOException("bad sequence number in REQUEST");
        if (!MessageDigest.isEqual(answer, Utils.sha256(srv)))
            throw new IOException("bad answer to the SRV challenge");
        req.seq = seqz + 1;
        return req;
    }

    /**
     * The HELLO is accepted only with a token issued by the trusted AS, for this
     * server, valid now,
     * and a HELLO signature made with the key the token certifies (cnf): a stolen
     * token is useless.
     */
    static String checkToken(String token, byte[] t1, int signedLen, byte[] proxySig, Config cfg) throws Exception {
        JWTClaimsSet c;
        try {
            c = Jwt.verify(token, cfg.asPublicKey); // ES256 + AS signature
        } catch (SecurityException e) {
            throw new IOException("token rejected: " + e.getMessage());
        }
        if (!cfg.asIssuer.equals(c.getIssuer()))
            throw new IOException("token rejected: wrong issuer");
        if (c.getAudience() == null || !c.getAudience().contains(cfg.serverName))
            throw new IOException("token rejected: not issued for this server");
        if (c.getNotBeforeTime() == null || c.getExpirationTime() == null)
            throw new IOException("token rejected: no validity period");
        long now = System.currentTimeMillis() / 1000;
        if (now + TOKEN_SKEW_S < c.getNotBeforeTime().getTime() / 1000)
            throw new IOException("token rejected: not yet valid");
        if (now - TOKEN_SKEW_S >= c.getExpirationTime().getTime() / 1000)
            throw new IOException("token rejected: expired");

        String cnf = c.getStringClaim("cnf");
        if (cnf == null)
            throw new IOException("token rejected: no cnf (user key)");
        PublicKey userKey = KeyFactory.getInstance("EC")
                .generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(cnf)));
        Signature s = Signature.getInstance("SHA256withECDSA");
        s.initVerify(userKey);
        s.update(PROXY_SIG_LABEL);
        s.update(t1, 0, signedLen);
        if (!s.verify(proxySig))
            throw new IOException("bad proxy signature on HELLO (not the token's owner)");
        return c.getSubject();
    }

    /**
     * Encrypts and sends one message (type DATA or END); returns its size on the
     * wire.
     */
    static int send(OutputStream out, Request r, int type, byte[] plain) throws Exception {
        long seq = r.seq++;
        byte[] sealed = r.crypto.seal(Msg.aad(type, seq), plain);
        new Msg(type, Utils.concat(ByteBuffer.allocate(8).putLong(seq).array(), sealed)).send(out);
        return 9 + 8 + sealed.length;
    }

    static void sendEnd(OutputStream out, Request r) throws Exception {
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        DataOutputStream d = new DataOutputStream(b);
        byte[] rnd = new byte[12];
        random.nextBytes(rnd);
        d.writeLong(r.seq); // SEQF
        d.writeUTF("END");
        d.writeUTF(Base64.getEncoder().encodeToString(rnd)); // random string
        send(out, r, Msg.END, b.toByteArray());
    }

    static void sendMeta(OutputStream out, Request r, int status, long total, long start, long end) throws Exception {
        send(out, r, Msg.DATA,
                ByteBuffer.allocate(28).putInt(status).putLong(total).putLong(start).putLong(end).array());
    }

    static void serveFile(OutputStream out, Path root, Request req, int blockSize) throws Exception {
        Path file = root.resolve(req.media).normalize();
        if (!file.startsWith(root) || !Files.isRegularFile(file)) {
            sendMeta(out, req, 404, 0, 0, -1);
            sendEnd(out, req);
            System.out.println("[server] not found: " + req.media);
            return;
        }
        long size = Files.size(file), start = 0, end = size - 1;
        int status = 200;
        String r = req.range; // "Range: bytes=start-end" (same parsing as the original server)
        if (!r.isEmpty() && r.startsWith("bytes=") && !r.contains(",")) {
            try {
                String[] p = r.substring(6).trim().split("-", -1);
                long s, e = end;
                if (p[0].isEmpty()) {
                    s = Math.max(0, size - Long.parseLong(p[1]));
                } else {
                    s = Long.parseLong(p[0]);
                    if (p.length > 1 && !p[1].isEmpty())
                        e = Math.min(Long.parseLong(p[1]), size - 1);
                }
                if (s > e || s >= size) {
                    sendMeta(out, req, 416, size, 0, -1);
                    sendEnd(out, req);
                    return;
                }
                start = s;
                end = e;
                status = 206;
            } catch (NumberFormatException | ArrayIndexOutOfBoundsException ignored) {

            }
        }
        sendMeta(out, req, status, size, start, end);
        long remaining = end - start + 1, blocks = 0, wire = 0;
        try (RandomAccessFile raf = new RandomAccessFile(file.toFile(), "r")) {
            raf.seek(start);
            byte[] block = new byte[blockSize];
            while (remaining > 0) {
                int n = raf.read(block, 0, (int) Math.min(block.length, remaining));
                if (n < 0)
                    break;
                wire += send(out, req, Msg.DATA, java.util.Arrays.copyOf(block, n));
                remaining -= n;
                blocks++;
            }
        }
        sendEnd(out, req);
        System.out.println(
                "[server] " + req.media + " user=" + req.user + req.suite + " status=" + status + " blocks=" + blocks
                        + " bytes sent on wire=" + wire);
    }
}
