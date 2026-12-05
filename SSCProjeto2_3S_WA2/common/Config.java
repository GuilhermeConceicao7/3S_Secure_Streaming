import java.io.File;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.List;
import javax.xml.parsers.DocumentBuilderFactory;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;

/**
 * Reads proxycrypto.config / sservercrypto.config (XML). Nothing cryptographic
 * is hard-coded.
 * - proxy file : <CipherSuites> (suites it proposes, by preference),
 * <KeyAgreement>, <TrustedCA> and <TrustedServer><Name> (expected CN of the
 * server certificate)
 * - server file: <CipherSuites> (suites it accepts, by preference),
 * <ServerIdentity> (PKCS#12 keystore with its key + certificate chain),
 * <ServerName> (expected aud of the tokens), <TrustedCA> and <TrustedAS>
 * (issuer name + certificate of the AS, validated against the CA at startup)
 */
public class Config {

    public static final int MAX_PROPOSED_SUITES = 8;
    public PublicKey asPublicKey; // server side: the trusted AS's signing key (verifies tokens)
    public String asIssuer = "3S-AS"; // server side: expected iss of the tokens
    public String serverName; // server side: expected aud of the tokens

    public java.security.cert.X509Certificate ca;
    public java.util.List<java.security.cert.X509Certificate> serverChain;
    public byte[] serverChainBytes;
    public String trustedServerName;

    /**
     * One TLS 1.3 cipher suite (AEAD only), identified on the wire and in the
     * configs by its TLS name, e.g. TLS_AES_256_GCM_SHA384. kdfHmac = the HMAC
     * used by HKDF (the suite's hash). The padding/mac fields and macJca/macLen
     * are left over from WA1 (no AEAD-less suites remain).
     */
    public static class Suite {
        public String name;
        public String alg, mode, padding, mac; // padding is always NoPadding, mac always NULL (AEAD)
        public int keyBits;
        public String kdfHmac;

        private Suite(String name, String alg, String mode, int keyBits, String kdfHmac) {
            this.name = name;
            this.alg = alg;
            this.mode = mode;
            this.padding = "NoPadding";
            this.keyBits = keyBits;
            this.kdfHmac = kdfHmac;
            this.mac = "NULL";

        }

        public static Suite parse(String name) {
            return switch (name.trim()) {
                case "TLS_AES_128_GCM_SHA256" -> new Suite("TLS_AES_128_GCM_SHA256", "AES", "GCM", 128, "HmacSHA256");
                case "TLS_AES_256_GCM_SHA384" -> new Suite("TLS_AES_256_GCM_SHA384", "AES", "GCM", 256, "HmacSHA384");
                case "TLS_CHACHA20_POLY1305_SHA256" ->
                    new Suite("TLS_CHACHA20_POLY1305_SHA256", "ChaCha20", "POLY1305", 256, "HmacSHA256");
                default -> throw new IllegalArgumentException("unsupported cipher suite: " + name);
            };
        }

        public String pcc() {
            return name;
        }

        public boolean aead() {
            return true;
        }

        public String transformation() {
            return alg.equals("AES") ? "AES/GCM/NoPadding" : "ChaCha20-Poly1305";
        }

        public int ivLen() {
            return 12;
        }

        public String macJca() {
            return null;
        }

        public int macLen() {
            return 0;
        }

        public boolean equals(Object o) {
            return o instanceof Suite s && s.name.equals(name);
        }

        public int hashCode() {
            return pcc().hashCode();
        }

        public String toString() {
            return name;
        }
    }

    public List<Suite> suites = new ArrayList<>();
    public String keyAgreement = "X25519"; // ECDHE curve: X25519 or X448
    public PublicKey serverPublicKey; // unused since step 6 (the proxy validates the server certificate)
    public PrivateKey serverPrivateKey; // server side: its ECDSA P-256 key (from the keystore)
    public int blockSize = 16384; // server side

    /** Server side: first suite of OUR list that the proxy also proposed (server preference, as in TLS); null if none. */
    public Suite choose(List<Suite> proposed) {
        for (Suite s : suites)
            if (proposed.contains(s))
                return s;
        return null;
    }

    public static Config load(String file) throws Exception {
        DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();
        f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true); // no XXE
        Element root = f.newDocumentBuilder().parse(new File(file)).getDocumentElement();
        Config c = new Config();

        NodeList list = root.getElementsByTagName("Suite");
        if (list.getLength() == 0)
            throw new IllegalArgumentException("config needs <CipherSuites><Suite>TLS_...</Suite></CipherSuites>");
        for (int i = 0; i < list.getLength(); i++)
            c.suites.add(Suite.parse(list.item(i).getTextContent()));
        if (text(root, "KeyAgreement") != null)
            c.keyAgreement = text(root, "KeyAgreement");
        if (text(root, "BlockSize") != null)
            c.blockSize = Integer.parseInt(text(root, "BlockSize"));
        Element sid = find(root, "ServerIdentity"); // server: its own key + certificate chain
        if (sid != null) {
            char[] pw = Utils.secret("SS_KEYSTORE_PW", text(sid, "Password"));
            java.security.KeyStore ks = Pki.keystore(text(sid, "Keystore"), pw);
            String alias = text(sid, "Alias");
            c.serverPrivateKey = Pki.privateKey(ks, alias, pw);
            c.serverChain = Pki.chain(ks, alias);
            c.serverChainBytes = Pki.encode(c.serverChain);
            java.util.Arrays.fill(pw, '\0');
        }
        c.trustedServerName = text(find(root, "TrustedServer"), "Name");
        String caFile = text(root, "TrustedCA");
        if (caFile != null)
            c.ca = Pki.readCert(caFile);
        Element tas = find(root, "TrustedAS");
        if (tas != null) {
            if (text(tas, "Issuer") != null)
                c.asIssuer = text(tas, "Issuer");
            if (c.ca == null)
                throw new IllegalArgumentException("<TrustedAS> needs <TrustedCA>");
            c.asPublicKey = Pki.validate(java.util.List.of(Pki.readCert(text(tas, "Certificate"))), c.ca, c.asIssuer);
        }
        c.serverName = text(root, "ServerName");
        return c;
    }

    /** First descendant element with this name (case-insensitive), or null. */
    private static Element find(Element e, String tag) {
        NodeList l = e.getElementsByTagName("*");
        for (int i = 0; i < l.getLength(); i++)
            if (((Element) l.item(i)).getTagName().equalsIgnoreCase(tag))
                return (Element) l.item(i);
        return null;
    }

    private static String text(Element e, String tag) {
        Element f = e == null ? null : find(e, tag);
        return f == null ? null : f.getTextContent().trim();
    }

}
