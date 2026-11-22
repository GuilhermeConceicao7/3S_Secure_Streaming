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
 * - proxy file : ONE suite (what the proxy proposes) + the server's PUBLIC key
 * (<TrustedServer>)
 * - server file: <AcceptedSuites><Suite>...</Suite>...</AcceptedSuites> + its
 * PRIVATE key (<ServerIdentity>)
 */
public class Config {

    public static final int MAX_PROPOSED_SUITES = 8;

    /**
     * One cipher suite. Wire/config string (PCC): ALG/MODE/PADDING/KEYBITS/MAC e.g.
     * AES/GCM/NoPadding/256/NULL
     */
    public static class Suite {
        public String name;
        public String alg, mode, padding, mac; // mac: NULL or HMAC-SHA256/384/512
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
    public PublicKey serverPublicKey; // proxy side: pinned server key
    public PrivateKey serverPrivateKey; // server side: its Ed25519 identity
    public int blockSize = 16384; // server side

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
        KeyFactory kf = KeyFactory.getInstance("EC");
        if (text(root, "PublicKey") != null)
            c.serverPublicKey = kf.generatePublic(new X509EncodedKeySpec(Utils.fromBase64(text(root, "PublicKey"))));
        if (text(root, "PrivateKey") != null)
            c.serverPrivateKey = kf
                    .generatePrivate(new PKCS8EncodedKeySpec(Utils.fromBase64(text(root, "PrivateKey"))));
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
