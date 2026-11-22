import java.io.File;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.List;
import javax.xml.parsers.DocumentBuilderFactory;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;

/**
 * Reads proxycrypto.config / sservercrypto.config (XML). Nothing cryptographic is hard-coded.
 *  - proxy file : ONE suite (what the proxy proposes) + the server's PUBLIC key (<TrustedServer>)
 *  - server file: <AcceptedSuites><Suite>...</Suite>...</AcceptedSuites> + its PRIVATE key (<ServerIdentity>)
 */
public class Config {

    /** One cipher suite. Wire/config string (PCC):  ALG/MODE/PADDING/KEYBITS/MAC   e.g. AES/GCM/NoPadding/256/NULL */
    public static class Suite {
        public String alg, mode, padding, mac;     // mac: NULL or HMAC-SHA256/384/512
        public int keyBits;

        public Suite(String alg, String mode, String padding, int keyBits, String mac) {
            this.alg = alg.equalsIgnoreCase("AES") ? "AES" : alg.equalsIgnoreCase("ChaCha20") ? "ChaCha20" : alg;
            this.mode = mode.toUpperCase();
            this.padding = padding.equalsIgnoreCase("NULL") ? "NoPadding" : padding;
            this.keyBits = keyBits;
            this.mac = mac.toUpperCase();
            boolean ok = (this.alg.equals("AES") && this.mode.equals("GCM") && this.padding.equals("NoPadding"))
                      || (this.alg.equals("AES") && this.mode.equals("CBC") && this.padding.equals("PKCS5Padding"))
                      || (this.alg.equals("AES") && this.mode.equals("CTR") && this.padding.equals("NoPadding"))
                      || (this.alg.equals("ChaCha20") && this.mode.equals("POLY1305") && this.padding.equals("NoPadding"))
                      || (this.alg.equals("ChaCha20") && this.mode.equals("NULL") && this.padding.equals("NoPadding"));   // plain stream cipher: needs a HMAC
            if (!ok) throw new IllegalArgumentException(this.mode.equals("ECB")
                    ? "AES/ECB is insecure (identical blocks give identical ciphertext) and is rejected on purpose"
                    : "unsupported cipher suite " + alg + "/" + mode + "/" + padding);
            if (keyBits != 128 && keyBits != 192 && keyBits != 256) throw new IllegalArgumentException("bad key size " + keyBits);
            if (this.alg.equals("ChaCha20") && keyBits != 256) throw new IllegalArgumentException("ChaCha20 needs a 256-bit key");
            if (aead() != this.mac.equals("NULL")) throw new IllegalArgumentException("AEAD suites (GCM, ChaCha20-Poly1305) need MAC=NULL; CBC, CTR and plain ChaCha20 give no integrity and need a HMAC");
            if (!this.mac.equals("NULL") && macLen() == 0) throw new IllegalArgumentException("unsupported MAC " + mac);
        }

        public static Suite parse(String pcc) {
            String[] f = pcc.split("/");
            if (f.length != 5) throw new IllegalArgumentException("malformed cipher suite: " + pcc);
            return new Suite(f[0], f[1], f[2], Integer.parseInt(f[3]), f[4]);
        }

        public String pcc() { return alg + "/" + mode + "/" + padding + "/" + keyBits + "/" + mac; }
        public boolean aead() { return mode.equals("GCM") || mode.equals("POLY1305"); }
        public String transformation() { return alg.equals("AES") ? "AES/" + mode + "/" + padding : mode.equals("POLY1305") ? "ChaCha20-Poly1305" : "ChaCha20"; }
        public int ivLen() { return aead() || alg.equals("ChaCha20") ? 12 : 16; }
        public String macJca() { return "Hmac" + mac.substring(5); }                 // HMAC-SHA256 -> HmacSHA256
        public int macLen() { return mac.equals("HMAC-SHA256") ? 32 : mac.equals("HMAC-SHA384") ? 48 : mac.equals("HMAC-SHA512") ? 64 : 0; }
        public boolean equals(Object o) { return o instanceof Suite s && s.pcc().equals(pcc()); }
        public int hashCode() { return pcc().hashCode(); }
        public String toString() { return pcc(); }
    }

    public List<Suite> suites = new ArrayList<>();
    public String keyAgreement = "X25519";       // ECDHE curve: X25519 or X448
    public PublicKey serverPublicKey;            // proxy side: pinned server key
    public PrivateKey serverPrivateKey;          // server side: its Ed25519 identity
    public int blockSize = 16384;                // server side

    public boolean accepts(Suite s) { return suites.contains(s); }

    public static Config load(String file) throws Exception {
        DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();
        f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);    // no XXE
        Element root = f.newDocumentBuilder().parse(new File(file)).getDocumentElement();
        Config c = new Config();

        NodeList list = root.getElementsByTagName("Suite");
        if (list.getLength() == 0) c.suites.add(readSuite(root));
        for (int i = 0; i < list.getLength(); i++) c.suites.add(readSuite((Element) list.item(i)));

        if (text(root, "KeyAgreement") != null) c.keyAgreement = text(root, "KeyAgreement");
        if (text(root, "BlockSize") != null) c.blockSize = Integer.parseInt(text(root, "BlockSize"));
        KeyFactory kf = KeyFactory.getInstance("Ed25519");
        if (text(root, "PublicKey") != null)
            c.serverPublicKey = kf.generatePublic(new X509EncodedKeySpec(Utils.fromBase64(text(root, "PublicKey"))));
        if (text(root, "PrivateKey") != null)
            c.serverPrivateKey = kf.generatePrivate(new PKCS8EncodedKeySpec(Utils.fromBase64(text(root, "PrivateKey"))));
        return c;
    }

    /**
     * Reads one suite in the format of the assignment (section 2.2.2):
     *   <SymCipherSuite> Algorithm, Mode, <InitializationVector> IV, IVSize, Padding
     *   <MACsuite> Algorithm
     *   <ConfiguredKeys> <SymmetricKey> SKey, Keysize   <MACKey> MacKey, MacKeySize
     * Only the SIZES matter: IV and keys are never taken from the file. A fresh random IV is used for every message
     * (reusing an IV breaks GCM, CTR and ChaCha20) and the keys come from the ECDHE exchange.
     */
    private static Suite readSuite(Element e) {
        Element sym = find(e, "SymCipherSuite"), mac = find(e, "MACsuite");
        if (sym == null) throw new IllegalArgumentException("missing <SymCipherSuite>");
        String alg = text(sym, "Algorithm"), mode = text(sym, "Mode"), padding = text(sym, "Padding");
        if (alg == null || mode == null) throw new IllegalArgumentException("<Algorithm> and <Mode> are required");
        Integer keyBits = number(e, "Keysize");
        if (keyBits == null) throw new IllegalArgumentException("missing <Keysize> in <ConfiguredKeys><SymmetricKey>");

        Suite s = new Suite(alg, mode, padding == null ? "NULL" : padding, keyBits,
                mac == null || text(mac, "Algorithm") == null ? "NULL" : text(mac, "Algorithm"));

        Integer ivBits = number(sym, "IVSize");
        if (ivBits != null && ivBits != s.ivLen() * 8)
            throw new IllegalArgumentException("IVSize must be " + s.ivLen() * 8 + " bits for " + s + " (got " + ivBits + ")");
        String iv = text(sym, "IV");
        if (iv != null && !iv.isEmpty() && !iv.equalsIgnoreCase("NULL"))
            System.err.println("[config] warning: the fixed <IV> value is ignored (a fresh random IV is used for every message)");
        Integer macKeyBits = number(e, "MacKeySize");
        if (macKeyBits != null && macKeyBits != s.macLen() * 8)
            throw new IllegalArgumentException("MacKeySize is derived with HKDF and must equal the hash output size ("
                    + s.macLen() * 8 + " bits for " + s.mac + ") or be NULL");
        return s;
    }

    /** First descendant element with this name (case-insensitive), or null. */
    private static Element find(Element e, String tag) {
        NodeList l = e.getElementsByTagName("*");
        for (int i = 0; i < l.getLength(); i++)
            if (((Element) l.item(i)).getTagName().equalsIgnoreCase(tag)) return (Element) l.item(i);
        return null;
    }

    private static String text(Element e, String tag) {
        Element f = e == null ? null : find(e, tag);
        return f == null ? null : f.getTextContent().trim();
    }

    /** Integer content of an element; null if the element is missing, empty or NULL. */
    private static Integer number(Element e, String tag) {
        String t = text(e, tag);
        return t == null || t.isEmpty() || t.equalsIgnoreCase("NULL") ? null : Integer.valueOf(t);
    }
}
