import java.io.*;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.*;
import java.security.cert.*;
import java.security.cert.Certificate;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;

import javax.naming.ldap.LdapName;
import javax.naming.ldap.Rdn;

/**
 * X.509 helpers: PKCS#12 keystores, certificate chains on the wire, chain
 * validation against our CA.
 */
public class Pki {

  public static X509Certificate readCert(String file) throws Exception {
    try (InputStream in = Files.newInputStream(Path.of(file))) {
      return (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(in);
    }
  }

  public static KeyStore keystore(String p12, char[] password) throws Exception {
    KeyStore ks = KeyStore.getInstance("PKCS12");
    try (InputStream in = Files.newInputStream(Path.of(p12))) {
      ks.load(in, password);
    }
    return ks;
  }

  public static PrivateKey privateKey(KeyStore ks, String alias, char[] password) throws Exception {
    if (!(ks.getKey(alias, password) instanceof PrivateKey k))
      throw new KeyStoreException("no private key '" + alias + "' in the keystore");
    return k;
  }

  /**
   * The entity's chain stored in the keystore (its certificate first, then the
   * CA's).
   */
  public static List<X509Certificate> chain(KeyStore ks, String alias) throws Exception {
    Certificate[] c = ks.getCertificateChain(alias);
    if (c == null)
      throw new KeyStoreException("no certificate chain for '" + alias + "'");
    List<X509Certificate> l = new ArrayList<>();
    for (Certificate x : c)
      l.add((X509Certificate) x);
    return l;
  }

  public static byte[] encode(List<X509Certificate> chain) throws Exception {
    ByteArrayOutputStream b = new ByteArrayOutputStream();
    DataOutputStream o = new DataOutputStream(b);
    o.writeByte(chain.size());
    for (X509Certificate c : chain)
      Utils.writeBytes(o, c.getEncoded());
    return b.toByteArray();
  }

  public static List<X509Certificate> decode(byte[] bytes) throws Exception {
    DataInputStream d = new DataInputStream(new ByteArrayInputStream(bytes));
    int n = d.readUnsignedByte();
    if (n < 1 || n > 4)
      throw new IOException("bad certificate chain length " + n);
    CertificateFactory cf = CertificateFactory.getInstance("X.509");
    List<X509Certificate> l = new ArrayList<>();
    for (int i = 0; i < n; i++)
      l.add((X509Certificate) cf.generateCertificate(new ByteArrayInputStream(Utils.readBytes(d, 4096))));
    if (d.available() != 0)
      throw new IOException("trailing data after certificate chain");
    return l;
  }

  /**
   * Validates the chain up to OUR CA (signatures, validity dates, CA constraints)
   * and checks that the
   * certificate is for the expected name. Returns the certified public key.
   */
  public static PublicKey validate(List<X509Certificate> chain, X509Certificate ca, String expectedCN)
      throws Exception {
    List<X509Certificate> path = new ArrayList<>(chain);
    path.removeIf(c -> c.equals(ca)); // the trust anchor itself is not part of the path
    if (path.isEmpty())
      throw new CertificateException("empty certificate chain");
    CertPath cp = CertificateFactory.getInstance("X.509").generateCertPath(path);
    PKIXParameters p = new PKIXParameters(Set.of(new TrustAnchor(ca, null)));
    p.setRevocationEnabled(false); // no CRL / OCSP in this prototype
    CertPathValidator.getInstance("PKIX").validate(cp, p);
    String cn = commonName(path.get(0));
    if (!expectedCN.equals(cn)) // ANY certificate of our CA would pass the checks above
      throw new CertificateException("certificate is for '" + cn + "', expected '" + expectedCN + "'");
    return path.get(0).getPublicKey();
  }

  public static String commonName(X509Certificate c) throws Exception {
    for (Rdn r : new LdapName(c.getSubjectX500Principal().getName()).getRdns())
      if (r.getType().equalsIgnoreCase("CN"))
        return r.getValue().toString();
    return null;
  }
}