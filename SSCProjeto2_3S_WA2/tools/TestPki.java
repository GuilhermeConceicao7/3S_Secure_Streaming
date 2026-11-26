import java.security.KeyStore;
import java.security.cert.X509Certificate;
import java.util.List;

public class TestPki {
  public static void main(String[] a) throws Exception {
    char[] pw = "changeit".toCharArray();
    X509Certificate ca = Pki.readCert("pki/ca.crt");

    List<X509Certificate> as = Pki.chain(Pki.keystore("pki/as.p12", pw), "as");
    System.out.println("AS chain: " + as.size() + " certs, CN=" + Pki.commonName(as.get(0)));
    List<X509Certificate> wire = Pki.decode(Pki.encode(as)); // as it would travel in a message
    System.out.println("valid AS cert, key " + Pki.validate(wire, ca, "3S-AS").getAlgorithm());

    test("AS cert presented as the Stream Server", () -> Pki.validate(as, ca, "3S-StreamServer"));
    List<X509Certificate> alice = Pki.chain(Pki.keystore("pki/alice.p12", pw), "alice");
    test("alice's cert presented as the AS", () -> Pki.validate(alice, ca, "3S-AS"));
    KeyStore rogue = Pki.keystore("pki/rogue-as.p12", pw);
    test("self-signed '3S-AS' not issued by our CA", () -> Pki.validate(Pki.chain(rogue, "rogue"), ca, "3S-AS"));
  }

  interface Check {
    Object run() throws Exception;
  }

  static void test(String name, Check c) {
    try {
      c.run();
      System.out.println("FAIL: " + name + " accepted");
    } catch (Exception e) {
      System.out.println(name + " rejected: " + e.getMessage());
    }
  }
}