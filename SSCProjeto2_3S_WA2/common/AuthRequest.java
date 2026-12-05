import java.io.*;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;

/**
 * Claiming Credential, Proxy -> AS (message type AUTH_REQ).
 * signed part = UTF("3S-AUTH-v1") | UTF(email) | UTF(username) | UTF(attrs) |
 * UTF(proxyId) | UTF(audience)
 * | len+nonce(32) | long notBefore | long notAfter | len+ECIES(AS enc key,
 * password, aad = nonce)
 * payload = signed part | len+userPublicKey | len+certChain (X.509, CN = email)
 * | len+ECDSA signature of the user over the signed part
 * The user's public key and certificate are NOT signed (assignment, 2.1.2.1):
 * the AS verifies the signature with the key stored in its registry, checks
 * that the key sent here is the same one, and validates the certificate
 * against its CA.
 */
public class AuthRequest {
  static final String LABEL = "3S-AUTH-v1";

  public String email = "", username = "", attrs = "";
  public String proxyId = ""; // which Proxy instance asks (goes into the token)
  public String audience = "";
  public byte[] nonce = new byte[0];
  public long notBefore, notAfter;
  public byte[] encPassword = new byte[0];
  public byte[] publicKey = new byte[0];
  public byte[] signature = new byte[0];

  public byte[] certChain = new byte[0];

  byte[] signedPart() throws IOException {
    ByteArrayOutputStream b = new ByteArrayOutputStream();
    DataOutputStream o = new DataOutputStream(b);
    o.writeUTF(LABEL);
    o.writeUTF(email);
    o.writeUTF(username);
    o.writeUTF(attrs);
    o.writeUTF(proxyId);
    o.writeUTF(audience);
    Utils.writeBytes(o, nonce);
    o.writeLong(notBefore);
    o.writeLong(notAfter);
    Utils.writeBytes(o, encPassword);
    return b.toByteArray();
  }

  public void sign(PrivateKey userKey) throws Exception {
    Signature s = Signature.getInstance("SHA256withECDSA");
    s.initSign(userKey);
    s.update(signedPart());
    signature = s.sign();
  }

  public boolean verify(PublicKey registeredKey) throws Exception {
    Signature s = Signature.getInstance("SHA256withECDSA");
    s.initVerify(registeredKey);
    s.update(signedPart());
    return s.verify(signature);
  }

  public Msg toMsg() throws IOException {
    ByteArrayOutputStream b = new ByteArrayOutputStream();
    DataOutputStream o = new DataOutputStream(b);
    o.write(signedPart());
    Utils.writeBytes(o, publicKey);
    Utils.writeBytes(o, certChain);
    Utils.writeBytes(o, signature);
    return new Msg(Msg.AUTH_REQ, b.toByteArray());
  }

  public static AuthRequest parse(Msg m) throws IOException {
    if (m.type != Msg.AUTH_REQ)
      throw new IOException("expected AUTH_REQ");
    DataInputStream d = new DataInputStream(new ByteArrayInputStream(m.payload));
    AuthRequest r = new AuthRequest();
    if (!d.readUTF().equals(LABEL))
      throw new IOException("not an authentication request");
    r.email = d.readUTF();
    r.username = d.readUTF();
    r.attrs = d.readUTF();
    r.proxyId = d.readUTF();
    r.audience = d.readUTF();
    r.nonce = Utils.readBytes(d, 64);
    r.notBefore = d.readLong();
    r.notAfter = d.readLong();
    r.encPassword = Utils.readBytes(d, 1024);
    r.publicKey = Utils.readBytes(d, 1024);
    r.certChain = Utils.readBytes(d, 16384);
    r.signature = Utils.readBytes(d, 256);
    if (d.available() != 0)
      throw new IOException("trailing data in AUTH_REQ");
    return r;
  }
}