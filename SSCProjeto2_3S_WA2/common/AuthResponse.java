import java.io.*;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;

/**
 * Answer AS -> Proxy.
 * AUTH_RESP: UTF(token) | len+AS certChain -- the token is a JWT signed by the
 * AS and carries SHA256(nonce): no extra signature needed
 * AUTH_ERR : UTF("3S-AUTH-ERR-v1") | len+nonce | UTF(message) | len+AS
 * signature over the fields before it | len+AS certChain
 * The Proxy validates the AS chain (our CA, CN = 3S-AS) before using its key.
 * The error is signed and bound to the request's nonce too, so an attacker
 * cannot forge or replay a "failed" answer.
 */
public class AuthResponse {
  static final String ERR_LABEL = "3S-AUTH-ERR-v1";

  public boolean ok;
  public String token = ""; // AUTH_RESP
  public byte[] nonce = new byte[0]; // AUTH_ERR
  public String message = ""; // AUTH_ERR
  public byte[] signature = new byte[0]; // AUTH_ERR

  public byte[] certChain = new byte[0];

  public static AuthResponse success(String token, byte[] asChain) {
    AuthResponse r = new AuthResponse();
    r.ok = true;
    r.token = token;
    r.certChain = asChain;
    return r;
  }

  public static AuthResponse error(byte[] nonce, String message, PrivateKey asSignKey, byte[] asChain)
      throws Exception {
    AuthResponse r = new AuthResponse();
    r.ok = false;
    r.nonce = nonce;
    r.message = message;
    r.certChain = asChain;
    Signature s = Signature.getInstance("SHA256withECDSA");
    s.initSign(asSignKey);
    s.update(r.errorSignedPart());
    r.signature = s.sign();
    return r;
  }

  byte[] errorSignedPart() throws IOException {
    ByteArrayOutputStream b = new ByteArrayOutputStream();
    DataOutputStream o = new DataOutputStream(b);
    o.writeUTF(ERR_LABEL);
    Utils.writeBytes(o, nonce);
    o.writeUTF(message);
    return b.toByteArray();
  }

  public boolean verifyError(PublicKey asSignPublicKey) throws Exception {
    Signature s = Signature.getInstance("SHA256withECDSA");
    s.initVerify(asSignPublicKey);
    s.update(errorSignedPart());
    return s.verify(signature);
  }

  public Msg toMsg() throws IOException {
    ByteArrayOutputStream b = new ByteArrayOutputStream();
    DataOutputStream o = new DataOutputStream(b);
    if (ok) {
      o.writeUTF(token);
      Utils.writeBytes(o, certChain);
      return new Msg(Msg.AUTH_RESP, b.toByteArray());
    }
    o.write(errorSignedPart());
    Utils.writeBytes(o, signature);
    Utils.writeBytes(o, certChain);
    return new Msg(Msg.AUTH_ERR, b.toByteArray());
  }

  public static AuthResponse parse(Msg m) throws IOException {
    DataInputStream d = new DataInputStream(new ByteArrayInputStream(m.payload));
    AuthResponse r = new AuthResponse();
    if (m.type == Msg.AUTH_RESP) {
      r.ok = true;
      r.token = d.readUTF();
      if (r.token.length() > Jwt.MAX_LEN)
        throw new IOException("token too long");
      r.certChain = Utils.readBytes(d, 16384);
    } else if (m.type == Msg.AUTH_ERR) {
      if (!d.readUTF().equals(ERR_LABEL))
        throw new IOException("not an authentication error");
      r.nonce = Utils.readBytes(d, 64);
      r.message = d.readUTF();
      r.signature = Utils.readBytes(d, 256);
      r.certChain = Utils.readBytes(d, 16384);
    } else {
      throw new IOException("expected AUTH_RESP or AUTH_ERR");
    }
    if (d.available() != 0)
      throw new IOException("trailing data in answer");
    return r;
  }
}