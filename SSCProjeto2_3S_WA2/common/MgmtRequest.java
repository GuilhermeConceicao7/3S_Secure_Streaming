import java.io.*;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;

/**
 * Request of the MGMT API, Admin -> AS (MGMT_REGISTER / MGMT_MODIFY / MGMT_DELETE).
 * Signed by the admin (label "3S-MGMT-v1") with a timestamp and a nonce (anti-replay).
 */
public class MgmtRequest {
  static final String LABEL = "3S-MGMT-v1";

  public int type; // Msg.MGMT_REGISTER / MGMT_MODIFY / MGMT_DELETE
  public long timestamp;
  public byte[] nonce = new byte[0];
  public String email = "", username = "", attrs = "", status = ""; // status = ACTIVE / BLOCKED
  public int maxFails;
  public byte[] publicKey = new byte[0]; // user's ECDSA public key (X.509)
  public byte[] encPassword = new byte[0]; // ECIES(AS enc public key, password, aad = nonce)
  public byte[] signature = new byte[0];

  byte[] signedPart() throws IOException {
    ByteArrayOutputStream b = new ByteArrayOutputStream();
    DataOutputStream o = new DataOutputStream(b);
    o.writeUTF(LABEL);
    o.writeByte(type);
    o.writeLong(timestamp);
    Utils.writeBytes(o, nonce);
    o.writeUTF(email);
    o.writeUTF(username);
    o.writeUTF(attrs);
    o.writeInt(maxFails);
    o.writeUTF(status);
    Utils.writeBytes(o, publicKey);
    Utils.writeBytes(o, encPassword);
    return b.toByteArray();
  }

  public void sign(PrivateKey adminKey) throws Exception {
    Signature s = Signature.getInstance("SHA256withECDSA");
    s.initSign(adminKey);
    s.update(signedPart());
    signature = s.sign();
  }

  public boolean verify(PublicKey adminKey) throws Exception {
    Signature s = Signature.getInstance("SHA256withECDSA");
    s.initVerify(adminKey);
    s.update(signedPart());
    return s.verify(signature);
  }

  public Msg toMsg() throws IOException {
    ByteArrayOutputStream b = new ByteArrayOutputStream();
    b.write(signedPart());
    Utils.writeBytes(new DataOutputStream(b), signature);
    return new Msg(type, b.toByteArray());
  }

  public static MgmtRequest parse(Msg m) throws IOException {
    DataInputStream d = new DataInputStream(new ByteArrayInputStream(m.payload));
    MgmtRequest r = new MgmtRequest();
    if (!d.readUTF().equals(LABEL))
      throw new IOException("not a management request");
    r.type = d.readUnsignedByte();
    if (r.type != m.type)
      throw new IOException("message type does not match the signed type");
    r.timestamp = d.readLong();
    r.nonce = Utils.readBytes(d, 64);
    r.email = d.readUTF();
    r.username = d.readUTF();
    r.attrs = d.readUTF();
    r.maxFails = d.readInt();
    r.status = d.readUTF();
    r.publicKey = Utils.readBytes(d, 1024);
    r.encPassword = Utils.readBytes(d, 1024);
    r.signature = Utils.readBytes(d, 256);
    return r;
  }
}