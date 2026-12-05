import java.io.*;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;

/** Answer of the MGMT API, AS -> Admin (MGMT_RESULT), signed by the AS (label "3S-MGMT-RESULT-v1"). */
public class MgmtResult {
  static final String LABEL = "3S-MGMT-RESULT-v1";

  public byte[] nonce = new byte[0];
  public boolean ok;
  public String message = "";
  public byte[] signature = new byte[0];

  byte[] signedPart() throws IOException {
    ByteArrayOutputStream b = new ByteArrayOutputStream();
    DataOutputStream o = new DataOutputStream(b);
    o.writeUTF(LABEL);
    Utils.writeBytes(o, nonce);
    o.writeBoolean(ok);
    o.writeUTF(message);
    return b.toByteArray();
  }

  public void sign(PrivateKey asSignKey) throws Exception {
    Signature s = Signature.getInstance("SHA256withECDSA");
    s.initSign(asSignKey);
    s.update(signedPart());
    signature = s.sign();
  }

  public boolean verify(PublicKey asSignPublicKey) throws Exception {
    Signature s = Signature.getInstance("SHA256withECDSA");
    s.initVerify(asSignPublicKey);
    s.update(signedPart());
    return s.verify(signature);
  }

  public Msg toMsg() throws IOException {
    ByteArrayOutputStream b = new ByteArrayOutputStream();
    b.write(signedPart());
    Utils.writeBytes(new DataOutputStream(b), signature);
    return new Msg(Msg.MGMT_RESULT, b.toByteArray());
  }

  public static MgmtResult parse(Msg m) throws IOException {
    if (m.type != Msg.MGMT_RESULT)
      throw new IOException("expected MGMT_RESULT");
    DataInputStream d = new DataInputStream(new ByteArrayInputStream(m.payload));
    MgmtResult r = new MgmtResult();
    if (!d.readUTF().equals(LABEL))
      throw new IOException("not a management result");
    r.nonce = Utils.readBytes(d, 64);
    r.ok = d.readBoolean();
    r.message = d.readUTF();
    r.signature = Utils.readBytes(d, 256);
    return r;
  }
}