import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;

/**
 * One protocol message:  Header (always plaintext) || Payload
 * Header = version(2) | release(2) | type(1) | payload size(4)      (handshake version 1:1)
 */
public class Msg {
    public static final int HELLO = 1, ACCEPT = 2, REQUEST = 3, DATA = 4, END = 5, ALERT = 255;
    static final int MAX_PAYLOAD = 4 * 1024 * 1024;

    public int type;
    public byte[] payload;

    public Msg(int type, byte[] payload) {
        this.type = type;
        this.payload = payload;
    }

    /** header || payload, exactly as sent on the wire (also used for the transcript hash) */
    public byte[] bytes() throws IOException {
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        DataOutputStream d = new DataOutputStream(b);
        d.writeShort(1);
        d.writeShort(1);
        d.writeByte(type);
        d.writeInt(payload.length);
        d.write(payload);
        return b.toByteArray();
    }

    public void send(OutputStream out) throws IOException {
        out.write(bytes());
        out.flush();
    }

    public static Msg receive(InputStream in) throws IOException {
        DataInputStream d = new DataInputStream(in);
        int version = d.readShort(), release = d.readShort();
        int type = d.readUnsignedByte();
        int len = d.readInt();
        if (version != 1 || release != 1) throw new IOException("unsupported handshake version " + version + ":" + release);
        if (type < 1 || (type > 5 && type != ALERT)) throw new IOException("unknown message type " + type);
        if (len < 0 || len > MAX_PAYLOAD) throw new IOException("invalid payload size " + len);
        byte[] payload = new byte[len];
        d.readFully(payload);
        if (type == ALERT) throw new IOException("alert from peer: " + new String(payload));
        return new Msg(type, payload);
    }

    /** Associated data authenticated together with an encrypted payload: version | release | type | sequence number */
    public static byte[] aad(int type, long seq) {
        return ByteBuffer.allocate(13).putShort((short) 1).putShort((short) 1).put((byte) type).putLong(seq).array();
    }

    public static void sendAlert(OutputStream out, String text) {
        try {
            new Msg(ALERT, text.getBytes()).send(out);
        } catch (IOException e) { /* peer already gone */ }
    }
}
