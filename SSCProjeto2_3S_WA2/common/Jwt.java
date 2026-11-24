import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.text.ParseException;

/**
 * JWT signed with ES256 (ECDSA P-256 + SHA-256), using the Nimbus JOSE+JWT
 * library.
 * The library handles the format (Base64url, JSON, R||S signature encoding);
 * the SECURITY RULES are ours:
 * only ES256 is ever accepted, and the claims (iss, aud, nbf/exp, nonce, cnf)
 * are checked by the caller.
 * A JWT is signed, NOT encrypted: anyone can read the claims, so they never
 * carry secrets.
 */
public class Jwt {
  public static final int MAX_LEN = 8192;

  public static String create(JWTClaimsSet claims, PrivateKey key) throws Exception {
    JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.ES256).type(JOSEObjectType.JWT).build();
    SignedJWT jwt = new SignedJWT(header, claims);
    jwt.sign(new ECDSASigner((ECPrivateKey) key));
    return jwt.serialize();
  }

  /**
   * Checks format, algorithm and signature; returns the claims. Does NOT check
   * iss/aud/exp/nonce (the caller does).
   */
  public static JWTClaimsSet verify(String token, PublicKey key) throws Exception {
    if (token == null || token.length() > MAX_LEN)
      throw new SecurityException("malformed token");
    try {
      SignedJWT jwt = SignedJWT.parse(token);
      if (!JWSAlgorithm.ES256.equals(jwt.getHeader().getAlgorithm()))
        throw new SecurityException("unsupported token algorithm");
      if (!jwt.verify(new ECDSAVerifier((ECPublicKey) key)))
        throw new SecurityException("bad token signature");
      return jwt.getJWTClaimsSet();
    } catch (ParseException e) {
      throw new SecurityException("malformed token");
    }
  }
}