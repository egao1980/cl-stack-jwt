// Nimbus JOSE+JWT verdicts for jwt_vectors.py. Args: vectors.json. Prints {name: verdict}.
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.crypto.MACVerifier;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jose.util.JSONObjectUtils;
import com.nimbusds.jwt.JWT;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.JWTParser;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.jwt.proc.BadJWTException;
import com.nimbusds.jwt.proc.DefaultJWTClaimsVerifier;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;

public class JwtVectors {
  public static void main(String[] args) throws Exception {
    String text = Files.readString(Path.of(args[0]));
    List<Object> vecs = JSONObjectUtils.parse("{\"v\":" + text + "}").get("v") instanceof List<?> l
        ? new ArrayList<>(l) : List.of();
    StringBuilder out = new StringBuilder("{");
    for (Object o : vecs) {
      @SuppressWarnings("unchecked") Map<String, Object> v = (Map<String, Object>) o;
      if (out.length() > 1) out.append(',');
      out.append('"').append(v.get("name")).append("\":\"").append(verdict(v)).append('"');
    }
    System.out.println(out.append('}'));
  }

  static String verdict(Map<String, Object> v) {
    try {
      JWT parsed = JWTParser.parse((String) v.get("token"));
      if (!(parsed instanceof SignedJWT jwt)) return "algorithm";
      if (!JWSAlgorithm.HS256.equals(jwt.getHeader().getAlgorithm())) return "algorithm";
      byte[] key = ((String) v.get("key")).getBytes(StandardCharsets.UTF_8);
      if (!jwt.verify(new MACVerifier(key))) return "signature";
      JWTClaimsSet claims = jwt.getJWTClaimsSet();
      String aud = (String) v.get("audience");
      String iss = (String) v.get("issuer");
      Set<String> required = new HashSet<>();
      if (aud != null) required.add("aud");
      if (iss != null) required.add("iss");
      JWTClaimsSet exact = iss == null ? null : new JWTClaimsSet.Builder().issuer(iss).build();
      long now = ((Number) v.get("now")).longValue();
      DefaultJWTClaimsVerifier<SecurityContext> ver =
          new DefaultJWTClaimsVerifier<>(aud, exact, required) {
            @Override protected Date currentTime() { return new Date(now * 1000L); }
          };
      ver.setMaxClockSkew(((Number) v.get("leeway")).intValue());
      ver.verify(claims, null);
      return "ok";
    } catch (BadJWTException e) {
      String m = e.getMessage();
      if (m.contains("Expired")) return "expired";
      if (m.contains("before use")) return "not-yet-valid";
      if (m.contains("aud")) return "audience";
      if (m.contains("iss")) return "issuer";
      return "claims:" + m;
    } catch (Exception e) {
      return "malformed";
    }
  }
}
