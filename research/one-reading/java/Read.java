// Reads each token with jjwt (Jackson) or nimbus-jose-jwt (DefaultJWTProcessor), HS256.
// Prints each claim as '<Java class> <toString>'.
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.source.ImmutableSecret;
import com.nimbusds.jose.proc.JWSVerificationKeySelector;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jwt.proc.DefaultJWTProcessor;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class Read {
    static final byte[] KEY = "provenjwt semantic pilot key 001".getBytes(StandardCharsets.US_ASCII);

    static String esc(String s) {
        StringBuilder b = new StringBuilder("\"");
        for (char c : s.toCharArray()) {
            if (c == '"' || c == '\\') b.append('\\').append(c);
            else if (c < 0x20 || c >= 0x7f) b.append(String.format("\\u%04x", (int) c));
            else b.append(c);
        }
        return b.append('"').toString();
    }

    static String show(Object v) {
        if (v instanceof String s) return "String " + esc(s);
        if (v instanceof java.util.Date d) return "Date " + d.getTime() + "ms";
        return v.getClass().getSimpleName() + " " + v;
    }

    public static void main(String[] args) throws Exception {
        String lib = args[0];
        DefaultJWTProcessor<SecurityContext> nimbus = new DefaultJWTProcessor<>();
        nimbus.setJWSKeySelector(new JWSVerificationKeySelector<>(JWSAlgorithm.HS256, new ImmutableSecret<>(KEY)));
        var jjwt = Jwts.parser().verifyWith(Keys.hmacShaKeyFor(KEY)).build();
        // tokens.json is a flat object of ASCII strings: a regex is enough here.
        String text = Files.readString(Path.of("/s/tokens.json"));
        Matcher m = Pattern.compile("\"([^\"]+)\":\\s*\"([^\"]+)\"").matcher(text);
        StringBuilder out = new StringBuilder("{");
        while (m.find()) {
            String name = m.group(1), t = m.group(2);
            String r;
            try {
                Map<String, Object> c = lib.equals("jjwt")
                        ? jjwt.parseSignedClaims(t).getPayload()
                        : nimbus.process(t, null).getClaims();
                Map<String, String> sel = new LinkedHashMap<>();
                for (String k : new String[] {"role", "uid", "exp"})
                    sel.put(k, c.containsKey(k) ? show(c.get(k)) : "-");
                StringBuilder o = new StringBuilder("{");
                for (var e : sel.entrySet())
                    o.append(o.length() > 1 ? "," : "").append(esc(e.getKey())).append(':').append(esc(e.getValue()));
                r = o.append('}').toString();
            } catch (Exception e) {
                String msg = String.valueOf(e.getMessage());
                r = esc("reject: " + e.getClass().getSimpleName() + " " + msg.substring(0, Math.min(120, msg.length())));
            }
            out.append(out.length() > 1 ? "," : "").append(esc(name)).append(':').append(r);
        }
        System.out.println(out.append('}'));
    }
}
