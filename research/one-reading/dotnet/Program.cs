// Reads each token with Microsoft.IdentityModel.JsonWebTokens: HS256, lifetime checked, no aud/iss.
// Prints each claim as '<.NET type> <value>'.
using System.Globalization;
using System.Text;
using System.Text.Json;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

static string Esc(string s)
{
    var b = new StringBuilder("\"");
    foreach (var c in s)
        b.Append(c == '"' || c == '\\' ? "\\" + c : c < 0x20 || c >= 0x7f ? $"\\u{(int)c:x4}" : c.ToString());
    return b.Append('"').ToString();
}
static string Show(object v) => v is string s ? "String " + Esc(s)
    : v.GetType().Name + " " + Convert.ToString(v, CultureInfo.InvariantCulture);

var p = new TokenValidationParameters
{
    IssuerSigningKey = new SymmetricSecurityKey(Encoding.ASCII.GetBytes("provenjwt semantic pilot key 001")),
    ValidAlgorithms = new[] { "HS256" },
    ValidateIssuer = false,
    ValidateAudience = false,
    ValidateLifetime = true,
};
var h = new JsonWebTokenHandler();
var res = new Dictionary<string, object>();
var tokens = JsonSerializer.Deserialize<Dictionary<string, string>>(File.ReadAllText("/s/tokens.json"))!;
foreach (var (name, t) in tokens)
{
    var r = await h.ValidateTokenAsync(t, p);
    if (!r.IsValid) { var m = r.Exception?.Message ?? ""; res[name] = "reject: " + r.Exception?.GetType().Name + " " + m[..Math.Min(160, m.Length)]; continue; }
    res[name] = new[] { "role", "uid", "exp" }.ToDictionary(k => k, k => r.Claims.TryGetValue(k, out var v) ? Show(v) : "-");
}
Console.WriteLine(JsonSerializer.Serialize(res));
