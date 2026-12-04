// NexusGate.cs: the shared Nexus sign-in check for every Nexus site that runs on IIS.
// CANONICAL COPY: nexus-ops/gate/NexusGate.cs. The copies in App_Code of nexus-site, warranty-dashboard and
// vixen-frp-label-generator must be identical. Edit this file, then run nexus-ops\scripts\Sync-NexusGate.ps1.
// Language level: C# 5 (ASP.NET compiles App_Code with the .NET Framework 4 compiler), so no $"..." and no ?. operator.
//
// How it works
//   * Sign-in (nexus.dicor.com/signin/) puts a signed cookie "nexus_session" on the browser (Path=/, 8 hours).
//   * Cookie value = base64url(JSON) + "." + hex(HMAC-SHA256(secret, "nexus:" + base64url(JSON))).
//   * This module runs on every request of a protected site (static files too), checks the cookie, and checks that
//     the person has a role for this site: "w" (write) or "r" (read only). Read-only people can only GET, HEAD, OPTIONS.
//   * The secret is read from the machine, never from a repo: env NEXUS_AUTH_SECRET, else the file named by env
//     NEXUS_AUTH_SECRET_FILE, else C:\ProgramData\NexusAccess\auth.secret.
//   * Web.config settings of the protected site: NexusSiteId (required), NexusGate ("off" is the kill switch),
//     NexusPublicPaths (semicolon list of path prefixes that need no sign-in), NexusAdminPaths (admin only),
//     NexusSignInUrl (default https://nexus.dicor.com/signin/), NexusCsrUrl (default https://csr.airxcel.com).
//   * NexusSiteId "home" means any person who has at least one site (or is an admin).
using System;
using System.Collections.Generic;
using System.Configuration;
using System.IO;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Web;
using System.Web.Script.Serialization;

public static class NexusSecret
{
    static string _value;
    static DateTime _at = DateTime.MinValue;
    static readonly object _lock = new object();

    // Returns the shared secret, or "" when it is missing or shorter than 32 characters (then nobody can sign in).
    public static string Get()
    {
        lock (_lock)
        {
            if (_value != null && (DateTime.UtcNow - _at).TotalSeconds < 60) return _value;
            string v = Environment.GetEnvironmentVariable("NEXUS_AUTH_SECRET");
            if (string.IsNullOrEmpty(v))
            {
                string path = Environment.GetEnvironmentVariable("NEXUS_AUTH_SECRET_FILE");
                if (string.IsNullOrEmpty(path)) path = @"C:\ProgramData\NexusAccess\auth.secret";
                try { if (File.Exists(path)) v = File.ReadAllText(path).Trim(); } catch (Exception) { v = null; }
            }
            if (string.IsNullOrEmpty(v) || v.Length < 32) v = "";
            _value = v;
            _at = DateTime.UtcNow;
            return _value;
        }
    }
}

public class NexusSession
{
    public string User = "";       // DOMAIN\sam
    public string Name = "";       // display name
    public string Domain = "";     // domain shown in the sign-in list, for example DICORCORP
    public string Initials = "";   // first and last initial
    public bool Admin;
    public string Method = "";     // windows, form or breakglass
    public long Issued;
    public long Expires;
    public Dictionary<string, string> Sites = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase); // site id -> "w" or "r"; "*" = every site

    public const string CookieName = "nexus_session";
    public const int Hours = 8;

    public string RoleFor(string siteId)
    {
        string r;
        if (!string.IsNullOrEmpty(siteId) && Sites.TryGetValue(siteId, out r)) return r;
        if (Sites.TryGetValue("*", out r)) return r;
        return null;
    }

    public bool HasAnySite() { return Sites.Count > 0; }

    // ---- encoding helpers ----
    public static string B64(byte[] b) { return Convert.ToBase64String(b).TrimEnd('=').Replace('+', '-').Replace('/', '_'); }

    public static byte[] UnB64(string s)
    {
        s = s.Replace('-', '+').Replace('_', '/');
        switch (s.Length % 4) { case 2: s += "=="; break; case 3: s += "="; break; }
        return Convert.FromBase64String(s);
    }

    public static string Mac(string secret, string payload)
    {
        using (HMACSHA256 h = new HMACSHA256(Encoding.UTF8.GetBytes(secret)))
        {
            return BitConverter.ToString(h.ComputeHash(Encoding.UTF8.GetBytes("nexus:" + payload))).Replace("-", "").ToLowerInvariant();
        }
    }

    static bool SameText(string a, string b)
    {
        if (a == null || b == null || a.Length != b.Length) return false;
        int d = 0;
        for (int i = 0; i < a.Length; i++) d |= a[i] ^ b[i];
        return d == 0;
    }

    public static long Now() { return (long)(DateTime.UtcNow - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)).TotalSeconds; }

    // ---- sign ----
    public string ToToken(string secret)
    {
        Dictionary<string, object> d = new Dictionary<string, object>();
        d["u"] = User; d["n"] = Name; d["d"] = Domain; d["i"] = Initials; d["a"] = Admin ? 1 : 0; d["m"] = Method;
        d["iat"] = Issued; d["exp"] = Expires;
        Dictionary<string, object> s = new Dictionary<string, object>();
        foreach (KeyValuePair<string, string> kv in Sites) s[kv.Key] = kv.Value;
        d["s"] = s;
        string payload = B64(Encoding.UTF8.GetBytes(new JavaScriptSerializer().Serialize(d)));
        return payload + "." + Mac(secret, payload);
    }

    public static NexusSession New(string user, string name, string domain, string initials, bool admin, string method)
    {
        NexusSession s = new NexusSession();
        s.User = user; s.Name = name; s.Domain = domain; s.Initials = initials; s.Admin = admin; s.Method = method;
        s.Issued = Now();
        s.Expires = s.Issued + Hours * 3600;
        return s;
    }

    // ---- verify ----
    public static bool TryParse(string token, string secret, out NexusSession session)
    {
        session = null;
        if (string.IsNullOrEmpty(token) || string.IsNullOrEmpty(secret)) return false;
        string[] parts = token.Split('.');
        if (parts.Length != 2) return false;
        if (!SameText(Mac(secret, parts[0]), parts[1])) return false;
        try
        {
            string json = Encoding.UTF8.GetString(UnB64(parts[0]));
            Dictionary<string, object> d = new JavaScriptSerializer().DeserializeObject(json) as Dictionary<string, object>;
            if (d == null) return false;
            NexusSession s = new NexusSession();
            s.Issued = Convert.ToInt64(d["iat"]);
            s.Expires = Convert.ToInt64(d["exp"]);
            long now = Now();
            if (s.Expires <= now) return false;
            if (s.Expires - s.Issued > Hours * 3600 + 120) return false;
            s.User = Convert.ToString(d["u"]);
            s.Name = d.ContainsKey("n") ? Convert.ToString(d["n"]) : "";
            s.Domain = d.ContainsKey("d") ? Convert.ToString(d["d"]) : "";
            s.Initials = d.ContainsKey("i") ? Convert.ToString(d["i"]) : "";
            s.Method = d.ContainsKey("m") ? Convert.ToString(d["m"]) : "";
            s.Admin = d.ContainsKey("a") && Convert.ToInt32(d["a"]) == 1;
            Dictionary<string, object> sites = d.ContainsKey("s") ? d["s"] as Dictionary<string, object> : null;
            if (sites != null)
                foreach (KeyValuePair<string, object> kv in sites)
                {
                    string r = Convert.ToString(kv.Value);
                    if (r == "w" || r == "r") s.Sites[kv.Key] = r;
                }
            if (string.IsNullOrEmpty(s.User)) return false;
            session = s;
            return true;
        }
        catch (Exception) { return false; }
    }

    public static NexusSession FromRequest(HttpRequest req)
    {
        HttpCookie c = req.Cookies[CookieName];
        NexusSession s;
        if (c != null && TryParse(c.Value, NexusSecret.Get(), out s)) return s;
        return null;
    }

    // ---- cookie ----
    public static void SetCookie(HttpResponse res, HttpRequest req, string token)
    {
        res.AppendHeader("Set-Cookie", CookieName + "=" + token + "; Path=/; HttpOnly; SameSite=Lax; Max-Age=" + (Hours * 3600) + (req.IsSecureConnection ? "; Secure" : ""));
    }

    public static void ClearCookie(HttpResponse res, HttpRequest req)
    {
        res.AppendHeader("Set-Cookie", CookieName + "=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0" + (req.IsSecureConnection ? "; Secure" : ""));
    }

    // Only same-site paths are allowed as a return address (stops open redirects).
    public static string SafeReturn(string r)
    {
        if (string.IsNullOrEmpty(r)) return "/";
        if (!r.StartsWith("/") || r.StartsWith("//") || r.StartsWith("/\\") || r.IndexOf('\r') >= 0 || r.IndexOf('\n') >= 0) return "/";
        return r;
    }
}

public class NexusGate : IHttpModule
{
    public void Init(HttpApplication app) { app.AuthenticateRequest += OnAuthenticate; }
    public void Dispose() { }

    static string Setting(string key) { return ConfigurationManager.AppSettings[key]; }

    static bool MatchAny(string path, string list)
    {
        if (string.IsNullOrEmpty(list)) return false;
        foreach (string p in list.Split(new char[] { ';' }, StringSplitOptions.RemoveEmptyEntries))
        {
            string t = p.Trim();
            if (t.Length > 0 && path.StartsWith(t, StringComparison.OrdinalIgnoreCase)) return true;
        }
        return false;
    }

    static bool WantsJson(HttpContext ctx)
    {
        string path = ctx.Request.Url.AbsolutePath;
        if (path.EndsWith(".ashx", StringComparison.OrdinalIgnoreCase) || path.EndsWith(".json", StringComparison.OrdinalIgnoreCase)) return true;
        string accept = ctx.Request.Headers["Accept"];
        if (accept != null && accept.IndexOf("application/json", StringComparison.OrdinalIgnoreCase) >= 0 && accept.IndexOf("text/html", StringComparison.OrdinalIgnoreCase) < 0) return true;
        return !string.IsNullOrEmpty(ctx.Request.Headers["X-Requested-With"]) || ctx.Request.HttpMethod != "GET" && ctx.Request.HttpMethod != "HEAD";
    }

    static void Finish(HttpContext ctx) { ctx.ApplicationInstance.CompleteRequest(); }

    static void Json(HttpContext ctx, int code, string message, string extra)
    {
        ctx.Response.Clear();
        ctx.Response.StatusCode = code;
        ctx.Response.ContentType = "application/json";
        ctx.Response.Cache.SetCacheability(HttpCacheability.NoCache);
        ctx.Response.Write("{\"error\":\"" + message.Replace("\"", "'") + "\"" + (extra ?? "") + "}");
        Finish(ctx);
    }

    static void NeedSignIn(HttpContext ctx)
    {
        string signin = Setting("NexusSignInUrl");
        if (string.IsNullOrEmpty(signin)) signin = "https://nexus.dicor.com/signin/";
        string url = signin + (signin.IndexOf('?') >= 0 ? "&" : "?") + "return=" + HttpUtility.UrlEncode(ctx.Request.Url.PathAndQuery);
        if (WantsJson(ctx)) { Json(ctx, 401, "Not signed in.", ",\"signin\":\"" + url.Replace("\"", "") + "\""); return; }
        ctx.Response.Cache.SetCacheability(HttpCacheability.NoCache);
        ctx.Response.Redirect(url, false);
        Finish(ctx);
    }

    static string CsrUrl()
    {
        string u = Setting("NexusCsrUrl");
        return string.IsNullOrEmpty(u) ? "https://csr.airxcel.com" : u;
    }

    static void Denied(HttpContext ctx, NexusSession s, string why)
    {
        if (WantsJson(ctx)) { Json(ctx, 403, why, ""); return; }
        string csr = HttpUtility.HtmlAttributeEncode(CsrUrl());
        ctx.Response.Clear();
        ctx.Response.StatusCode = 403;
        ctx.Response.ContentType = "text/html";
        ctx.Response.Cache.SetCacheability(HttpCacheability.NoCache);
        ctx.Response.Write("<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width, initial-scale=1'><title>No access</title>" +
            "<link rel='icon' type='image/svg+xml' href='/favicon.svg'></head>" +
            "<body style='font:15px/1.5 Arial,Segoe UI,sans-serif;max-width:560px;margin:48px auto;padding:0 16px;color:#44546A'>" +
            "<h1 style='font-size:22px'>You do not have access to this page</h1>" +
            "<p>" + HttpUtility.HtmlEncode(why) + "</p>" +
            "<p>Signed in as <b>" + HttpUtility.HtmlEncode(s.Name.Length > 0 ? s.Name : s.User) + "</b>. To ask for access, <a style='color:#2F5597' href='" + csr + "'>submit a CSR at " + HttpUtility.HtmlEncode(CsrUrl()) + "</a>.</p>" +
            "<p><a style='color:#2F5597' href='/'>Back to Nexus</a></p></body></html>");
        Finish(ctx);
    }

    void OnAuthenticate(object sender, EventArgs e)
    {
        HttpContext ctx = ((HttpApplication)sender).Context;
        if (string.Equals(Setting("NexusGate"), "off", StringComparison.OrdinalIgnoreCase)) return;   // kill switch
        string path = ctx.Request.Url.AbsolutePath;
        if (MatchAny(path, Setting("NexusPublicPaths"))) return;

        NexusSession s = NexusSession.FromRequest(ctx.Request);
        if (s == null) { NeedSignIn(ctx); return; }

        string siteId = Setting("NexusSiteId") ?? "";
        string role;
        if (MatchAny(path, Setting("NexusAdminPaths")))
        {
            role = s.Admin ? "w" : null;
            if (role == null) { Denied(ctx, s, "This area is for Nexus administrators."); return; }
        }
        else if (siteId.Equals("home", StringComparison.OrdinalIgnoreCase))
        {
            role = (s.Admin || s.HasAnySite()) ? "w" : null;
            if (role == null) { Denied(ctx, s, "Your account is not in any Nexus group."); return; }
        }
        else
        {
            role = s.RoleFor(siteId);
            if (role == null) { Denied(ctx, s, "Your account is not in a group that opens this tool."); return; }
        }

        string m = ctx.Request.HttpMethod;
        if (role == "r" && m != "GET" && m != "HEAD" && m != "OPTIONS")
        {
            Json(ctx, 403, "Your account has view-only access, so changes are not allowed.", "");
            return;
        }

        GenericIdentity id = new GenericIdentity(s.User, "NexusSession");
        ctx.User = new GenericPrincipal(id, new string[] { "nexus:" + role, s.Admin ? "nexus:admin" : "nexus:user" });
        ctx.Items["NexusSession"] = s;
        ctx.Items["NexusRole"] = role;
    }
}
