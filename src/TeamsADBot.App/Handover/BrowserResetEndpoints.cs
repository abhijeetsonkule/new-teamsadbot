using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using TeamsADBot.Core.Handover;

namespace TeamsADBot.App.Handover;

// Candidate same-process endpoints; release host does not register these.
// Explicit browser cookie scheme only. OIDC registration and protected key ring
// are separate prerequisites. No caller-controlled forwarded origin.
internal static class BrowserResetEndpoints
{
    internal const string CookieScheme="EngineerBrowser";
    internal const string OidcScheme="EngineerEntra";
    internal const string FormToken="__RequestVerificationToken";

    internal static void MapBrowserReset(this IEndpointRouteBuilder routes,Uri approvedOrigin,Func<bool>? currentApproval=null)
    {
        if(!approvedOrigin.IsAbsoluteUri||approvedOrigin.Scheme!="https"||approvedOrigin.UserInfo.Length!=0||
            approvedOrigin.AbsolutePath!="/"||approvedOrigin.Query.Length!=0||approvedOrigin.Fragment.Length!=0)
            throw new ArgumentException("RESET_ORIGIN_INVALID");
        routes.MapGet("/reset/{operationId}",(HttpContext c,string operationId,BrowserResetCoordinator coordinator,IAntiforgery csrf)=>
            Get(c,operationId,coordinator,csrf,approvedOrigin,currentApproval));
        routes.MapPost("/reset/{operationId}",(HttpContext c,string operationId,BrowserResetCoordinator coordinator,IAntiforgery csrf)=>
            Post(c,operationId,coordinator,csrf,approvedOrigin,currentApproval));
    }
    private static bool Boundary(HttpContext c,string id,Uri origin)=>
        c.Request.IsHttps&&string.Equals(c.Request.Host.Value,origin.Authority,StringComparison.OrdinalIgnoreCase)&&
        c.Request.QueryString.HasValue==false&&id.Length==32&&id.All(Uri.IsHexDigit);
    private static string Nonce()=>Convert.ToBase64String(RandomNumberGenerator.GetBytes(24));
    private static void Headers(HttpContext c,string nonce)
    {
        c.Response.Headers.CacheControl="no-store, max-age=0";
        c.Response.Headers.Pragma="no-cache";
        c.Response.Headers["Referrer-Policy"]="no-referrer";
        c.Response.Headers["X-Content-Type-Options"]="nosniff";
        c.Response.Headers["X-Frame-Options"]="DENY";
        c.Response.Headers["Content-Security-Policy"]="default-src 'none'; script-src 'nonce-"+nonce+"'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";
        c.Response.ContentType="text/html; charset=utf-8";
    }
    private static async Task<BrowserIdentity?> Identity(HttpContext c)
    {
        var a=await c.AuthenticateAsync(CookieScheme);
        if(!a.Succeeded||a.Principal?.Identity?.IsAuthenticated!=true||a.Properties?.ExpiresUtc is not DateTimeOffset expires||
            expires<=DateTimeOffset.UtcNow)return null;
        var tid=a.Principal.FindAll("tid").Select(x=>x.Value).ToArray();
        var oid=a.Principal.FindAll("oid").Select(x=>x.Value).ToArray();
        if(tid.Length!=1||oid.Length!=1||!Guid.TryParse(tid[0],out var tenant)||!Guid.TryParse(oid[0],out var actor)||
            tenant==Guid.Empty||actor==Guid.Empty)return null;
        // Antiforgery binds tokens to HttpContext.User. The default channel
        // bearer principal must never be the identity used for browser CSRF.
        c.User=new System.Security.Claims.ClaimsPrincipal(new System.Security.Claims.ClaimsIdentity(
            [new System.Security.Claims.Claim("tid",tenant.ToString("D")),
             new System.Security.Claims.Claim("oid",actor.ToString("D")),
             new System.Security.Claims.Claim(System.Security.Claims.ClaimTypes.NameIdentifier,tenant.ToString("D")+":"+actor.ToString("D"))],CookieScheme));
        return new(true,tenant,actor,expires);
    }
    private static async Task Deny(HttpContext c,int status=403)
    {
        c.Response.StatusCode=status;
        await c.Response.WriteAsync("<!doctype html><html lang=\"en\"><title>Reset unavailable</title><p>Reset unavailable. Contact support if needed.</p></html>",c.RequestAborted);
    }
    private static string E(string s)=>HtmlEncoder.Default.Encode(s);
    private static async Task Get(HttpContext c,string operationId,BrowserResetCoordinator coordinator,IAntiforgery csrf,Uri origin,Func<bool>? currentApproval)
    {
        string nonce=Nonce();Headers(c,nonce);
        if(!EntraBrowserRegistration.ApprovalCurrent(currentApproval)||!Boundary(c,operationId,origin)){await Deny(c);return;}
        var identity=await Identity(c);
        if(identity is null)
        {
            if(!EntraBrowserRegistration.ApprovalCurrent(currentApproval)){await Deny(c);return;}
            await c.ChallengeAsync(OidcScheme,new AuthenticationProperties{RedirectUri="/reset/"+operationId});
            return;
        }
        var preview=coordinator.Preview(operationId,identity);
        if(preview is null||!EntraBrowserRegistration.ApprovalCurrent(currentApproval)){await Deny(c);return;}
        var token=csrf.GetAndStoreTokens(c).RequestToken;
        if(string.IsNullOrEmpty(token)){await Deny(c);return;}
        string options=(preview.AutoUnlockAllowed?"<label><input type=\"checkbox\" name=\"autoUnlock\" value=\"true\" checked> Unlock if locked</label><br>":"")+
            (preview.ForceChangeAllowed?"<label><input type=\"checkbox\" name=\"forceChange\" value=\"true\"> Require password change at next sign-in</label><br>":"");
        await c.Response.WriteAsync("<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><title>Confirm reset</title><h1>Confirm password reset</h1><p>Account: "+
            E(preview.Username)+"</p><p>On-premises AD only. Expires "+E(preview.ExpiresUtc.UtcDateTime.ToString("O"))+
            " UTC. Reset may affect cached and remote credentials.</p><form method=\"post\" action=\"/reset/"+operationId+
            "\"><input type=\"hidden\" name=\""+FormToken+"\" value=\""+E(token)+"\">"+options+
            "<button type=\"submit\">Confirm reset &amp; reveal</button></form></html>",c.RequestAborted);
    }
    private static async Task Post(HttpContext c,string operationId,BrowserResetCoordinator coordinator,IAntiforgery csrf,Uri origin,Func<bool>? currentApproval)
    {
        string nonce=Nonce();Headers(c,nonce);
        if(!EntraBrowserRegistration.ApprovalCurrent(currentApproval)){await Deny(c);return;}
        if(!Boundary(c,operationId,origin)||
            c.Request.ContentType is not { } contentType||!string.Equals(contentType.Split(';')[0].Trim(),"application/x-www-form-urlencoded",StringComparison.OrdinalIgnoreCase)||
            c.Request.ContentLength is null or <1 or >8192){await Deny(c,400);return;}
        var identity=await Identity(c);
        if(identity is null){await Deny(c);return;}
        try{await csrf.ValidateRequestAsync(c);}
        catch(AntiforgeryValidationException){await Deny(c,400);return;}
        var form=await c.Request.ReadFormAsync(c.RequestAborted);
        if(form.Files.Count!=0||form.Keys.Any(k=>k is not (FormToken or "autoUnlock" or "forceChange"))||
            form[FormToken].Count!=1||!Flag("autoUnlock",out bool unlock)||!Flag("forceChange",out bool force))
        {await Deny(c,400);return;}
        bool Flag(string key,out bool selected)
        {
            var values=form[key];selected=values.Count==1&&values[0]=="true";
            return values.Count==0||selected;
        }
        if(!EntraBrowserRegistration.ApprovalCurrent(currentApproval)){await Deny(c);return;}
        var result=await coordinator.ExecuteAsync(operationId,identity,true,unlock,force,
            (password,ct)=>EntraBrowserRegistration.ApprovalCurrent(currentApproval)?Reveal(c,password,nonce,ct):
                Task.FromException(new UnauthorizedAccessException("BROWSER_APPROVAL_REVOKED")),c.RequestAborted);
        if(!c.Response.HasStarted)
        {
            c.Response.StatusCode=result==BrowserResetResult.Denied?403:409;
            await c.Response.WriteAsync("<!doctype html><html lang=\"en\"><title>Reset result</title><p>Reset not available for reveal. Do not retry automatically. Contact support for reconciliation.</p></html>",c.RequestAborted);
        }
    }
    private static async Task Reveal(HttpContext c,ReadOnlyMemory<char> secret,string nonce,CancellationToken ct)
    {
        // Only the originating response receives the password. No URL, cookie,
        // persistent storage, logging or subsequent retrieval endpoint.
        char[] chars=secret.ToArray();
        try
        {
            await using var writer=new StreamWriter(c.Response.Body,new UTF8Encoding(false),1024,leaveOpen:true);
            await writer.WriteAsync("<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><title>One-time password</title><h1>Reset verified on selected DC</h1><p>Show or copy once; deliver using the approved process. This does not prove login or replication.</p><input id=\"credential\" aria-label=\"Temporary password\" type=\"password\" readonly autocomplete=\"off\" value=\"".AsMemory(),ct);
            // Encode through a writer without creating an immutable password string.
            for(int i=0;i<chars.Length;i++)
            {
                char ch=chars[i];
                string? escaped=ch switch{'&'=>"&amp;",'<'=>"&lt;",'>'=>"&gt;",'"'=>"&quot;",'\''=>"&#39;",_=>null};
                if(escaped is not null)await writer.WriteAsync(escaped.AsMemory(),ct);
                else await writer.WriteAsync(new ReadOnlyMemory<char>(chars,i,1),ct);
            }
            await writer.WriteAsync(("\"><button id=\"show\" type=\"button\">Show</button><button id=\"copy\" type=\"button\">Copy</button><p id=\"notice\" role=\"status\"></p><script nonce=\""+nonce+"\">const p=document.getElementById('credential'),s=document.getElementById('show'),b=document.getElementById('copy'),n=document.getElementById('notice');const clear=()=>{p.value='';p.removeAttribute('value');p.type='password';s.disabled=true;b.disabled=true;n.textContent='Reveal expired';};s.addEventListener('click',()=>{p.type=p.type==='password'?'text':'password';s.textContent=p.type==='text'?'Hide':'Show';});b.addEventListener('click',async()=>{try{await navigator.clipboard.writeText(p.value);n.textContent='Copied';}catch{n.textContent='Copy unavailable';}});setTimeout(clear,30000);addEventListener('pagehide',clear);</script></html>").AsMemory(),ct);
            await writer.FlushAsync(ct);
        }
        finally{Array.Clear(chars);}
    }
}
