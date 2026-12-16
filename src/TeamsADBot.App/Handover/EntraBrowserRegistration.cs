using System.IO;
using System.Net;
using Microsoft.AspNetCore.Builder;
using System.Runtime.Versioning;
using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.DataProtection.KeyManagement;
using Microsoft.AspNetCore.DataProtection.Repositories;
using Microsoft.Extensions.Logging;
using System.Xml.Linq;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;

namespace TeamsADBot.App.Handover;

// Candidate registration only. Caller must supply decrypted protected config
// and current G09 evidence. Release host deliberately does not register it.
internal static class EntraBrowserRegistration
{
    internal static IServiceCollection AddEngineerBrowser(this IServiceCollection services,
        Guid tenant,Guid webApp,Guid botApp,string clientSecret,Uri origin,int sessionMinutes,bool approved,
        Func<bool>? currentApproval=null)
    {
        if(!approved||tenant==Guid.Empty||webApp==Guid.Empty||botApp==Guid.Empty||webApp==botApp||
            string.IsNullOrWhiteSpace(clientSecret)||clientSecret.Length>8192||
            !origin.IsAbsoluteUri||origin.Scheme!="https"||!origin.IsDefaultPort||origin.HostNameType!=UriHostNameType.Dns||
            origin.UserInfo.Length!=0||origin.AbsolutePath!="/"||origin.Query.Length!=0||origin.Fragment.Length!=0||
            sessionMinutes is <1 or >15)
            throw new InvalidOperationException("BROWSER_AUTH_CONFIGURATION_NOT_APPROVED");

        bool Current()=>ApprovalCurrent(currentApproval);
        string authority="https://login.microsoftonline.com/"+tenant.ToString("D")+"/v2.0";
        string callback=new Uri(origin,"/signin-oidc").AbsoluteUri;
        var lifetime=TimeSpan.FromMinutes(sessionMinutes);
        // Do not replace the existing channel bearer default.
        services.AddAuthentication()
            .AddCookie(BrowserResetEndpoints.CookieScheme,o=>
            {
                o.Cookie.Name="__Host-TeamsADBotEngineer";
                o.Cookie.Path="/";o.Cookie.HttpOnly=true;o.Cookie.SecurePolicy=CookieSecurePolicy.Always;
                o.Cookie.SameSite=SameSiteMode.Lax;o.SlidingExpiration=false;o.ExpireTimeSpan=lifetime;
                o.Events.OnValidatePrincipal=c=>
                {
                    if(!Current()||!TryIdentity(c.Principal,tenant,out _))c.RejectPrincipal();
                    return Task.CompletedTask;
                };
                o.Events.OnRedirectToLogin=c=>{c.Response.StatusCode=403;return Task.CompletedTask;};
                o.Events.OnRedirectToAccessDenied=c=>{c.Response.StatusCode=403;return Task.CompletedTask;};
            })
            .AddOpenIdConnect(BrowserResetEndpoints.OidcScheme,o=>
            {
                o.SignInScheme=BrowserResetEndpoints.CookieScheme;
                o.Authority=authority;o.RequireHttpsMetadata=true;
                o.ClientId=webApp.ToString("D");o.ClientSecret=clientSecret;
                o.CallbackPath="/signin-oidc";
                o.ResponseType=OpenIdConnectResponseType.Code;o.ResponseMode=OpenIdConnectResponseMode.FormPost;
                o.UsePkce=true;o.SaveTokens=false;o.GetClaimsFromUserInfoEndpoint=false;o.MapInboundClaims=false;
                o.UseTokenLifetime=true;o.RemoteAuthenticationTimeout=TimeSpan.FromMinutes(5);
                o.Scope.Clear();o.Scope.Add("openid");o.Scope.Add("profile");
                o.CorrelationCookie.SecurePolicy=CookieSecurePolicy.Always;o.CorrelationCookie.HttpOnly=true;
                o.CorrelationCookie.SameSite=SameSiteMode.None;
                o.NonceCookie.SecurePolicy=CookieSecurePolicy.Always;o.NonceCookie.HttpOnly=true;
                o.NonceCookie.SameSite=SameSiteMode.None;
                o.TokenValidationParameters=new TokenValidationParameters
                {
                    ValidIssuer=authority,ValidAudience=webApp.ToString("D"),
                    ValidateIssuer=true,ValidateAudience=true,ValidateLifetime=true,
                    ValidateIssuerSigningKey=true,RequireSignedTokens=true,RequireExpirationTime=true,
                    ValidAlgorithms=[SecurityAlgorithms.RsaSha256],ClockSkew=TimeSpan.FromMinutes(1)
                };
                o.Events.OnRedirectToIdentityProvider=c=>
                {
                    if(!Current()||!TrustedOrigin(c.Request,origin)||!IsResetReturn(c.Properties.RedirectUri))
                    {c.HandleResponse();c.Response.StatusCode=403;return Task.CompletedTask;}
                    c.ProtocolMessage.RedirectUri=callback;return Task.CompletedTask;
                };
                o.Events.OnMessageReceived=c=>
                {
                    if(!Current()||!TrustedOrigin(c.Request,origin)||c.Request.Path!="/signin-oidc")
                        c.Fail("BROWSER_CALLBACK_DENIED");
                    return Task.CompletedTask;
                };
                o.Events.OnTokenValidated=c=>
                {
                    if(!Current()||!TryIdentity(c.Principal,tenant,out _))c.Fail("BROWSER_IDENTITY_DENIED");
                    return Task.CompletedTask;
                };
                o.Events.OnTicketReceived=c=>
                {
                    if(!Current()||!IsResetReturn(c.ReturnUri)||!TryIdentity(c.Principal,tenant,out var oid))
                    {c.Fail("BROWSER_TICKET_DENIED");return Task.CompletedTask;}
                    // Keep only stable validated claims. No access/refresh/ID token
                    // is saved in the cookie. Antiforgery uses the stable name ID.
                    c.Principal=new ClaimsPrincipal(new ClaimsIdentity(
                        [new Claim("tid",tenant.ToString("D")),new Claim("oid",oid.ToString("D")),
                         new Claim(ClaimTypes.NameIdentifier,oid.ToString("D"))],BrowserResetEndpoints.CookieScheme));
                    var now=DateTimeOffset.UtcNow;
                    var max=now.Add(lifetime);
                    if(c.Properties is null||c.Properties.ExpiresUtc is not DateTimeOffset expiry||expiry<=now)
                    {c.Fail("BROWSER_TICKET_EXPIRED");return Task.CompletedTask;}
                    c.Properties.IssuedUtc=now;
                    c.Properties.ExpiresUtc=expiry<max?expiry:max;
                    c.Properties.IsPersistent=false;c.Properties.AllowRefresh=false;
                    return Task.CompletedTask;
                };
                o.Events.OnRemoteFailure=c=>
                {
                    c.HandleResponse();c.Response.StatusCode=403;
                    c.Response.Headers.CacheControl="no-store";c.Response.Headers["Referrer-Policy"]="no-referrer";
                    return c.Response.WriteAsync("Sign-in unavailable.");
                };
            });
        services.AddAntiforgery(o=>
        {
            o.FormFieldName=BrowserResetEndpoints.FormToken;
            o.Cookie.Name="__Host-TeamsADBotCsrf";o.Cookie.Path="/";o.Cookie.HttpOnly=true;
            o.Cookie.SecurePolicy=CookieSecurePolicy.Always;o.Cookie.SameSite=SameSiteMode.Strict;
        });
        return services;
    }

    internal static bool ApprovalCurrent(Func<bool>? current)
    {
        try{return current?.Invoke()??true;}
        catch(Exception ex) when(ex is not OutOfMemoryException){return false;}
    }

    // Candidate installed composition only. Register BEFORE authentication
    // and routing, and only after independent provider review establishes
    // that the local ngrok agent overwrites these forwarding headers and
    // that its public HTTPS origin is exact. Loopback alone is NOT a
    // cryptographic proxy identity; local processes are not browser actors.
    // Never install generic forwarded-headers middleware for this feature.
    internal static void UseApprovedBrowserBoundary(this IApplicationBuilder app,Uri origin,Func<bool> current)
    {
        ArgumentNullException.ThrowIfNull(current);
        app.Use(async (context,next)=>{
            var path=context.Request.Path.Value??"";
            if(!path.StartsWith("/reset",StringComparison.OrdinalIgnoreCase)&&
                !path.StartsWith("/signin-oidc",StringComparison.OrdinalIgnoreCase))
            {await next(context);return;}
            context.Response.Headers.CacheControl="no-store, max-age=0";
            context.Response.Headers["Referrer-Policy"]="no-referrer";
            if(!TryPrepareProxyRequest(context,origin,current))
            {context.Response.StatusCode=403;return;}
            await next(context);
        });
    }

    internal static bool TryPrepareProxyRequest(HttpContext context,Uri origin,Func<bool> current)
    {
        var r=context.Request;
        if(!ApprovalCurrent(current)||!origin.IsAbsoluteUri||origin.Scheme!="https"||!origin.IsDefaultPort||
            origin.HostNameType!=UriHostNameType.Dns||origin.UserInfo.Length!=0||origin.AbsolutePath!="/"||
            origin.Query.Length!=0||origin.Fragment.Length!=0||context.Connection.RemoteIpAddress is not { } ip||
            !IPAddress.IsLoopback(ip)||r.Scheme!="http"||r.PathBase.HasValue||r.QueryString.HasValue||
            !string.Equals(r.Host.Value,origin.Authority,StringComparison.OrdinalIgnoreCase))return false;
        bool Single(string header,string expected)=>r.Headers.TryGetValue(header,out var v)&&v.Count==1&&
            string.Equals(v[0],expected,StringComparison.OrdinalIgnoreCase);
        if(!Single("X-Forwarded-Proto","https")||!Single("X-Forwarded-Host",origin.Authority)||
            r.Headers.ContainsKey("Forwarded")||r.Headers.ContainsKey("X-Forwarded-Prefix"))return false;
        bool Form(int max)=>r.ContentLength is >0&&r.ContentLength<=max&&
            r.ContentType is { } type&&string.Equals(type.Split(';')[0].Trim(),"application/x-www-form-urlencoded",StringComparison.OrdinalIgnoreCase);
        string path=r.Path.Value??"";
        if(path=="/signin-oidc")
        {
            if(!HttpMethods.IsPost(r.Method)||!Form(32*1024))return false;
        }
        else if(!IsResetReturn(path)||!(HttpMethods.IsGet(r.Method)&&r.ContentLength is null or 0||
            HttpMethods.IsPost(r.Method)&&Form(8192)))return false;
        if(!ApprovalCurrent(current))return false;
        r.Scheme="https";return true;
    }

    internal static bool IsResetReturn(string? path)=>path is {Length:39}&&
        path.StartsWith("/reset/",StringComparison.Ordinal)&&path[7..].All(Uri.IsHexDigit);
    private static bool TrustedOrigin(HttpRequest request,Uri origin)=>request.IsHttps&&
        string.Equals(request.Host.Value,origin.Authority,StringComparison.OrdinalIgnoreCase);
    internal static bool TryIdentity(ClaimsPrincipal? principal,Guid tenant,out Guid oid)
    {
        oid=Guid.Empty;
        if(principal?.Identity?.IsAuthenticated!=true||tenant==Guid.Empty)return false;
        var t=principal.FindAll("tid").Select(x=>x.Value).ToArray();
        var a=principal.FindAll("oid").Select(x=>x.Value).ToArray();
        return t.Length==1&&a.Length==1&&Guid.TryParse(t[0],out var actual)&&actual==tenant&&
            Guid.TryParse(a[0],out oid)&&oid!=Guid.Empty;
    }

    // Requires independently verified service-owned writable NTFS key-ring ACL,
    // no reparse points and effective access. Not a provisioning implementation.
    [SupportedOSPlatform("windows")]
    internal static IDataProtectionBuilder AddProtectedBrowserKeyRing(this IServiceCollection services,
        string path,Func<string,bool> verified)
    {
        if(!Path.IsPathFullyQualified(path)||!System.IO.Directory.Exists(path)||!verified(path))
            throw new InvalidOperationException("KEY_RING_NOT_APPROVED");
        var builder=services.AddDataProtection().SetApplicationName("TeamsADBot.EngineerBrowser.v1")
            .PersistKeysToFileSystem(new DirectoryInfo(path)).ProtectKeysWithDpapi(protectToLocalMachine:false);
        services.AddOptions<KeyManagementOptions>().Configure<ILoggerFactory>((options,logs)=>
            options.XmlRepository=new GuardedBrowserKeyRepository(new FileSystemXmlRepository(new DirectoryInfo(path),logs),
                ()=>verified(path)));
        return builder;
    }
}


// Framework repository and DPAPI encryptor remain responsible for key
// generation/encryption/persistence. Reject plaintext or foreign decryptor
// XML and revoked path approval rather than accepting fallback storage.
internal sealed class GuardedBrowserKeyRepository(IXmlRepository inner,Func<bool> current):IXmlRepository
{
    private readonly object sync=new();
    private static readonly XNamespace Encryption="http://schemas.asp.net/2015/03/dataProtection";
    private void Check()
    {
        if(!EntraBrowserRegistration.ApprovalCurrent(current))throw new UnauthorizedAccessException("BROWSER_KEY_RING_REVOKED");
    }
    private static void Validate(XElement e)
    {
        if(e.Name=="revocation")
        {
            if(e.Descendants().Any(n=>n.Name.LocalName is "masterKey" or "encryptedSecret" or "descriptor"))
                throw new InvalidDataException("BROWSER_KEY_RING_XML");
            return;
        }
        var encrypted=e.Descendants(Encryption+"encryptedSecret").ToArray();
        if(e.Name!="key"||encrypted.Length!=1||e.Descendants().Any(n=>n.Name.LocalName=="masterKey")||
            (string?)encrypted[0].Attribute("decryptorType") is not { } type||
            !type.StartsWith("Microsoft.AspNetCore.DataProtection.XmlEncryption.DpapiXmlDecryptor, Microsoft.AspNetCore.DataProtection,",StringComparison.Ordinal))
            throw new InvalidDataException("BROWSER_KEY_RING_XML");
    }
    public IReadOnlyCollection<XElement> GetAllElements()
    {
        lock(sync)
        {
            Check();var elements=inner.GetAllElements();
            foreach(var element in elements)Validate(element);
            Check();return elements;
        }
    }
    public void StoreElement(XElement element,string friendlyName)
    {
        lock(sync)
        {
            Check();Validate(element);inner.StoreElement(element,friendlyName);Check();
        }
    }
}
