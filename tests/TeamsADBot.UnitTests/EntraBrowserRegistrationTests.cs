using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using TeamsADBot.App.Bot;
using TeamsADBot.App.Handover;
using Xunit;

namespace TeamsADBot.UnitTests;

public sealed class EntraBrowserRegistrationTests
{
    private static readonly Guid Tenant=Guid.NewGuid(),Web=Guid.NewGuid(),Bot=Guid.NewGuid(),Actor=Guid.NewGuid();
    private static readonly Uri Origin=new("https://example.invalid/");
    [Fact]
    public async Task SeparateSchemeAndStrictOidcOptions()
    {
        var services=new ServiceCollection();services.AddLogging();services.AddDataProtection();
        services.AddPublicChannelJwt(Bot);services.AddEngineerBrowser(Tenant,Web,Bot,"synthetic-fixture-only",Origin,10,true);
        using var provider=services.BuildServiceProvider();
        var schemes=provider.GetRequiredService<IAuthenticationSchemeProvider>();
        Assert.Equal("Bearer",(await schemes.GetDefaultAuthenticateSchemeAsync())!.Name);
        var oidc=provider.GetRequiredService<IOptionsMonitor<OpenIdConnectOptions>>().Get(BrowserResetEndpoints.OidcScheme);
        Assert.Equal("https://login.microsoftonline.com/"+Tenant.ToString("D")+"/v2.0",oidc.Authority);
        Assert.Equal(Web.ToString("D"),oidc.ClientId);Assert.Equal("code",oidc.ResponseType);
        Assert.Equal(BrowserResetEndpoints.CookieScheme,oidc.SignInScheme);
        Assert.True(oidc.UsePkce&&oidc.RequireHttpsMetadata);Assert.False(oidc.SaveTokens);
        Assert.False(oidc.MapInboundClaims);Assert.Equal("/signin-oidc",oidc.CallbackPath.Value);
        Assert.True(oidc.TokenValidationParameters.ValidateIssuer&&oidc.TokenValidationParameters.ValidateAudience&&oidc.TokenValidationParameters.ValidateLifetime);
        Assert.Equal(new[]{"openid","profile"},oidc.Scope.OrderBy(x=>x).ToArray());
        var cookie=provider.GetRequiredService<IOptionsMonitor<CookieAuthenticationOptions>>().Get(BrowserResetEndpoints.CookieScheme);
        Assert.Equal(CookieSecurePolicy.Always,cookie.Cookie.SecurePolicy);Assert.True(cookie.Cookie.HttpOnly);
        Assert.False(cookie.SlidingExpiration);Assert.Equal(TimeSpan.FromMinutes(10),cookie.ExpireTimeSpan);
    }
    [Fact]
    public void ApprovalAndSeparateAppMandatory()
    {
        var services=new ServiceCollection();
        Assert.Throws<InvalidOperationException>(()=>services.AddEngineerBrowser(Tenant,Web,Bot,"fixture",Origin,10,false));
        Assert.Throws<InvalidOperationException>(()=>services.AddEngineerBrowser(Tenant,Bot,Bot,"fixture",Origin,10,true));
        Assert.Throws<InvalidOperationException>(()=>services.AddEngineerBrowser(Tenant,Web,Bot,"fixture",new Uri("http://example.invalid/"),10,true));
        Assert.Throws<InvalidOperationException>(()=>services.AddEngineerBrowser(Tenant,Web,Bot,"fixture",Origin,16,true));
    }
    [Theory]
    [InlineData("/reset/0123456789ABCDEF0123456789ABCDEF",true)]
    [InlineData("//example.invalid/reset/0123456789ABCDEF0123456789ABCDEF",false)]
    [InlineData("/reset/0123456789ABCDEF0123456789ABCDEF?x=1",false)]
    [InlineData("/reset/not-an-id",false)]
    public void FixedLocalReturnOnly(string path,bool allowed)=>Assert.Equal(allowed,EntraBrowserRegistration.IsResetReturn(path));
    [Fact]
    public void ExactTenantAndSingleOidRequired()
    {
        ClaimsPrincipal P(params Claim[] claims)=>new(new ClaimsIdentity(claims,"fixture"));
        Claim tid=new("tid",Tenant.ToString("D")),oid=new("oid",Actor.ToString("D"));
        Assert.True(EntraBrowserRegistration.TryIdentity(P(tid,oid),Tenant,out var actual));Assert.Equal(Actor,actual);
        Assert.False(EntraBrowserRegistration.TryIdentity(P(tid,oid,oid),Tenant,out _));
        Assert.False(EntraBrowserRegistration.TryIdentity(P(tid),Tenant,out _));
        Assert.False(EntraBrowserRegistration.TryIdentity(P(tid,oid),Guid.NewGuid(),out _));
    }
    private static DefaultHttpContext Proxy(string path="/reset/0123456789ABCDEF0123456789ABCDEF",string method="GET")
    {
        var c=new DefaultHttpContext();c.Connection.RemoteIpAddress=System.Net.IPAddress.Loopback;
        c.Request.Scheme="http";c.Request.Host=new HostString("example.invalid");c.Request.Path=path;c.Request.Method=method;
        c.Request.Headers["X-Forwarded-Proto"]="https";c.Request.Headers["X-Forwarded-Host"]="example.invalid";
        if(method=="POST"){c.Request.ContentLength=200;c.Request.ContentType="application/x-www-form-urlencoded";}
        return c;
    }
    [Theory]
    [InlineData("remote")]
    [InlineData("host")]
    [InlineData("proto")]
    [InlineData("duplicate")]
    [InlineData("forwarded")]
    [InlineData("prefix")]
    [InlineData("query")]
    [InlineData("revoked")]
    [InlineData("bad-path")]
    public void ProxyBoundaryRejectsUntrustedForwardingAndRevocation(string mode)
    {
        var c=Proxy();
        switch(mode)
        {
            case "remote":c.Connection.RemoteIpAddress=System.Net.IPAddress.Parse("192.0.2.1");break;
            case "host":c.Request.Host=new HostString("other.invalid");break;
            case "proto":c.Request.Headers["X-Forwarded-Proto"]="http";break;
            case "duplicate":c.Request.Headers["X-Forwarded-Host"]=new Microsoft.Extensions.Primitives.StringValues(new[]{"example.invalid","other.invalid"});break;
            case "forwarded":c.Request.Headers["Forwarded"]="proto=https";break;
            case "prefix":c.Request.Headers["X-Forwarded-Prefix"]="/other";break;
            case "query":c.Request.QueryString=new QueryString("?x=1");break;
            case "bad-path":c.Request.Path="/reset/invalid";break;
        }
        Assert.False(EntraBrowserRegistration.TryPrepareProxyRequest(c,Origin,()=>mode!="revoked"));
        Assert.Equal("http",c.Request.Scheme);
    }
    [Fact]
    public void ExactApprovedProxyRoutesAndBounds()
    {
        Assert.True(EntraBrowserRegistration.TryPrepareProxyRequest(Proxy(),Origin,()=>true));
        var post=Proxy(method:"POST");Assert.True(EntraBrowserRegistration.TryPrepareProxyRequest(post,Origin,()=>true));
        Assert.True(post.Request.IsHttps);
        Assert.True(EntraBrowserRegistration.TryPrepareProxyRequest(Proxy("/signin-oidc","POST"),Origin,()=>true));
        Assert.False(EntraBrowserRegistration.TryPrepareProxyRequest(Proxy("/signin-oidc"),Origin,()=>true));
        post=Proxy(method:"POST");post.Request.ContentLength=8193;Assert.False(EntraBrowserRegistration.TryPrepareProxyRequest(post,Origin,()=>true));
        post=Proxy("/signin-oidc","POST");post.Request.ContentType="multipart/form-data";Assert.False(EntraBrowserRegistration.TryPrepareProxyRequest(post,Origin,()=>true));
        Assert.False(EntraBrowserRegistration.TryPrepareProxyRequest(Proxy(),Origin,()=>throw new IOException("fixture")));
    }

    private sealed class KeyRepository:Microsoft.AspNetCore.DataProtection.Repositories.IXmlRepository
    {
        public List<System.Xml.Linq.XElement> Items{get;}=[];
        public IReadOnlyCollection<System.Xml.Linq.XElement> GetAllElements()=>Items;
        public void StoreElement(System.Xml.Linq.XElement element,string name)=>Items.Add(element);
    }
    private static System.Xml.Linq.XElement EncryptedKey()=>System.Xml.Linq.XElement.Parse("""
<key><descriptor><encryptedSecret xmlns="http://schemas.asp.net/2015/03/dataProtection" decryptorType="Microsoft.AspNetCore.DataProtection.XmlEncryption.DpapiXmlDecryptor, Microsoft.AspNetCore.DataProtection, Version=10.0.0.0"><encryptedKey>fixture</encryptedKey></encryptedSecret></descriptor></key>
""");
    [Fact]
    public void GuardedKeyRepositoryRejectsPlaintextAndRevokedStorage()
    {
        var inner=new KeyRepository();bool current=true;
        var repo=new GuardedBrowserKeyRepository(inner,()=>current);
        repo.StoreElement(EncryptedKey(),"key-fixture");Assert.Single(repo.GetAllElements());
        Assert.Throws<InvalidDataException>(()=>repo.StoreElement(System.Xml.Linq.XElement.Parse("<key><masterKey>fixture</masterKey></key>"),"plain"));
        Assert.Single(inner.Items);
        inner.Items.Add(System.Xml.Linq.XElement.Parse("<key><masterKey>fixture</masterKey></key>"));
        Assert.Throws<InvalidDataException>(()=>repo.GetAllElements());inner.Items.RemoveAt(1);
        current=false;Assert.Throws<UnauthorizedAccessException>(()=>repo.GetAllElements());
        Assert.Throws<UnauthorizedAccessException>(()=>repo.StoreElement(EncryptedKey(),"denied"));
        Assert.Single(inner.Items);
    }
    [Fact]
    public void GuardedKeyRepositoryRejectsForeignDecryptorAndApprovalException()
    {
        var inner=new KeyRepository();var repo=new GuardedBrowserKeyRepository(inner,()=>true);
        var bad=EncryptedKey();bad.Descendants().Single(e=>e.Name.LocalName=="encryptedSecret").SetAttributeValue("decryptorType","Other.Type, Other");
        Assert.Throws<InvalidDataException>(()=>repo.StoreElement(bad,"bad"));Assert.Empty(inner.Items);
        repo=new GuardedBrowserKeyRepository(inner,()=>throw new IOException("fixture"));
        Assert.Throws<UnauthorizedAccessException>(()=>repo.GetAllElements());
    }

}
