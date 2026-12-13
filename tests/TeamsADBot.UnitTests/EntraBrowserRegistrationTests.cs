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
}
