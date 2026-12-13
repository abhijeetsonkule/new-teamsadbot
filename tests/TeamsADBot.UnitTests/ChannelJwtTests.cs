using System.Security.Cryptography;
using Microsoft.Agents.Authentication;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;
using TeamsADBot.App.Bot;
using Xunit;

namespace TeamsADBot.UnitTests;

// Fixture-only keys and metadata; these are never linked into the shipped app.
// Exercises the actual ASP.NET authentication handler, not Microsoft channel issuance.
public sealed class ChannelJwtTests
{
    [Fact]
    public void EmptyAppIdIsRejected()
    {
        Assert.Throws<ArgumentException>(() => new ServiceCollection().AddPublicChannelJwt(Guid.Empty));
    }

    [Theory]
    [InlineData("valid", true)]
    [InlineData("wrong-audience", false)]
    [InlineData("wrong-issuer", false)]
    [InlineData("expired", false)]
    [InlineData("wrong-key", false)]
    [InlineData("malformed", false)]
    [InlineData("missing", false)]
    public async Task SignedTokenFixture(string variant, bool expected)
    {
        using var trustedRsa = RSA.Create(2048);
        using var untrustedRsa = RSA.Create(2048);
        var trustedKey = new RsaSecurityKey(trustedRsa) { KeyId = "fixture-trusted" };
        var otherKey = new RsaSecurityKey(untrustedRsa) { KeyId = "fixture-other" };
        var botAppId = Guid.NewGuid();
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddPublicChannelJwt(botAppId);
        // Test assembly only: static local signing metadata, no network or real identities.
        services.PostConfigure<JwtBearerOptions>(JwtBearerDefaults.AuthenticationScheme, options =>
        {
            var metadata = new OpenIdConnectConfiguration
            {
                Issuer = AuthenticationConstants.BotFrameworkTokenIssuer
            };
            metadata.SigningKeys.Add(trustedKey);
            options.ConfigurationManager = new StaticConfigurationManager<OpenIdConnectConfiguration>(metadata);
        });
        await using var provider = services.BuildServiceProvider();
        await using var scope = provider.CreateAsyncScope();
        var context = new DefaultHttpContext { RequestServices = scope.ServiceProvider };
        if (variant != "missing")
        {
            var now = DateTime.UtcNow;
            var token = variant == "malformed" ? "invalid-fixture-token" :
                new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
                {
                    Issuer = variant == "wrong-issuer" ? "https://invalid.example" : AuthenticationConstants.BotFrameworkTokenIssuer,
                    Audience = variant == "wrong-audience" ? Guid.NewGuid().ToString("D") : botAppId.ToString("D"),
                    IssuedAt = now.AddMinutes(-20),
                    NotBefore = now.AddMinutes(-20),
                    Expires = variant == "expired" ? now.AddMinutes(-10) : now.AddMinutes(5),
                    SigningCredentials = new SigningCredentials(variant == "wrong-key" ? otherKey : trustedKey, SecurityAlgorithms.RsaSha256)
                });
            context.Request.Headers.Authorization = "Bearer " + token;
        }
        var result = await context.AuthenticateAsync(JwtBearerDefaults.AuthenticationScheme);
        Assert.Equal(expected, result.Succeeded);
        if (expected)
        {
            Assert.NotNull(result.Principal);
            Assert.Null(result.Properties?.GetTokenValue("access_token"));
        }
    }
}
