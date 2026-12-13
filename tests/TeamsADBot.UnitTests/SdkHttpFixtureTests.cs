using System.Net;
using System.Net.Http.Headers;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Agents.Authentication;
using Microsoft.Agents.Builder;
using Microsoft.Agents.Builder.App;
using Microsoft.Agents.Builder.State;
using Microsoft.Agents.Connector;
using Microsoft.Agents.Core.Models;
using Microsoft.Agents.Hosting.AspNetCore;
using Microsoft.Agents.Storage;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;
using TeamsADBot.App.Bot;
using TeamsADBot.Core;
using Xunit;

namespace TeamsADBot.UnitTests;

// All credentials, metadata, identities and the local HTTP host exist only in the test assembly.
// The shipped application's closed policy is unchanged.
public sealed class SdkHttpFixtureTests
{
    [Fact]
    public async Task SignedActivityReachesOfficialSdkAndReturnsSyntheticStatus()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var ct = timeout.Token;
        using var rsa = RSA.Create(2048);
        var key = new RsaSecurityKey(rsa) { KeyId = "test-only" };
        var appId = Guid.NewGuid();
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions
        {
            Args = [], EnvironmentName = Environments.Production
        });
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(o => o.Listen(IPAddress.Loopback, 0));
        builder.Services.AddHttpClient();
        builder.Services.AddSingleton<IStorage, MemoryStorage>();
        builder.Services.AddSingleton<IChannelServiceClientFactory, NoNetworkChannelFactory>();
        builder.AddAgent<SyntheticStatusAgent>();
        builder.Services.AddPublicChannelJwt(appId);
        builder.Services.PostConfigure<JwtBearerOptions>(JwtBearerDefaults.AuthenticationScheme, options =>
        {
            var metadata = new OpenIdConnectConfiguration { Issuer = AuthenticationConstants.BotFrameworkTokenIssuer };
            metadata.SigningKeys.Add(key);
            options.ConfigurationManager = new StaticConfigurationManager<OpenIdConnectConfiguration>(metadata);
        });
        await using var app = builder.Build();
        app.UseAuthentication();
        app.UseAuthorization();
        app.MapPost("/api/messages", async (HttpRequest request, HttpResponse response,
            IAgentHttpAdapter adapter, IAgent agent, CancellationToken token) =>
            await adapter.ProcessAsync(request, response, agent, token))
            .RequireAuthorization();
        await app.StartAsync(ct);
        try
        {
            using var client = new HttpClient { BaseAddress = new Uri(app.Urls.Single()), Timeout = TimeSpan.FromSeconds(10) };
            const string body = """
                {"type":"message","id":"synthetic-message","channelId":"msteams",
                 "from":{"id":"fixture-operator"},"recipient":{"id":"fixture-bot"},
                 "conversation":{"id":"fixture-conversation","conversationType":"personal"},
                 "deliveryMode":"expectReplies","text":"status fixture-user"}
                """;
            async Task<HttpResponseMessage> SendAsync(string? token)
            {
                using var request = new HttpRequestMessage(HttpMethod.Post, "/api/messages")
                {
                    Content = new StringContent(body, Encoding.UTF8, "application/json")
                };
                if (token is not null)
                    request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
                return await client.SendAsync(request, ct);
            }
            using var missing = await SendAsync(null);
            Assert.Equal(HttpStatusCode.Unauthorized, missing.StatusCode);
            using var invalid = await SendAsync("invalid-fixture-token");
            Assert.Equal(HttpStatusCode.Unauthorized, invalid.StatusCode);
            var now = DateTime.UtcNow;
            var signed = new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
            {
                Issuer = AuthenticationConstants.BotFrameworkTokenIssuer,
                Audience = appId.ToString("D"),
                IssuedAt = now.AddMinutes(-1),
                NotBefore = now.AddMinutes(-1),
                Expires = now.AddMinutes(5),
                SigningCredentials = new SigningCredentials(key, SecurityAlgorithms.RsaSha256)
            });
            using var valid = await SendAsync(signed);
            Assert.Equal(HttpStatusCode.OK, valid.StatusCode);
            var result = await valid.Content.ReadAsStringAsync(ct);
            Assert.Contains("SYNTHETIC", result);
            Assert.Contains("fixture-user", result);
        }
        finally { await app.StopAsync(CancellationToken.None); }
    }

    public sealed class SyntheticStatusAgent : AgentApplication
    {
        public SyntheticStatusAgent(AgentApplicationOptions options) : base(options)
        {
            OnActivity(ActivityTypes.Message, ReplyAsync);
        }

        private static async Task ReplyAsync(ITurnContext context, ITurnState state, CancellationToken cancellationToken)
        {
            var fixture = FixtureProbe.Read();
            await context.SendActivityAsync($"{fixture.Source}: {fixture.Username}; locked={fixture.Locked}", cancellationToken: cancellationToken);
        }
    }

    // expectReplies uses the HTTP response, not an external connector. Fail if the SDK
    // attempts connector creation. OAuth is not exercised in this fixture.
    public sealed class NoNetworkChannelFactory : IChannelServiceClientFactory
    {
        [Obsolete("Implements deprecated SDK interface member; no external network.")]
        public Task<IConnectorClient> CreateConnectorClientAsync(ClaimsIdentity claimsIdentity, string serviceUrl, string audience,
            CancellationToken cancellationToken, IList<string>? scopes = null, bool useAnonymous = false)
            => throw new InvalidOperationException("External connector forbidden in fixture.");

        public Task<IConnectorClient> CreateConnectorClientAsync(ITurnContext turnContext, string? audience = null,
            IList<string>? scopes = null, bool useAnonymous = false, CancellationToken cancellationToken = default)
            => throw new InvalidOperationException("External connector forbidden in fixture.");

        public Task<IUserTokenClient> CreateUserTokenClientAsync(ClaimsIdentity claimsIdentity, bool? useAnonymous = false,
            CancellationToken cancellationToken = default) => Task.FromResult<IUserTokenClient>(null!);
    }
}
