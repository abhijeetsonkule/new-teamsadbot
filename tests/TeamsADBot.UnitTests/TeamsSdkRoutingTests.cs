using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Agents.Authentication;
using Microsoft.Agents.Builder;
using Microsoft.Agents.Connector;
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
using TeamsADBot.Core.Audit;
using TeamsADBot.Core.Directory;
using TeamsADBot.Core.Teams;
using Xunit;

namespace TeamsADBot.UnitTests;

public sealed class TeamsSdkRoutingTests
{
    private sealed class Fixture:IDirectoryReader,IDirectoryMutationSession
    {
        public readonly DirectoryAccount Original=new(Guid.NewGuid(),"S-1-5-21-1-2-3-1001","fixture-user",
            "CN=Fixture,OU=Employees,DC=example,DC=invalid","dc.example.invalid",512,16,
            DateTimeOffset.UtcNow.AddHours(-1).ToFileTime(),DateTimeOffset.UtcNow.AddDays(-1).ToFileTime(),
            long.MaxValue,2,true,true,true,false,0);
        private DirectoryAccount? updated;
        public int Writes;
        public Task<DirectoryAccount?> FindExactAsync(string name,CancellationToken ct)=>
            Task.FromResult<DirectoryAccount?>(name=="fixture-user"?updated??Original:null);
        public DirectoryAccount? ReadById(Guid id)=>id==Original.ObjectId?updated??Original:null;
        public DispatchResult Unlock(DirectoryAccount current){Writes++;updated=current with{LockoutTime=0,ComputedControl=0};return DispatchResult.Accepted;}
        public DispatchResult ResetPassword(DirectoryAccount current,ReadOnlySpan<char> password)=>throw new InvalidOperationException("No Teams reset");
    }

    [Fact]
    public async Task SignedSdkMessageRoutesThroughTenantRbacAndCards()
    {
        using var timeout=new CancellationTokenSource(TimeSpan.FromSeconds(40));var ct=timeout.Token;
        using var rsa=RSA.Create(2048);var key=new RsaSecurityKey(rsa){KeyId="fixture"};
        var appId=Guid.NewGuid();var tenant=Guid.NewGuid();var actor=Guid.NewGuid();
        string folder=Path.Combine(Path.GetTempPath(),"teamsadbot-sdk-router-"+Guid.NewGuid().ToString("N"));
        System.IO.Directory.CreateDirectory(folder);
        try
        {
            var ledger=new OperationLedger(Path.Combine(folder,"audit.db"));ledger.Initialize();
            var directory=new Fixture();
            var policy=new TeamsRuntimePolicy(tenant,1,[new(tenant,actor,true,true,EngineerPermissions.Status|EngineerPermissions.Unlock|EngineerPermissions.Reset,1)],
                new("dc.example.invalid","S-1-5-21-1-2-3-1003",Guid.NewGuid(),new HashSet<string>(),new HashSet<Guid>(),null,true,true,true),
                _=>new(true,true,"S-1-5-21-1-2-3-1002",false),true,true,new Uri("https://example.invalid/"));
            var router=new TeamsCommandRouter(ledger,directory,directory,()=>policy,TimeProvider.System);
            var builder=WebApplication.CreateBuilder(new WebApplicationOptions{Args=[],EnvironmentName=Environments.Production});
            builder.Logging.ClearProviders();builder.WebHost.ConfigureKestrel(o=>o.Listen(IPAddress.Loopback,0));
            builder.Services.AddHttpClient();builder.Services.AddSingleton<IStorage,MemoryStorage>();
            builder.Services.AddSingleton<IChannelServiceClientFactory,SdkHttpFixtureTests.NoNetworkChannelFactory>();
            builder.Services.AddSingleton(router);builder.AddAgent<TeamsRoutingAgent>();builder.Services.AddPublicChannelJwt(appId);
            builder.Services.PostConfigure<JwtBearerOptions>(JwtBearerDefaults.AuthenticationScheme,o=>
            {
                var metadata=new OpenIdConnectConfiguration{Issuer=AuthenticationConstants.BotFrameworkTokenIssuer};
                metadata.SigningKeys.Add(key);o.ConfigurationManager=new StaticConfigurationManager<OpenIdConnectConfiguration>(metadata);
            });
            await using var app=builder.Build();app.UseAuthentication();app.UseAuthorization();
            app.MapPost("/api/messages",async(HttpRequest request,HttpResponse response,IAgentHttpAdapter adapter,
                Microsoft.Agents.Builder.IAgent agent,CancellationToken token)=>await adapter.ProcessAsync(request,response,agent,token)).RequireAuthorization();
            await app.StartAsync(ct);
            try
            {
                using var client=new HttpClient{BaseAddress=new Uri(app.Urls.Single()),Timeout=TimeSpan.FromSeconds(10)};
                var now=DateTime.UtcNow;
                var jwt=new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor{Issuer=AuthenticationConstants.BotFrameworkTokenIssuer,
                    Audience=appId.ToString("D"),IssuedAt=now.AddMinutes(-1),NotBefore=now.AddMinutes(-1),Expires=now.AddMinutes(5),
                    SigningCredentials=new SigningCredentials(key,SecurityAlgorithms.RsaSha256)});
                async Task<string> Send(string id,string? command,Guid tid,Guid oid,object? value=null,string scope="personal")
                {
                    using var request=new HttpRequestMessage(HttpMethod.Post,"/api/messages");
                    request.Headers.Authorization=new AuthenticationHeaderValue("Bearer",jwt);
                    var body=new{type="message",id,channelId="msteams",from=new{id="fixture-actor",aadObjectId=oid},
                        recipient=new{id="fixture-bot"},conversation=new{id="fixture-chat",conversationType=scope,tenantId=tid},
                        channelData=new{tenant=new{id=tid}},deliveryMode="expectReplies",text=command,value};
                    request.Content=new StringContent(JsonSerializer.Serialize(body),Encoding.UTF8,"application/json");
                    using var result=await client.SendAsync(request,ct);Assert.Equal(HttpStatusCode.OK,result.StatusCode);
                    return await result.Content.ReadAsStringAsync(ct);
                }
                Assert.Contains("Access denied",await Send("wrong","status fixture-user",Guid.NewGuid(),actor));
                Assert.Contains("Access denied",await Send("group","help",tenant,actor,scope:"groupChat"));
                Assert.Contains("Available commands",await Send("help","help",tenant,actor));
                string status=await Send("status","status fixture-user",tenant,actor);
                Assert.Contains("Active Directory Account Status",status);Assert.Contains("application/vnd.microsoft.card.adaptive",status);
                string unlock=await Send("unlock","unlock fixture-user",tenant,actor);
                Assert.Contains("confirm_unlock",unlock);Assert.Equal(0,directory.Writes);
                // The durable operation ID is emitted as card data; parse JSON rather than guessing it.
                using var json=JsonDocument.Parse(unlock);
                string? op=FindOperation(json.RootElement);
                Assert.NotNull(op);
                Assert.Contains("verified",await Send("confirm",null,tenant,actor,new{action="confirm_unlock",operationId=op}));
                Assert.Contains("verified",await Send("repeat",null,tenant,actor,new{action="confirm_unlock",operationId=op}));
                Assert.Equal(1,directory.Writes);
                string reset=await Send("reset","reset fixture-user",tenant,actor);
                Assert.Contains("Secure password reset",reset);Assert.DoesNotContain("confirm_reset",reset);
                Assert.Contains("https://example.invalid/reset/",reset);
                Assert.Equal(1,directory.Writes);
            }
            finally{await app.StopAsync(CancellationToken.None);}
        }
        finally{System.IO.Directory.Delete(folder,true);}
    }
    private static string? FindOperation(JsonElement e)
    {
        if(e.ValueKind==JsonValueKind.Object)
        {
            if(e.TryGetProperty("operationId",out var id)&&id.ValueKind==JsonValueKind.String)return id.GetString();
            foreach(var p in e.EnumerateObject()){var found=FindOperation(p.Value);if(found is not null)return found;}
        }
        else if(e.ValueKind==JsonValueKind.Array)
            foreach(var item in e.EnumerateArray()){var found=FindOperation(item);if(found is not null)return found;}
        return null;
    }
}
