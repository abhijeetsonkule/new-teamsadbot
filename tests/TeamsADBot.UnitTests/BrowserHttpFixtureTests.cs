using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Microsoft.Agents.Authentication;
using Microsoft.Agents.Builder;
using Microsoft.Agents.Hosting.AspNetCore;
using Microsoft.Agents.Storage;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;
using TeamsADBot.App.Bot;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using TeamsADBot.App.Handover;
using TeamsADBot.Core.Audit;
using TeamsADBot.Core.Directory;
using TeamsADBot.Core.Handover;
using TeamsADBot.Core.Teams;
using Xunit;

namespace TeamsADBot.UnitTests;

public sealed class BrowserHttpFixtureTests
{
    private sealed class Session(DirectoryAccount original):IBrowserResetSession,IDirectoryReader,IDirectoryMutationSession
    {
        private DirectoryAccount account=original;
        public int Writes;
        public Task<DirectoryAccount?> FindExactAsync(string name,CancellationToken ct)=>Task.FromResult<DirectoryAccount?>(name==account.SamAccountName?account:null);
        public DispatchResult Unlock(DirectoryAccount a)=>throw new InvalidOperationException("No unlock in this fixture");
        public DispatchResult ResetPassword(DirectoryAccount a,ReadOnlySpan<char> password)=>throw new InvalidOperationException("No Teams reset");
        public DirectoryAccount? ReadById(Guid id)=>id==account.ObjectId?account:null;
        public EffectivePasswordPolicy? ReadPolicy(DirectoryAccount a)=>EffectivePasswordPolicy.Create(16,true,10,PasswordPolicySource.DomainDefault,DateTimeOffset.UtcNow);
        public DispatchResult Reset(DirectoryAccount a,ReadOnlySpan<char> password,ResetModificationPlan p,Func<ResetDispatchEvidence> evidence)
        {Writes++;account=a with{PasswordLastSet=DateTimeOffset.UtcNow.ToFileTime()};return DispatchResult.Accepted;}
        public void Dispose(){}
    }
    private static X509Certificate2 ImportFixtureCertificate(byte[] pfx,string password)
    {
        try
        {
            // No PersistKeySet or machine-wide trust-store installation. On Windows
            // allow the TLS provider to use a normal user key rather than ephemeral key.
            return X509CertificateLoader.LoadPkcs12(pfx,password,OperatingSystem.IsWindows()
                ?X509KeyStorageFlags.UserKeySet:X509KeyStorageFlags.DefaultKeySet);
        }
        finally{CryptographicOperations.ZeroMemory(pfx);}
    }

    [Fact]
    public async Task HttpsCookieAndAntiforgeryFixtureRevealsOnlyOnce()
    {
        using var timeout=new CancellationTokenSource(TimeSpan.FromSeconds(45));var ct=timeout.Token;
        using var rsa=RSA.Create(2048);
        var req=new CertificateRequest("CN=localhost",rsa,HashAlgorithmName.SHA256,RSASignaturePadding.Pkcs1);
        // Explicit TLS-server certificate profile and Windows key import.
        // The in-memory CreateSelfSigned key alone may not be usable by Schannel.
        var san=new SubjectAlternativeNameBuilder();
        san.AddDnsName("localhost");san.AddIpAddress(IPAddress.Loopback);
        req.CertificateExtensions.Add(san.Build());
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false,false,0,true));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature|X509KeyUsageFlags.KeyEncipherment,true));
        req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection{new Oid("1.3.6.1.5.5.7.3.1")},true));
        using var generated=req.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5),DateTimeOffset.UtcNow.AddHours(1));
        string pfxPassword=Convert.ToHexString(RandomNumberGenerator.GetBytes(24));
        byte[] pfx=generated.Export(X509ContentType.Pkcs12,pfxPassword);
        using var cert=ImportFixtureCertificate(pfx,pfxPassword);
        Assert.True(cert.HasPrivateKey);
        string folder=Path.Combine(Path.GetTempPath(),"teamsadbot-browser-http-"+Guid.NewGuid().ToString("N"));
        System.IO.Directory.CreateDirectory(folder);
        try
        {
            var now=DateTimeOffset.UtcNow;var tenant=Guid.NewGuid();var actor=Guid.NewGuid();var target=Guid.NewGuid();
            var account=new DirectoryAccount(target,"S-1-5-21-1-2-3-1001","fixture-user",
                "CN=Fixture,OU=Employees,DC=example,DC=invalid","dc.example.invalid",512,16,
                now.AddHours(-1).ToFileTime(),now.AddDays(-1).ToFileTime(),long.MaxValue,2,true,true,true,false,0);
            var ledger=new OperationLedger(Path.Combine(folder,"audit.db"));ledger.Initialize();
            var appId=Guid.NewGuid();using var signingRsa=RSA.Create(2048);var signingKey=new RsaSecurityKey(signingRsa){KeyId="fixture-sdk"};
            var policy=new BrowserRuntimePolicy(tenant,1,[new(tenant,actor,true,true,EngineerPermissions.Reset|EngineerPermissions.Status,1)],
                new(true,true,true,false,false,false),
                new("dc.example.invalid","S-1-5-21-1-2-3-1003",Guid.NewGuid(),new HashSet<string>(),new HashSet<Guid>(),null,true,true,true),
                _=>new(true,true,"S-1-5-21-1-2-3-1002",false),16);
            var session=new Session(account);
            var coordinator=new BrowserResetCoordinator(ledger,()=>policy,(_,_)=>session,TimeProvider.System);
            var teamsPolicy=new TeamsRuntimePolicy(tenant,1,policy.Engineers,policy.TargetPolicy,policy.ResolveOperator,true,true,new Uri("https://localhost/"));
            var router=new TeamsCommandRouter(ledger,session,session,()=>teamsPolicy,TimeProvider.System);
            var builder=WebApplication.CreateBuilder(new WebApplicationOptions{Args=[],EnvironmentName=Environments.Production});
            builder.Logging.ClearProviders();
            builder.WebHost.ConfigureKestrel(o=>o.Listen(IPAddress.Loopback,0,listen=>listen.UseHttps(cert)));
            builder.Services.AddSingleton(coordinator);builder.Services.AddSingleton(router);
            builder.Services.AddHttpClient();builder.Services.AddSingleton<IStorage,MemoryStorage>();
            builder.Services.AddSingleton<IChannelServiceClientFactory,SdkHttpFixtureTests.NoNetworkChannelFactory>();
            builder.AddAgent<TeamsRoutingAgent>();builder.Services.AddPublicChannelJwt(appId);
            builder.Services.PostConfigure<JwtBearerOptions>(JwtBearerDefaults.AuthenticationScheme,o=>
            {
                var metadata=new OpenIdConnectConfiguration{Issuer=AuthenticationConstants.BotFrameworkTokenIssuer};
                metadata.SigningKeys.Add(signingKey);o.ConfigurationManager=new StaticConfigurationManager<OpenIdConnectConfiguration>(metadata);
            });
            builder.Services.AddAuthentication().AddCookie(BrowserResetEndpoints.CookieScheme,o=>
            {o.Cookie.Name="fixture-browser";o.Cookie.SecurePolicy=CookieSecurePolicy.Always;o.Cookie.HttpOnly=true;o.SlidingExpiration=false;});
            builder.Services.AddAntiforgery(o=>{o.FormFieldName=BrowserResetEndpoints.FormToken;o.Cookie.SecurePolicy=CookieSecurePolicy.Always;});
            await using var app=builder.Build();
            app.UseAuthentication();app.UseAuthorization();
            app.MapPost("/api/messages",async(HttpRequest request,HttpResponse response,IAgentHttpAdapter adapter,
                Microsoft.Agents.Builder.IAgent agent,CancellationToken token)=>await adapter.ProcessAsync(request,response,agent,token))
                .RequireAuthorization(new Microsoft.AspNetCore.Authorization.AuthorizeAttribute{AuthenticationSchemes=JwtBearerDefaults.AuthenticationScheme});
            // Test-only sign-in; no such route exists in application source.
            app.MapPost("/fixture-login",async(HttpContext c)=>
            {
                var selected=c.Request.Query.ContainsKey("other")?Guid.NewGuid():actor;
                var identity=new ClaimsIdentity([new Claim("tid",tenant.ToString("D")),new Claim("oid",selected.ToString("D"))],
                    BrowserResetEndpoints.CookieScheme);
                await c.SignInAsync(BrowserResetEndpoints.CookieScheme,new ClaimsPrincipal(identity),
                    new AuthenticationProperties{ExpiresUtc=DateTimeOffset.UtcNow.AddMinutes(10)});
            });
            // Use a fixed trusted host in this fixture; requests carry the same Host.
            bool browserApproved=true;
            app.MapBrowserReset(new Uri("https://localhost/"),()=>browserApproved);
            await app.StartAsync(ct);
            try
            {
                using var handler=new HttpClientHandler{AllowAutoRedirect=false,UseCookies=false,UseProxy=false,
                    ServerCertificateCustomValidationCallback=(_,presented,_,_)=>presented is not null&&CryptographicOperations.FixedTimeEquals(presented.GetCertHash(HashAlgorithmName.SHA256),cert.GetCertHash(HashAlgorithmName.SHA256))};
                using var client=new HttpClient(handler){BaseAddress=new Uri(app.Urls.Single()),Timeout=TimeSpan.FromSeconds(10)};
                client.DefaultRequestHeaders.Host="localhost";
                string jwt=new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor{Issuer=AuthenticationConstants.BotFrameworkTokenIssuer,
                    Audience=appId.ToString("D"),IssuedAt=now.UtcDateTime.AddMinutes(-1),NotBefore=now.UtcDateTime.AddMinutes(-1),Expires=now.UtcDateTime.AddMinutes(5),
                    SigningCredentials=new SigningCredentials(signingKey,SecurityAlgorithms.RsaSha256)});
                async Task<string> Teams(string activity,string? text,object? value=null)
                {
                    using var request=new HttpRequestMessage(HttpMethod.Post,"/api/messages");
                    request.Headers.Authorization=new AuthenticationHeaderValue("Bearer",jwt);
                    var body=new{type="message",id=activity,channelId="msteams",from=new{id="fixture-actor",aadObjectId=actor},
                        recipient=new{id="fixture-bot"},conversation=new{id="fixture-chat",conversationType="personal",tenantId=tenant},
                        channelData=new{tenant=new{id=tenant}},deliveryMode="expectReplies",text,value};
                    request.Content=new StringContent(JsonSerializer.Serialize(body),Encoding.UTF8,"application/json");
                    using var response=await client.SendAsync(request,ct);Assert.Equal(HttpStatusCode.OK,response.StatusCode);
                    return await response.Content.ReadAsStringAsync(ct);
                }
                string initial=await Teams("fixture-reset","reset fixture-user");
                Assert.Contains("Secure password reset",initial);Assert.DoesNotContain("confirm_reset",initial);
                using var json=JsonDocument.Parse(initial);
                string? url=FindLink(json.RootElement);Assert.NotNull(url);
                var link=new Uri(url!);Assert.Equal("localhost",link.Host);Assert.Equal("https",link.Scheme);
                string id=link.AbsolutePath.Split('/')[^1];Assert.Equal(32,id.Length);Assert.Equal(0,session.Writes);
                // Channel bearer cannot authorize mutation endpoint without a cookie.
                using(var cross=new HttpRequestMessage(HttpMethod.Post,"/reset/"+id))
                {
                    cross.Headers.Authorization=new AuthenticationHeaderValue("Bearer",jwt);
                    cross.Content=new FormUrlEncodedContent(new Dictionary<string,string>{{"__RequestVerificationToken","bad"}});
                    using var denied=await client.SendAsync(cross,ct);Assert.Equal(HttpStatusCode.Forbidden,denied.StatusCode);
                }
                using var login=await client.PostAsync("/fixture-login",null,ct);Assert.Equal(HttpStatusCode.OK,login.StatusCode);
                string authCookie=login.Headers.GetValues("Set-Cookie").Single().Split(';')[0];
                client.DefaultRequestHeaders.TryAddWithoutValidation("Cookie",authCookie);
                using var get=await client.GetAsync("/reset/"+id,ct);Assert.Equal(HttpStatusCode.OK,get.StatusCode);
                Assert.Equal(0,session.Writes);
                // Browser cookie alone must not authorize channel endpoint.
                using(var denied=await client.PostAsync("/api/messages",new StringContent("{}",Encoding.UTF8,"application/json"),ct))
                    Assert.Equal(HttpStatusCode.Unauthorized,denied.StatusCode);
                string html=await get.Content.ReadAsStringAsync(ct);
                var match=Regex.Match(html,"name=\"__RequestVerificationToken\" value=\"([^\"]+)\"");
                Assert.True(match.Success);
                string token=WebUtility.HtmlDecode(match.Groups[1].Value);
                string csrfCookie=get.Headers.GetValues("Set-Cookie").Single().Split(';')[0];
                client.DefaultRequestHeaders.Remove("Cookie");
                client.DefaultRequestHeaders.TryAddWithoutValidation("Cookie",authCookie+"; "+csrfCookie);
                using var bad=await client.PostAsync("/reset/"+id,new FormUrlEncodedContent(new Dictionary<string,string>{{"__RequestVerificationToken","bad"}}),ct);
                Assert.Equal(HttpStatusCode.BadRequest,bad.StatusCode);Assert.Equal(0,session.Writes);
                async Task<HttpResponseMessage> Send()=>await client.PostAsync("/reset/"+id,
                    new FormUrlEncodedContent(new Dictionary<string,string>{{"__RequestVerificationToken",token}}),ct);
                using(var otherLogin=await client.PostAsync("/fixture-login?other=1",null,ct))
                {
                    Assert.Equal(HttpStatusCode.OK,otherLogin.StatusCode);
                    string otherCookie=otherLogin.Headers.GetValues("Set-Cookie").Single().Split(';')[0];
                    client.DefaultRequestHeaders.Remove("Cookie");
                    client.DefaultRequestHeaders.TryAddWithoutValidation("Cookie",otherCookie+"; "+csrfCookie);
                    using var wrongActor=await Send();Assert.Equal(HttpStatusCode.BadRequest,wrongActor.StatusCode);
                    Assert.Equal(0,session.Writes);
                    client.DefaultRequestHeaders.Remove("Cookie");
                    client.DefaultRequestHeaders.TryAddWithoutValidation("Cookie",authCookie+"; "+csrfCookie);
                }
                browserApproved=false;
                using(var revoked=await Send())Assert.Equal(HttpStatusCode.Forbidden,revoked.StatusCode);
                Assert.Equal(0,session.Writes);browserApproved=true;
                using var valid=await Send();Assert.Equal(HttpStatusCode.OK,valid.StatusCode);
                Assert.True(valid.Headers.CacheControl?.NoStore==true);
                Assert.Contains("frame-ancestors 'none'",valid.Headers.GetValues("Content-Security-Policy").Single());
                string reveal=await valid.Content.ReadAsStringAsync(ct);
                Assert.Contains("type=\"password\"",reveal);Assert.Contains("setTimeout(clear,30000)",reveal);
                Assert.Equal(1,session.Writes);
                using var duplicate=await Send();Assert.Equal(HttpStatusCode.Forbidden,duplicate.StatusCode);
                Assert.DoesNotContain("id=\"credential\"",await duplicate.Content.ReadAsStringAsync(ct));
                using var refresh=await client.GetAsync("/reset/"+id,ct);Assert.Equal(HttpStatusCode.Forbidden,refresh.StatusCode);
                Assert.Equal(1,session.Writes);
                string result=await Teams("fixture-result",null,new{action="cancel",operationId=id});
                Assert.Contains("Requested AD effect verified",result);
                Assert.Contains("Browser response sent",result);
                string status=await Teams("fixture-status","status fixture-user");
                Assert.Contains("Active Directory Account Status",status);
                // Check only Boolean to avoid placing even synthetic credential in failure logs.
                var passwordMatch=Regex.Match(reveal,"id=\"credential\"[^>]*value=\"([^\"]+)\"");
                Assert.True(passwordMatch.Success);
                string secret=WebUtility.HtmlDecode(passwordMatch.Groups[1].Value);
                Assert.True(secret.Length==16&&!initial.Contains(secret,StringComparison.Ordinal)&&
                    !result.Contains(secret,StringComparison.Ordinal)&&!status.Contains(secret,StringComparison.Ordinal));
                Assert.Equal(1,session.Writes);
            }
            finally{await app.StopAsync(CancellationToken.None);}
        }
        finally{System.IO.Directory.Delete(folder,true);}
    }
    private static string? FindLink(JsonElement e)
    {
        if(e.ValueKind==JsonValueKind.Object)
        {
            if(e.TryGetProperty("type",out var type)&&type.ValueKind==JsonValueKind.String&&type.GetString()=="Action.OpenUrl"&&
                e.TryGetProperty("url",out var url)&&url.ValueKind==JsonValueKind.String)return url.GetString();
            foreach(var p in e.EnumerateObject()){var found=FindLink(p.Value);if(found is not null)return found;}
        }
        else if(e.ValueKind==JsonValueKind.Array)
            foreach(var item in e.EnumerateArray()){var found=FindLink(item);if(found is not null)return found;}
        return null;
    }
}
