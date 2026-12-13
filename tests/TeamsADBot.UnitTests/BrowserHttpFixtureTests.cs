using System.Net;
using System.Net.Http;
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
    private sealed class Session(DirectoryAccount original):IBrowserResetSession
    {
        private DirectoryAccount account=original;
        public int Writes;
        public DirectoryAccount? ReadById(Guid id)=>id==account.ObjectId?account:null;
        public EffectivePasswordPolicy? ReadPolicy(DirectoryAccount a)=>EffectivePasswordPolicy.Create(16,true,10,PasswordPolicySource.DomainDefault,DateTimeOffset.UtcNow);
        public DispatchResult Reset(DirectoryAccount a,ReadOnlySpan<char> password,ResetModificationPlan p,Func<ResetDispatchEvidence> evidence)
        {Writes++;account=a with{PasswordLastSet=DateTimeOffset.UtcNow.ToFileTime()};return DispatchResult.Accepted;}
        public void Dispose(){}
    }
    [Fact]
    public async Task HttpsCookieAndAntiforgeryFixtureRevealsOnlyOnce()
    {
        using var timeout=new CancellationTokenSource(TimeSpan.FromSeconds(45));var ct=timeout.Token;
        using var rsa=RSA.Create(2048);
        var req=new CertificateRequest("CN=localhost",rsa,HashAlgorithmName.SHA256,RSASignaturePadding.Pkcs1);
        using var cert=req.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1),DateTimeOffset.UtcNow.AddHours(1));
        string folder=Path.Combine(Path.GetTempPath(),"teamsadbot-browser-http-"+Guid.NewGuid().ToString("N"));
        System.IO.Directory.CreateDirectory(folder);
        try
        {
            var now=DateTimeOffset.UtcNow;var tenant=Guid.NewGuid();var actor=Guid.NewGuid();var target=Guid.NewGuid();
            var account=new DirectoryAccount(target,"S-1-5-21-1-2-3-1001","fixture-user",
                "CN=Fixture,OU=Employees,DC=example,DC=invalid","dc.example.invalid",512,16,
                now.AddHours(-1).ToFileTime(),now.AddDays(-1).ToFileTime(),long.MaxValue,2,true,true,true,false,0);
            var ledger=new OperationLedger(Path.Combine(folder,"audit.db"));ledger.Initialize();
            var binding=new OperationBinding(tenant,actor,"fixture-chat",target,account.Sid,account.DcFqdn,1,MutationKind.ResetPassword);
            string id=Assert.IsType<string>(ledger.CreateConfirmation(binding,"fixture",now,AuditStatusSnapshot.From(account,now)));
            var policy=new BrowserRuntimePolicy(tenant,1,[new(tenant,actor,true,true,EngineerPermissions.Reset,1)],
                new(true,true,true,false,false,false),
                new("dc.example.invalid","S-1-5-21-1-2-3-1003",Guid.NewGuid(),new HashSet<string>(),new HashSet<Guid>(),null,true,true,true),
                _=>new(true,true,"S-1-5-21-1-2-3-1002",false),16);
            var session=new Session(account);
            var coordinator=new BrowserResetCoordinator(ledger,()=>policy,(_,_)=>session,TimeProvider.System);
            var builder=WebApplication.CreateBuilder(new WebApplicationOptions{Args=[],EnvironmentName=Environments.Production});
            builder.Logging.ClearProviders();
            builder.WebHost.ConfigureKestrel(o=>o.Listen(IPAddress.Loopback,0,listen=>listen.UseHttps(cert)));
            builder.Services.AddSingleton(coordinator);
            builder.Services.AddAuthentication().AddCookie(BrowserResetEndpoints.CookieScheme,o=>
            {o.Cookie.Name="fixture-browser";o.Cookie.SecurePolicy=CookieSecurePolicy.Always;o.Cookie.HttpOnly=true;o.SlidingExpiration=false;});
            builder.Services.AddAntiforgery(o=>{o.FormFieldName=BrowserResetEndpoints.FormToken;o.Cookie.SecurePolicy=CookieSecurePolicy.Always;});
            await using var app=builder.Build();
            app.UseAuthentication();
            // Test-only sign-in; no such route exists in application source.
            app.MapPost("/fixture-login",async(HttpContext c)=>
            {
                var identity=new ClaimsIdentity([new Claim("tid",tenant.ToString("D")),new Claim("oid",actor.ToString("D"))],
                    BrowserResetEndpoints.CookieScheme);
                await c.SignInAsync(BrowserResetEndpoints.CookieScheme,new ClaimsPrincipal(identity),
                    new AuthenticationProperties{ExpiresUtc=DateTimeOffset.UtcNow.AddMinutes(10)});
            });
            // Use a fixed trusted host in this fixture; requests carry the same Host.
            app.MapBrowserReset(new Uri("https://fixture.invalid/"));
            await app.StartAsync(ct);
            try
            {
                using var handler=new HttpClientHandler{AllowAutoRedirect=false,UseCookies=false,
                    ServerCertificateCustomValidationCallback=(_,presented,_,_)=>presented?.GetCertHashString()==cert.GetCertHashString()};
                using var client=new HttpClient(handler){BaseAddress=new Uri(app.Urls.Single()),Timeout=TimeSpan.FromSeconds(10)};
                client.DefaultRequestHeaders.Host="fixture.invalid";
                using var login=await client.PostAsync("/fixture-login",null,ct);Assert.Equal(HttpStatusCode.OK,login.StatusCode);
                string authCookie=login.Headers.GetValues("Set-Cookie").Single().Split(';')[0];
                client.DefaultRequestHeaders.TryAddWithoutValidation("Cookie",authCookie);
                using var get=await client.GetAsync("/reset/"+id,ct);Assert.Equal(HttpStatusCode.OK,get.StatusCode);
                Assert.Equal(0,session.Writes);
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
            }
            finally{await app.StopAsync(CancellationToken.None);}
        }
        finally{System.IO.Directory.Delete(folder,true);}
    }
}
