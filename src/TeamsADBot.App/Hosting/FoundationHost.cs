using System.Net;
using System.Text.Encodings.Web;
using Microsoft.Agents.Builder;
using Microsoft.Agents.Hosting.AspNetCore;
using Microsoft.Agents.Storage;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Configuration;
using System.Net.Http;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Hosting.WindowsServices;
using TeamsADBot.App.Setup;
using TeamsADBot.Core.Configuration;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using TeamsADBot.App.Bot;

namespace TeamsADBot.App.Hosting;

// Deliberately closed auth scheme, not a production Microsoft token validator.
// P2 must replace it with verified channel auth and RBAC; no runtime bypass flag.
internal sealed class ClosedAuthenticationHandler(
    IOptionsMonitor<AuthenticationSchemeOptions> options,
    ILoggerFactory logger,
    UrlEncoder encoder) : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
{
    protected override Task<AuthenticateResult> HandleAuthenticateAsync() =>
        Task.FromResult(AuthenticateResult.NoResult());
}

internal static class FoundationHost
{
    public static async Task<int> RunAsync()
    {
        // Installed SCM service must pass protected local startup preflight
        // before any listener. The uninstalled smoke path remains inactive.
        var layout=LocalPreflight.Layout();
        bool installedImage=string.Equals(Environment.ProcessPath,layout.Executable,StringComparison.OrdinalIgnoreCase);
        bool installedService=WindowsServiceHelpers.IsWindowsService();
        WindowsReadOnlyRuntime? readOnly=null;
        if(installedService)
        {
            readOnly=WindowsReadOnlyRuntime.TryOpen(layout);
            if(!WindowsDisabledServiceStartup.TryVerify(layout))return 1;
        }
        else
        {
            if(installedImage||LocalPreflight.HasInstallFootprint())return 1;
            if(!TeamsADBot.Core.FixtureProbe.SqliteNativeSmoke())return 1;
        }
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions
        {
            Args = [], ContentRootPath = AppContext.BaseDirectory, EnvironmentName = Environments.Production
        });
        ((Microsoft.Extensions.Configuration.IConfigurationBuilder)builder.Configuration).Sources.Clear(); // No appsettings/env/command overrides in this inactive scaffold.
        builder.Logging.ClearProviders();
        builder.Host.UseWindowsService(o => o.ServiceName = "TeamsADBot");
        builder.WebHost.ConfigureKestrel(o =>
        {
            o.Listen(IPAddress.Loopback, 3978);
            o.Limits.MaxRequestBodySize = 256 * 1024;
            o.AddServerHeader = false;
        });
        builder.Services.AddHttpClient();
        builder.Services.AddSingleton<IStorage, MemoryStorage>();
        builder.AddAgentApplicationOptions();
        if(readOnly is not null)
        {
            builder.Configuration.AddInMemoryCollection(readOnly.SdkSettings());
            builder.Services.ConfigureHttpClientDefaults(b=>b.ConfigurePrimaryHttpMessageHandler(()=>
                new HttpClientHandler{AllowAutoRedirect=false,UseCookies=false,UseDefaultCredentials=false}));
            builder.Services.AddSingleton(readOnly);
            builder.AddAgent<ReadOnlyTeamsAgent>();
            builder.Services.AddPublicChannelJwt(readOnly.BotAppId);
            builder.Services.AddAuthorization(o=>o.AddPolicy("ReadOnlyChannel",p=>p.RequireAuthenticatedUser()));
        }
        else
        {
            builder.AddAgent<FoundationAgent>();
            builder.Services.AddAuthentication("FoundationClosed")
                .AddScheme<AuthenticationSchemeOptions, ClosedAuthenticationHandler>("FoundationClosed", _ => { });
            builder.Services.AddAuthorization(o => o.AddPolicy("FoundationClosed", p =>
            {
                p.AddAuthenticationSchemes("FoundationClosed");
                p.RequireAuthenticatedUser();
                p.RequireAssertion(_ => false);
            }));
        }
        var app = builder.Build();
        using var endpointProbe=new ClosedEndpointProbe();
        // Denied-route connectivity probe only; no new public route or auth bypass.
        if(installedService)app.Use((HttpContext context,RequestDelegate next)=>endpointProbe.ObserveRequest(context,()=>next(context)));
        app.UseAuthentication();
        app.UseAuthorization();
        app.MapPost("/api/messages", async (HttpRequest request, HttpResponse response,
            IAgentHttpAdapter adapter, IAgent agent, CancellationToken cancellationToken) =>
        {
            if(readOnly is not null&&!await readOnly.AllowRequestAsync(request,cancellationToken).ConfigureAwait(false))
            {response.StatusCode=StatusCodes.Status403Forbidden;return;}
            await adapter.ProcessAsync(request,response,agent,cancellationToken);
        }).RequireAuthorization(readOnly is null?"FoundationClosed":"ReadOnlyChannel");
        if(!installedService)
        {
            await app.RunAsync();
            return 0;
        }
        // SCM running alone is not application readiness. Only the installed
        // host, after successful StartAsync and a fresh protected preflight,
        // can append the process-bound local readiness receipt.
        await using(app)
        {
            await app.StartAsync();
            if(!WindowsDisabledServiceStartup.TryVerify(layout,recordReady:true))
            {
                await app.StopAsync();
                return 1;
            }
            // Only an actual installed service that passed protected readiness
            // starts the local derivative exporter. The smoke host never does.
            using var exportStop=CancellationTokenSource.CreateLinkedTokenSource(app.Lifetime.ApplicationStopping);
            var exportTask=Task.Run(()=>WindowsDailyAuditExport.RunAsync(layout,exportStop.Token));
            var managerTask=Task.Run(()=>WindowsManagerRuntime.RunAsync(layout,exportStop.Token,readOnly?.UnlockCommands));
            // A closed-endpoint approval is NEVER reused for a read-only bot.
            var tunnelTask=readOnly is not null?Task.Run(async ()=>{
                await readOnly.InitializeAsync(exportStop.Token).ConfigureAwait(false);
                await WindowsTunnelRuntime.RunAsync(layout,endpointProbe,exportStop.Token,readOnly).ConfigureAwait(false);
            }):
                WindowsReadOnlyRevision.Footprint(layout)?Task.CompletedTask:
                Task.Run(()=>WindowsTunnelRuntime.RunAsync(layout,endpointProbe,exportStop.Token));
            var activationTask=readOnly is null?Task.CompletedTask:Task.Run(()=>readOnly.PollActivationAsync(exportStop.Token));
            using var stopRegistration=exportStop.Token.Register(()=>readOnly?.Stop());
            try{await app.WaitForShutdownAsync();}
            finally
            {
                readOnly?.Stop();exportStop.Cancel();
                await Task.WhenAll(exportTask,managerTask,tunnelTask,activationTask);
            }
            return 0;
        }
    }
}
