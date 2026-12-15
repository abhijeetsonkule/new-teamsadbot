using System.Diagnostics;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Http;
using TeamsADBot.Core.Tunnel;

namespace TeamsADBot.App.Hosting;

// No extra public route and no credentials. The closed endpoint will return
// its one-time random response marker only to an in-flight random challenge,
// and only if the existing authorization middleware has denied the POST.
// A generic provider 401 or another host cannot satisfy the expected marker.
internal sealed class ClosedEndpointProbe:IDisposable
{
    private sealed record Challenge(string Request,string Response);
    private Challenge? active;
    private readonly HttpClient client=new(new HttpClientHandler{AllowAutoRedirect=false,UseCookies=false,UseDefaultCredentials=false})
        {Timeout=TimeSpan.FromSeconds(4)};
    private long lastSuccess;
    private int count;
    private bool verified;
    // Called only between owned children by the single supervisor. The
    // total probe budget does not reset on restart.
    internal void InvalidateChildProof(){verified=false;lastSuccess=0;Interlocked.Exchange(ref active,null);}
    internal Task ObserveRequest(HttpContext context,Func<Task> next)
    {
        var challenge=Volatile.Read(ref active);
        if(challenge is not null&&HttpMethods.IsPost(context.Request.Method)&&context.Request.Path=="/api/messages"&&
            context.Request.Headers.TryGetValue("X-TAB-Pilot",out var value)&&value.Count==1&&value[0]==challenge.Request)
        {
            context.Response.OnStarting(()=>{
                if(ReferenceEquals(Volatile.Read(ref active),challenge)&&context.Response.StatusCode is 401 or 403)
                {
                    context.Response.Headers["X-TAB-Pilot-Result"]=challenge.Response;
                    context.Response.Headers.CacheControl="no-store";
                }
                return Task.CompletedTask;
            });
        }
        return next();
    }
    // At most 20 network probes for one bounded pilot. A healthy observation
    // is cached for five minutes; process liveness is still polled every 5s.
    // No auto-retry inside the HTTP client or redirects to another endpoint.
    internal async Task<bool> CheckAsync(Uri origin,Func<bool> current,Action verifiedReceipt,CancellationToken ct)
    {
        if(!current()||!TunnelLaunchPolicy.IsAssignedOrigin(origin))return false;
        if(verified&&Stopwatch.GetElapsedTime(lastSuccess)<TimeSpan.FromMinutes(5))return true;
        if(++count>20)return false;
        verified=false;
        var challenge=new Challenge(Convert.ToHexString(RandomNumberGenerator.GetBytes(32)),Convert.ToHexString(RandomNumberGenerator.GetBytes(32)));
        if(Interlocked.CompareExchange(ref active,challenge,null) is not null)return false;
        try
        {
            using var req=new HttpRequestMessage(HttpMethod.Post,new Uri(origin,"/api/messages"));
            req.Headers.Add("X-TAB-Pilot",challenge.Request);
            req.Content=new StringContent("{}",System.Text.Encoding.UTF8,"application/json");
            using var result=await client.SendAsync(req,HttpCompletionOption.ResponseHeadersRead,ct).ConfigureAwait(false);
            if(result.StatusCode is not (HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden)||
                !result.Headers.TryGetValues("X-TAB-Pilot-Result",out var values)||!values.SequenceEqual(new[]{challenge.Response})||!current())
                return false;
            verifiedReceipt();
            if(!current())return false;
            lastSuccess=Stopwatch.GetTimestamp();verified=true;return true;
        }
        catch(Exception ex) when(ex is not OutOfMemoryException){return false;}
        finally{Interlocked.CompareExchange(ref active,null,challenge);}
    }
    public void Dispose(){Interlocked.Exchange(ref active,null);client.Dispose();}
}
