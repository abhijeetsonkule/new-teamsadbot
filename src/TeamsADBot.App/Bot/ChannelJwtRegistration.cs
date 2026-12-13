using Microsoft.Agents.Authentication;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.Tokens;

namespace TeamsADBot.App.Bot;

// Candidate registration only. The release FoundationHost remains unconditionally closed.
// Narrow public ABS issuer trust; additional legitimate channel token forms require
// verified Microsoft service identity and explicit review before activation.
internal static class ChannelJwtRegistration
{
    internal static IServiceCollection AddPublicChannelJwt(this IServiceCollection services, Guid botAppId)
    {
        if (botAppId == Guid.Empty) throw new ArgumentException("Bot app ID is required.", nameof(botAppId));
        services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
            .AddJwtBearer(options =>
            {
                options.MetadataAddress = AuthenticationConstants.PublicAzureBotServiceOpenIdMetadataUrl;
                options.RequireHttpsMetadata = true;
                options.SaveToken = false;
                options.IncludeErrorDetails = false;
                options.MapInboundClaims = false;
                options.TokenValidationParameters = new TokenValidationParameters
                {
                    ValidIssuer = AuthenticationConstants.BotFrameworkTokenIssuer,
                    ValidAudience = botAppId.ToString("D"),
                    ValidateIssuer = true,
                    ValidateAudience = true,
                    ValidateLifetime = true,
                    ValidateIssuerSigningKey = true,
                    RequireSignedTokens = true,
                    RequireExpirationTime = true,
                    ClockSkew = TimeSpan.FromMinutes(1),
                    ValidAlgorithms = [SecurityAlgorithms.RsaSha256]
                };
            });
        services.AddAuthorization();
        return services;
    }
}
