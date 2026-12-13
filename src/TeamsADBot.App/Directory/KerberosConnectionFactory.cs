using System.DirectoryServices.Protocols;
using System.Net;
using System.Security.Principal;
using TeamsADBot.Core.Configuration;

namespace TeamsADBot.App.Directory;

// No caller is wired into the inactive host. Local gate and SID evidence must be
// supplied by validated protected configuration, never HTTP/Teams input.
internal sealed record ApprovedDirectoryEndpoint(string Fqdn, string BaseDn, string ServiceSid,
    bool TransportPolicyApproved, bool WritableDcApproved);

internal static class KerberosConnectionFactory
{
    internal static LdapConnection OpenReadOnlySession(ApprovedDirectoryEndpoint endpoint)
    {
        if (!endpoint.TransportPolicyApproved || !endpoint.WritableDcApproved ||
            string.IsNullOrWhiteSpace(endpoint.Fqdn) ||
            Uri.CheckHostName(endpoint.Fqdn) != UriHostNameType.Dns ||
            !endpoint.Fqdn.Contains('.') || endpoint.Fqdn.EndsWith('.') ||
            IPAddress.TryParse(endpoint.Fqdn, out _) || string.IsNullOrWhiteSpace(endpoint.BaseDn))
            throw new InvalidOperationException("DIRECTORY_ENDPOINT_NOT_APPROVED");

        using var identity = WindowsIdentity.GetCurrent();
        if (identity.User is null || identity.IsSystem ||
            !identity.User.Value.Equals(endpoint.ServiceSid, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("SERVICE_IDENTITY_MISMATCH");

        return OpenValidated(endpoint.Fqdn,endpoint.BaseDn);
    }

    // Explicitly user-invoked preliminary wizard read. This method never
    // provides service-context or deployment approval and cannot write.
    internal static LdapConnection OpenPreliminaryWizardSession(SetupDirectoryCandidate selected)
    {
        if(SetupDirectoryCandidate.Create(selected.DomainFqdn,selected.DcFqdn)!=selected)
            throw new InvalidOperationException("WIZARD_DC_INVALID");
        using var identity=WindowsIdentity.GetCurrent();
        if(identity.User is null||identity.IsSystem||identity.IsAnonymous||!identity.IsAuthenticated)
            throw new InvalidOperationException("WIZARD_IDENTITY_INVALID");
        return OpenValidated(selected.DcFqdn,selected.BaseDn);
    }

    private static LdapConnection OpenValidated(string fqdn,string baseDn)
    {
        var connection = new LdapConnection(new LdapDirectoryIdentifier(fqdn, 389, true, false))
        {
            AuthType = AuthType.Kerberos,
            Timeout = TimeSpan.FromSeconds(10),
            AutoBind = false
        };
        try
        {
            var options = connection.SessionOptions;
            options.ProtocolVersion = 3;
            options.SecureSocketLayer = false;
            options.ReferralChasing = ReferralChasingOptions.None;
            options.Signing = true;
            options.Sealing = true;
            options.AutoReconnect = false;
            connection.Bind();
            if (!options.Signing || !options.Sealing || connection.AuthType != AuthType.Kerberos)
                throw new InvalidOperationException("KERBEROS_OPTIONS_MISMATCH");
            var request = new SearchRequest("", "(objectClass=*)", SearchScope.Base,
                "dnsHostName", "defaultNamingContext", "isSynchronized", "supportedCapabilities")
            {
                TimeLimit = TimeSpan.FromSeconds(10), SizeLimit = 1
            };
            var response = (SearchResponse)connection.SendRequest(request);
            if (response.Entries.Count != 1)
                throw new InvalidOperationException("ROOTDSE_UNAVAILABLE");
            var entry = response.Entries[0];
            static string? Single(SearchResultEntry e, string name)
            {
                var a = e.Attributes[name];
                return a is not null && a.Count == 1 ? a.GetValues(typeof(string))[0] as string : null;
            }
            var capabilities = entry.Attributes["supportedCapabilities"]?.GetValues(typeof(string));
            if (!string.Equals(Single(entry, "dnsHostName"), fqdn, StringComparison.OrdinalIgnoreCase) ||
                !string.Equals(Single(entry, "defaultNamingContext"), baseDn, StringComparison.OrdinalIgnoreCase) ||
                !string.Equals(Single(entry, "isSynchronized"), "TRUE", StringComparison.OrdinalIgnoreCase) ||
                capabilities is null || !capabilities.Contains("1.2.840.113556.1.4.800") ||
                capabilities.Contains("1.2.840.113556.1.4.1920"))
                throw new InvalidOperationException("ROOTDSE_MISMATCH");
            // Writable status still requires independent approved DC evidence.
            // Flag readback is not proof of negotiated key length.
            return connection;
        }
        catch
        {
            connection.Dispose();
            throw;
        }
    }
}
