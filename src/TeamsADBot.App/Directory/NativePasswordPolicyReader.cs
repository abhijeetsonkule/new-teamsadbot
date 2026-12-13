using System.DirectoryServices.Protocols;
using System.Globalization;
using TeamsADBot.Core.Directory;

namespace TeamsADBot.App.Directory;

// All reads run on the already authenticated selected DC. An absent PSO can
// represent domain default only when the administrator has verified read rights.
internal static class NativePasswordPolicyReader
{
    internal static EffectivePasswordPolicy? Read(LdapConnection ldap, ApprovedReadScope scope,
        DirectoryAccount target, bool policyReadRightsVerified, DateTimeOffset now)
    {
        if(!policyReadRightsVerified || !target.ClassificationComplete || !target.ApprovedEmployeeOu ||
            !scope.EmployeeOus.Any(ou=>DistinguishedNameScope.IsWithin(target.DistinguishedName,ou)) ||
            !string.Equals(target.DcFqdn,scope.Endpoint.Fqdn,StringComparison.OrdinalIgnoreCase))
            return null;
        var user=Base(ldap,target.DistinguishedName,"(objectClass=user)","objectGUID","msDS-ResultantPSO");
        if(user is null || user.Attributes["objectGUID"] is not {Count:1} g ||
            g.GetValues(typeof(byte[]))[0] is not byte[] {Length:16} raw || new Guid(raw)!=target.ObjectId ||
            user.Attributes.AttributeNames.Cast<string>().Any(x=>x.StartsWith("msDS-ResultantPSO;",StringComparison.OrdinalIgnoreCase))) return null;

        var resultant=user.Attributes["msDS-ResultantPSO"];
        if(resultant is not null)
        {
            var dn=Text(user,"msDS-ResultantPSO");
            if(dn is null || !DistinguishedNameScope.IsWithin(dn,scope.Endpoint.BaseDn)) return null;
            var pso=Base(ldap,dn,"(objectClass=msDS-PasswordSettings)",
                "msDS-MinimumPasswordLength","msDS-PasswordComplexityEnabled","msDS-PasswordHistoryLength");
            if(pso is null) return null;
            bool? complex=bool.TryParse(Text(pso,"msDS-PasswordComplexityEnabled"),out bool b)?b:null;
            return EffectivePasswordPolicy.Create(Number(pso,"msDS-MinimumPasswordLength"),complex,
                Number(pso,"msDS-PasswordHistoryLength"),PasswordPolicySource.FineGrained,now);
        }

        var domain=Base(ldap,scope.Endpoint.BaseDn,"(objectClass=domainDNS)","minPwdLength","pwdProperties","pwdHistoryLength");
        if(domain is null) return null;
        var properties=Number(domain,"pwdProperties");
        return EffectivePasswordPolicy.Create(Number(domain,"minPwdLength"),
            properties is >=0?(properties.Value&1)!=0:null,Number(domain,"pwdHistoryLength"),PasswordPolicySource.DomainDefault,now);
    }

    private static SearchResultEntry? Base(LdapConnection ldap,string dn,string filter,params string[] attrs)
    {
        var request=new SearchRequest(dn,filter,SearchScope.Base,attrs){SizeLimit=1,TimeLimit=TimeSpan.FromSeconds(10)};
        var response=(SearchResponse)ldap.SendRequest(request);
        return response.References.Count==0 && response.Entries.Count==1?response.Entries[0]:null;
    }
    private static string? Text(SearchResultEntry e,string name)
    {
        var a=e.Attributes[name];return a is {Count:1}?a.GetValues(typeof(string))[0] as string:null;
    }
    private static int? Number(SearchResultEntry e,string name)=>
        int.TryParse(Text(e,name),NumberStyles.None,CultureInfo.InvariantCulture,out int n)?n:null;
}
