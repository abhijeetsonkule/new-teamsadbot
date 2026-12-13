using System.DirectoryServices.Protocols;
using System.Globalization;
using System.Security.Principal;
using TeamsADBot.Core.Directory;

namespace TeamsADBot.App.Directory;

// Construct only from validated local protected configuration. Neither this class
// nor its connection factory is registered in the inactive application host.
internal sealed record ApprovedReadScope(ApprovedDirectoryEndpoint Endpoint, string DomainSid,
    IReadOnlyList<string> EmployeeOus, IReadOnlySet<string> ExcludedGroupSids,
    bool MembershipReadRightsVerified, bool PrivilegeInventoryVerified);

internal sealed class NativeDirectoryReader : IDirectoryReader
{
    private readonly ApprovedReadScope scope;
    private static readonly string[] IdentityAttributes = ["objectGUID","objectSid","distinguishedName","sAMAccountName","userPrincipalName"];
    private static readonly string[] SnapshotAttributes = [..IdentityAttributes,"objectClass","objectCategory",
        "userAccountControl","msDS-User-Account-Control-Computed","lockoutTime","pwdLastSet",
        "accountExpires","badPwdCount","adminCount","primaryGroupID","tokenGroups","sIDHistory"];

    internal NativeDirectoryReader(ApprovedReadScope scope)
    {
        if (!DirectoryMembership.IsDomainSid(scope.DomainSid) || scope.EmployeeOus.Count is < 1 or > 16 ||
            !scope.EmployeeOus.All(x=>DistinguishedNameScope.IsEmployeeOuUnderDomain(x,scope.Endpoint.BaseDn)) ||
            !scope.MembershipReadRightsVerified || !scope.PrivilegeInventoryVerified)
            throw new InvalidOperationException("DIRECTORY_SCOPE_NOT_APPROVED");
        this.scope=scope with { EmployeeOus=scope.EmployeeOus.ToArray(),
            ExcludedGroupSids=new HashSet<string>(scope.ExcludedGroupSids,StringComparer.Ordinal) };
    }

    public Task<DirectoryAccount?> FindExactAsync(string samAccountName, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        string input=samAccountName.Trim();
        bool upn=input.Contains('@');
        string filter=upn?ExactLdapFilter.ForUpn(input):ExactLdapFilter.ForSamAccountName(input);
        using var ldap=KerberosConnectionFactory.OpenReadOnlySession(scope.Endpoint);
        var account=Find(ldap,filter,e=>string.Equals(Text(e,upn?"userPrincipalName":"sAMAccountName"),input,StringComparison.OrdinalIgnoreCase),cancellationToken);
        cancellationToken.ThrowIfCancellationRequested();
        return Task.FromResult(account);
    }

    internal DirectoryAccount? ReadById(Guid id, CancellationToken ct)
    {
        if(id==Guid.Empty) return null;
        ct.ThrowIfCancellationRequested();
        using var ldap=KerberosConnectionFactory.OpenReadOnlySession(scope.Endpoint);
        return ReadById(ldap,id,ct);
    }

    internal DirectoryAccount? ReadById(LdapConnection ldap, Guid id, CancellationToken ct)
    {
        if(id==Guid.Empty) return null;
        ct.ThrowIfCancellationRequested();
        return Find(ldap,"(&(objectCategory=person)(objectClass=user)(objectGUID="+Octets(id.ToByteArray())+"))",
            e=>GuidValue(e)==id,ct);
    }

    private DirectoryAccount? Find(LdapConnection ldap,string filter,Func<SearchResultEntry,bool> exact,CancellationToken ct)
    {
        SearchResultEntry? match=null;
        foreach(string ou in scope.EmployeeOus)
        {
            ct.ThrowIfCancellationRequested();
            var search=new SearchRequest(ou,filter,SearchScope.Subtree,IdentityAttributes)
                {SizeLimit=2,TimeLimit=TimeSpan.FromSeconds(10)};
            SearchResponse response;
            try {response=(SearchResponse)ldap.SendRequest(search);}
            catch(DirectoryOperationException ex) when(ex.Response?.ResultCode==ResultCode.SizeLimitExceeded){return null;}
            if(response.References.Count!=0 || response.Entries.Count>1) return null;
            if(response.Entries.Count==0) continue;
            var entry=response.Entries[0];
            if(!exact(entry) || !InScope(entry.DistinguishedName) ||
                !DistinguishedNameScope.IsWithin(entry.DistinguishedName,ou)) return null;
            if(match is not null)
            {
                // Overlapping approved OUs may return the same immutable entry.
                if(GuidValue(match)==null || GuidValue(match)!=GuidValue(entry) ||
                    Sid(match,"objectSid")!=Sid(entry,"objectSid")) return null;
            }
            else match=entry;
        }
        if(match is null || GuidValue(match) is not Guid objectId || Sid(match,"objectSid") is not string objectSid)
            return null;
        ct.ThrowIfCancellationRequested();
        // tokenGroups is a constructed attribute; request on a BASE read.
        var snapshotRequest=new SearchRequest(match.DistinguishedName,"(objectClass=user)",SearchScope.Base,SnapshotAttributes)
            {SizeLimit=1,TimeLimit=TimeSpan.FromSeconds(10)};
        var snapshot=(SearchResponse)ldap.SendRequest(snapshotRequest);
        if(snapshot.References.Count!=0 || snapshot.Entries.Count!=1) return null;
        var e=snapshot.Entries[0];
        if(GuidValue(e)!=objectId || Sid(e,"objectSid")!=objectSid || !InScope(e.DistinguishedName) || !exact(e)) return null;
        var sam=Text(e,"sAMAccountName");
        if(string.IsNullOrWhiteSpace(sam)) return null;
        var classes=e.Attributes["objectClass"]?.GetValues(typeof(string)).OfType<string>().ToArray()??[];
        var uac=Int(e,"userAccountControl");
        bool human=classes.Contains("user",StringComparer.OrdinalIgnoreCase) &&
            !classes.Any(x=>x.Equals("computer",StringComparison.OrdinalIgnoreCase) ||
                x.Equals("msDS-ManagedServiceAccount",StringComparison.OrdinalIgnoreCase) ||
                x.Equals("msDS-GroupManagedServiceAccount",StringComparison.OrdinalIgnoreCase)) &&
            uac.HasValue && (uac.Value & 0x0200)!=0 && (uac.Value & 0x3800)==0 && !sam.EndsWith('$');
        uint? primary=uint.TryParse(Text(e,"primaryGroupID"),NumberStyles.None,CultureInfo.InvariantCulture,out uint p)?p:null;
        var groupAttribute=e.Attributes["tokenGroups"];
        List<string>? groups=groupAttribute is null?null:new();
        if(groupAttribute is not null)
            foreach(byte[] raw in groupAttribute.GetValues(typeof(byte[])))
            {
                try {groups!.Add(new SecurityIdentifier(raw,0).Value);}
                catch(ArgumentException){return null;}
            }
        bool hasHistory=e.Attributes["sIDHistory"] is {Count:>0};
        // Reject ranged/partial constructed membership instead of accepting incomplete data.
        if(e.Attributes.AttributeNames.Cast<string>().Any(x=>x.StartsWith("tokenGroups;",StringComparison.OrdinalIgnoreCase) ||
            x.StartsWith("sIDHistory;",StringComparison.OrdinalIgnoreCase))) return null;
        bool primaryResolved=primary.HasValue && ResolvePrimary(ldap,primary.Value);
        var membership=DirectoryMembership.Evaluate(objectSid,scope.DomainSid,primary,groups,primaryResolved,hasHistory,
            scope.MembershipReadRightsVerified && scope.PrivilegeInventoryVerified,scope.ExcludedGroupSids);
        int? admin=e.Attributes["adminCount"] is null?0:Int(e,"adminCount");
        return new DirectoryAccount(objectId,objectSid,sam,e.DistinguishedName,scope.Endpoint.Fqdn,
            uac,Int(e,"msDS-User-Account-Control-Computed"),Long(e,"lockoutTime"),Long(e,"pwdLastSet"),
            Long(e,"accountExpires"),Int(e,"badPwdCount"),human,membership.Complete,true,membership.Protected,admin);
    }

    private bool ResolvePrimary(LdapConnection ldap,uint rid)
    {
        var sid=new SecurityIdentifier(scope.DomainSid+"-"+rid.ToString(CultureInfo.InvariantCulture));
        var bytes=new byte[sid.BinaryLength]; sid.GetBinaryForm(bytes,0);
        var request=new SearchRequest(scope.Endpoint.BaseDn,"(&(objectClass=group)(objectSid="+Octets(bytes)+"))",
            SearchScope.Subtree,"objectSid"){SizeLimit=2,TimeLimit=TimeSpan.FromSeconds(10)};
        var r=(SearchResponse)ldap.SendRequest(request);
        return r.References.Count==0 && r.Entries.Count==1 && Sid(r.Entries[0],"objectSid")==sid.Value;
    }
    private bool InScope(string dn)=>scope.EmployeeOus.Any(ou=>DistinguishedNameScope.IsWithin(dn,ou));
    private static string Octets(byte[] bytes)=>string.Concat(bytes.Select(b=>"\\"+b.ToString("x2",CultureInfo.InvariantCulture)));
    private static string? Text(SearchResultEntry e,string name)
    {
        var a=e.Attributes[name];return a is {Count:1}?a.GetValues(typeof(string))[0] as string:null;
    }
    private static int? Int(SearchResultEntry e,string name)=>int.TryParse(Text(e,name),NumberStyles.Integer,CultureInfo.InvariantCulture,out int n)?n:null;
    private static long? Long(SearchResultEntry e,string name)=>long.TryParse(Text(e,name),NumberStyles.Integer,CultureInfo.InvariantCulture,out long n)?n:null;
    private static Guid? GuidValue(SearchResultEntry e)
    {
        var a=e.Attributes["objectGUID"];return a is {Count:1} && a.GetValues(typeof(byte[]))[0] is byte[] {Length:16} b?new Guid(b):null;
    }
    private static string? Sid(SearchResultEntry e,string name)
    {
        var a=e.Attributes[name];if(a is not {Count:1})return null;
        try {return a.GetValues(typeof(byte[]))[0] is byte[] b?new SecurityIdentifier(b,0).Value:null;}
        catch(ArgumentException){return null;}
    }
}
