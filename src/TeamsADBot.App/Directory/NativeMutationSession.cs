using System.DirectoryServices.Protocols;
using System.Security.Cryptography;
using System.Runtime.InteropServices;
using System.Text;
using TeamsADBot.Core.Audit;
using TeamsADBot.Core.Directory;

namespace TeamsADBot.App.Directory;

// Isolated, internal candidate. No registration in the inactive host. Future
// wiring must supply authenticated current authorization and protected approval
// state; the fixture coordinator must not be used as a browser handover.
internal sealed class NativeMutationSession : IDirectoryMutationSession, IDisposable
{
    private readonly ApprovedReadScope scope;
    private readonly NativeDirectoryReader reader;
    private readonly LdapConnection ldap;
    private readonly OperationLedger ledger;
    private readonly OperationBinding binding;
    private readonly string operationId;
    private readonly Func<(OperatorIdentity Actor,TargetPolicy Policy,bool Approved)> authorize;
    private readonly TimeProvider clock;
    private readonly bool policyReadRightsVerified;
    private int dispatched;

    internal NativeMutationSession(ApprovedReadScope scope,OperationLedger ledger,OperationBinding binding,
        string operationId,Func<(OperatorIdentity Actor,TargetPolicy Policy,bool Approved)> authorize,
        TimeProvider clock,bool policyReadRightsVerified)
    {
        // Session construction itself is a local, approved read operation.
        this.scope=scope;this.ledger=ledger;this.binding=binding;this.operationId=operationId;
        this.authorize=authorize;this.clock=clock;this.policyReadRightsVerified=policyReadRightsVerified;
        if(!string.Equals(scope.Endpoint.Fqdn,binding.DcFqdn,StringComparison.OrdinalIgnoreCase) ||
            !authorize().Approved) throw new InvalidOperationException("NATIVE_OPERATION_NOT_APPROVED");
        reader=new NativeDirectoryReader(scope);
        ldap=KerberosConnectionFactory.OpenReadOnlySession(scope.Endpoint);
    }

    public DirectoryAccount? ReadById(Guid objectId) =>
        objectId==binding.TargetId?reader.ReadById(ldap,objectId,CancellationToken.None):null;

    internal EffectivePasswordPolicy? ReadPolicy(DirectoryAccount target)=>
        NativePasswordPolicyReader.Read(ldap,scope,target,policyReadRightsVerified,clock.GetUtcNow());

    private DirectoryAccount? Revalidate(DirectoryAccount expected,MutationKind kind)
    {
        if(binding.Action!=kind || expected.ObjectId!=binding.TargetId ||
            !string.Equals(expected.Sid,binding.TargetSid,StringComparison.Ordinal) ||
            !string.Equals(expected.DcFqdn,binding.DcFqdn,StringComparison.OrdinalIgnoreCase) ||
            Volatile.Read(ref dispatched)!=0) return null;
        var now=clock.GetUtcNow();
        var approval=authorize();
        if(!approval.Approved || !ledger.HasExecutingIntent(operationId,binding,now)) return null;
        var fresh=ReadById(binding.TargetId);
        if(fresh is null || fresh!=expected || !TargetGuard.Allows(fresh,approval.Actor,approval.Policy,
            kind==MutationKind.Unlock?DirectoryAction.Unlock:DirectoryAction.Reset,now)) return null;
        return fresh;
    }

    public DispatchResult Unlock(DirectoryAccount current)
    {
        var fresh=Revalidate(current,MutationKind.Unlock);
        if(fresh is null || AccountStatus.From(fresh,clock.GetUtcNow()).Locked!=true)
            return DispatchResult.Rejected;
        var request=new ModifyRequest(fresh.DistinguishedName,DirectoryAttributeOperation.Replace,"lockoutTime","0");
        return SendOnce(request);
    }

    // Intentionally unavailable until P3 implements same-actor browser handover
    // and flags/approval binding. Do not connect the synthetic reset coordinator
    // to real AD and silently discard a newly set password.
    public DispatchResult ResetPassword(DirectoryAccount current,ReadOnlySpan<char> password)
    {
        _=current; _=password;
        return DispatchResult.Rejected;
    }

    // Request construction only; not called by any live or public path.
    // The caller must clear the returned byte buffer after the library call;
    // managed/library internal copies cannot be guaranteed erased.
    internal static byte[] EncodeResetValue(ReadOnlySpan<char> password)
    {
        if(password.Length is <16 or >64 || password.Contains('"') || password.Contains('\0'))
            throw new ArgumentException("INVALID_GENERATED_PASSWORD");
        var quoted=new char[password.Length+2];
        try
        {
            quoted[0]='"';quoted[^1]='"';password.CopyTo(quoted.AsSpan(1));
            return Encoding.Unicode.GetBytes(quoted);
        }
        finally {CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(quoted.AsSpan()));}
    }

    private DispatchResult SendOnce(ModifyRequest request)
    {
        if(!authorize().Approved || !ledger.HasExecutingIntent(operationId,binding,clock.GetUtcNow()) ||
            Interlocked.Exchange(ref dispatched,1)!=0) return DispatchResult.Rejected;
        try
        {
            var response=(ModifyResponse)ldap.SendRequest(request);
            return response.ResultCode==ResultCode.Success?DispatchResult.Accepted:DispatchResult.Unknown;
        }
        catch(DirectoryOperationException ex) when(ex.Response is ModifyResponse response &&
            response.ResultCode is ResultCode.InsufficientAccessRights or ResultCode.ConstraintViolation or
            ResultCode.UnwillingToPerform or ResultCode.NoSuchObject)
        {return DispatchResult.Rejected;}
        catch {return DispatchResult.Unknown;}
    }
    public void Dispose()=>ldap.Dispose();
}
