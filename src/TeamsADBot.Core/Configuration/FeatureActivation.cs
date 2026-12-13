namespace TeamsADBot.Core.Configuration;

// Trusted local approval state only. Never deserialize these booleans from a
// Teams activity, browser form or other public request.
public sealed record ActivationEvidence(bool ConfigurationValidated,bool ProtectedAclVerified,
    bool ServiceIdentityVerified,bool KerberosPolicyApproved,bool ScopeInventoryVerified,
    bool AuditReady,bool TenantBindingVerified,bool ChannelAcceptanceVerified,
    bool UnlockDelegationVerified,bool ResetDelegationVerified,bool BrowserHandoverVerified,
    bool ProviderDataPathApproved,bool EmergencyStop);

public sealed record RequestedFeatures(bool ReadOnlyEnabled=false,bool UnlockEnabled=false,bool ResetEnabled=false);

public sealed record EffectiveFeatures(bool Status,bool Unlock,bool Reset)
{
    // Production activation must additionally consult the durable local stop latch.
    public static EffectiveFeatures Evaluate(RequestedFeatures requested,ActivationEvidence evidence,EmergencyWriteLatch emergency)=>
        Evaluate(requested,evidence with{EmergencyStop=evidence.EmergencyStop||emergency.IsStopped()});

    public static EffectiveFeatures Evaluate(RequestedFeatures requested,ActivationEvidence evidence)
    {
        bool common=evidence.ConfigurationValidated && evidence.ProtectedAclVerified &&
            evidence.ServiceIdentityVerified && evidence.KerberosPolicyApproved &&
            evidence.ScopeInventoryVerified && evidence.AuditReady &&
            evidence.TenantBindingVerified && evidence.ChannelAcceptanceVerified;
        bool status=common && requested.ReadOnlyEnabled;
        bool unlock=status && !evidence.EmergencyStop && requested.UnlockEnabled && evidence.UnlockDelegationVerified;
        bool reset=status && !evidence.EmergencyStop && requested.ResetEnabled && evidence.ResetDelegationVerified &&
            evidence.BrowserHandoverVerified && evidence.ProviderDataPathApproved;
        return new(status,unlock,reset);
    }
}
