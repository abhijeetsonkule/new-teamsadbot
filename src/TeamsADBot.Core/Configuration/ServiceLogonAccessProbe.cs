namespace TeamsADBot.Core.Configuration;

public enum ExistingAccessResult { Allowed, Denied, Unavailable }
public sealed record ExistingAccessCheck(string Path,bool Directory,uint Rights,bool ExpectAllowed);

// Existing-object handle checks only. No create, truncate, delete, write,
// ACL change or process launch. Denial must be ERROR_ACCESS_DENIED, not an
// arbitrary IO failure. Actual SCM token and independent rights review remain.
public static class ServiceLogonAccessProbe
{
    public static IReadOnlyList<ExistingAccessCheck> Checks(InstallLayoutPlan layout)
    {
        ArgumentNullException.ThrowIfNull(layout);
        var checks=new List<ExistingAccessCheck>();
        void Add(string path,bool directory,uint rights,bool allow)=>checks.Add(new(path,directory,rights,allow));
        foreach(var dir in layout.Directories)
        {
            bool allowed=dir.Access!=InstallDirectoryAccess.AdministratorsOnly;
            Add(dir.Path,true,0x80000000,allowed); // GENERIC_READ
            foreach(uint right in new uint[]{2,4}) // ADD_FILE, ADD_SUBDIRECTORY
                Add(dir.Path,true,right,dir.Access==InstallDirectoryAccess.ServiceModify);
            foreach(uint right in new uint[]{0x40000,0x80000}) // WRITE_DAC, WRITE_OWNER
                Add(dir.Path,true,right,false);
            if(dir.Access!=InstallDirectoryAccess.ServiceModify)
                foreach(uint right in new uint[]{0x40,0x10000}) // DELETE_CHILD, DELETE
                    Add(dir.Path,true,right,false);
        }
        foreach(string file in new[]{layout.Executable,layout.Config,layout.EmergencyMarker})
        {
            Add(file,false,0x80000000,true);
            foreach(uint right in new uint[]{2,4,0x100,0x10000,0x40000,0x80000})
                Add(file,false,right,false);
        }
        Add(layout.Executable,false,0x20000000,true); // GENERIC_EXECUTE
        foreach(string file in new[]{layout.AuditDatabase,layout.AuditDatabase+"-wal",layout.AuditDatabase+"-shm"})
        {
            Add(file,false,0xC0000000,true); // GENERIC_READ | GENERIC_WRITE
            foreach(uint right in new uint[]{0x10000,0x40000,0x80000})
                Add(file,false,right,false);
        }
        return checks.AsReadOnly();
    }
    public static bool Verify(InstallLayoutPlan layout,Func<bool> currentIdentity,Func<ExistingAccessCheck,ExistingAccessResult> observe)
    {
        ArgumentNullException.ThrowIfNull(currentIdentity);ArgumentNullException.ThrowIfNull(observe);
        foreach(var check in Checks(layout))
        {
            if(!currentIdentity()||observe(check)!=(check.ExpectAllowed?ExistingAccessResult.Allowed:ExistingAccessResult.Denied))
                return false;
        }
        return currentIdentity();
    }
}
