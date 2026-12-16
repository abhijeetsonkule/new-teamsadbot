namespace TeamsADBot.Core.Configuration;

public enum InstallDirectoryAccess { ServiceRead, ServiceModify, AdministratorsOnly }
public sealed record InstallDirectory(string Path,InstallDirectoryAccess Access);

public sealed class InstallLayoutPlan
{
    public string ProgramRoot {get;}
    public string DataRoot {get;}
    public string Executable=>Path.Combine(ProgramRoot,"TeamsADBot.exe");
    public string AgentFolder=>Path.Combine(ProgramRoot,"runtime");
    public string Config=>Path.Combine(DataRoot,"config.enc");
    public string EmergencyMarker=>Path.Combine(DataRoot,"emergency-write-stop");
    public string AuditDatabase=>Path.Combine(DataRoot,"audit.db");
    public string ServiceCache=>Path.Combine(DataRoot,"runtime-cache","service");
    public string ServiceTemp=>Path.Combine(DataRoot,"runtime-cache","temp");
    public string BrowserKeyRing=>Path.Combine(DataRoot,"oidc-keys");
    public string TunnelLease=>Path.Combine(DataRoot,"state","tunnel.lease");
    public IReadOnlyList<InstallDirectory> Directories {get;}
    private InstallLayoutPlan(string program,string data)
    {
        ProgramRoot=Path.Combine(program,"TeamsADBot");DataRoot=Path.Combine(data,"TeamsADBot");
        var list=new List<InstallDirectory>
        {
            new(ProgramRoot,InstallDirectoryAccess.ServiceRead),
            new(AgentFolder,InstallDirectoryAccess.ServiceRead),
            new(DataRoot,InstallDirectoryAccess.ServiceRead),
            new(Path.Combine(DataRoot,"logs"),InstallDirectoryAccess.ServiceModify),
            new(Path.Combine(DataRoot,"diagnostics"),InstallDirectoryAccess.AdministratorsOnly),
            new(Path.Combine(DataRoot,"backups"),InstallDirectoryAccess.AdministratorsOnly),
            new(Path.Combine(DataRoot,"runtime-cache"),InstallDirectoryAccess.ServiceRead),
            new(ServiceCache,InstallDirectoryAccess.ServiceModify),
            new(ServiceTemp,InstallDirectoryAccess.ServiceModify),
            new(Path.Combine(DataRoot,"state"),InstallDirectoryAccess.ServiceModify)
        };
        // OIDC key ring is deliberately not created by disabled first-run setup.
        Directories=list.AsReadOnly();
    }
    public static InstallLayoutPlan Create(string programFiles,string programData)
    {
        string p=ValidateRoot(programFiles),d=ValidateRoot(programData);
        if(string.Equals(p,d,StringComparison.OrdinalIgnoreCase)||
            p.StartsWith(d+Path.DirectorySeparatorChar,StringComparison.OrdinalIgnoreCase)||
            d.StartsWith(p+Path.DirectorySeparatorChar,StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("INSTALL_ROOTS_OVERLAP");
        return new(p,d);
    }
    private static string ValidateRoot(string path)
    {
        if(!Path.IsPathFullyQualified(path)||path.StartsWith(@"\\",StringComparison.Ordinal)||
            path.IndexOfAny(['\0','\r','\n','"','='])>=0)
            throw new InvalidOperationException("INSTALL_ROOT_INVALID");
        string canonical=Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));
        if(!string.Equals(canonical,Path.TrimEndingDirectorySeparator(path),StringComparison.OrdinalIgnoreCase)||
            canonical==Path.GetPathRoot(canonical))throw new InvalidOperationException("INSTALL_ROOT_INVALID");
        return canonical;
    }

    // Registry REG_MULTI_SZ candidate; preserve unrelated entries exactly.
    // Do not modify machine-wide environment. Apply only after verified SCM
    // registration and before first service start, in a separate transaction.
    public string[] MergeServiceEnvironment(IEnumerable<string> existing)
    {
        var replacement=new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase)
        {
            ["DOTNET_BUNDLE_EXTRACT_BASE_DIR"]=ServiceCache,["TEMP"]=ServiceTemp,["TMP"]=ServiceTemp
        };
        var result=new List<string>();
        var seen=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach(string item in existing)
        {
            int split=item.IndexOf('=');
            if(split<=0||item.IndexOf('\0')>=0)throw new InvalidDataException("SCM_ENVIRONMENT_INVALID");
            string name=item[..split];
            if(name.Any(char.IsWhiteSpace)||name.Any(char.IsControl))throw new InvalidDataException("SCM_ENVIRONMENT_INVALID");
            if(replacement.ContainsKey(name))continue;
            if(!seen.Add(name))throw new InvalidDataException("SCM_ENVIRONMENT_DUPLICATE");
            result.Add(item);
        }
        result.AddRange(replacement.Select(x=>x.Key+"="+x.Value));
        return result.ToArray();
    }
}
