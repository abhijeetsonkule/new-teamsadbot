using TeamsADBot.Core.Configuration;

namespace TeamsADBot.Core.Tunnel;

public enum FirstRunAgentSource { OfficialDownload, ExistingProtected }

public static class FirstRunAgentPath
{
    // Pure Windows lexical policy, followed by native fixed-drive, no-reparse
    // and ACL checks. Never expand environment variables or resolve aliases.
    public static FirstRunAgentSource Select(string path,string programRoot,string dataRoot)
    {
        ArgumentNullException.ThrowIfNull(path);
        if(path.Length is <8 or >259||!char.IsAsciiLetter(path[0])||path[1]!=':'||path[2]!='\\'||
            path[3..].Any(c=>char.IsControl(c)||c is ':' or '/' or '"' or '<' or '>' or '|' or '?' or '*' or '%' or '~'))
            throw new ArgumentException("AGENT_PATH_INVALID");
        var parts=path[3..].Split('\\');
        if(parts.Length<2||parts[^1]!="ngrok.exe"||parts.Any(InvalidPart))
            throw new ArgumentException("AGENT_PATH_INVALID");
        string program=programRoot.TrimEnd('\\'),data=dataRoot.TrimEnd('\\');
        if(string.Equals(path,program+@"\runtime\ngrok.exe",StringComparison.OrdinalIgnoreCase))
            return FirstRunAgentSource.OfficialDownload;
        if(path.StartsWith(program+"\\",StringComparison.OrdinalIgnoreCase)||
            path.StartsWith(data+"\\",StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("AGENT_PATH_INSTALL_ROOT");
        return FirstRunAgentSource.ExistingProtected;
    }
    private static bool InvalidPart(string part)
    {
        if(part.Length==0||char.IsWhiteSpace(part[0])||char.IsWhiteSpace(part[^1])||part.EndsWith('.'))return true;
        string name=part.Split('.')[0].ToUpperInvariant();
        return name is "CON" or "PRN" or "AUX" or "NUL" or "CONIN$" or "CONOUT$"||
            name.Length==4&&(name.StartsWith("COM",StringComparison.Ordinal)||name.StartsWith("LPT",StringComparison.Ordinal))&&
            (char.IsAsciiDigit(name[3])||name[3] is '¹' or '²' or '³');
    }
}
