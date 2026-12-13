using System.Globalization;
using Microsoft.Data.Sqlite;

namespace TeamsADBot.Core.Audit;

public sealed partial class OperationLedger
{
    // Installer only: a trusted elevated caller must already have created
    // the protected zero-length file under exclusive installation ownership.
    // No path creation, migration, recovery or live service access here.
    public void InitializeFreshEmpty()
    {
        RequireProvisioningMode();
        RequireFreshFile(false);
        InitializeSchema(false);
        VerifyFreshEmpty();
    }

    private void RequireFreshFile(bool initialized)
    {
        var file=new FileInfo(path);
        if(!file.Exists||(file.Attributes&(FileAttributes.Directory|FileAttributes.ReparsePoint))!=0||
            (initialized?file.Length==0:file.Length!=0))
            throw new InvalidOperationException("AUDIT_FRESH_FILE_REQUIRED");
        foreach(string suffix in new[]{"-wal","-shm","-journal"})
            if(File.Exists(path+suffix)||System.IO.Directory.Exists(path+suffix))
                throw new InvalidOperationException("AUDIT_FRESH_SIDECAR_PRESENT");
    }

    public void VerifyFreshEmpty()
    {
        RequireProvisioningMode();
        RequireFreshFile(true);
        using(var db=Open())VerifyFreshSchema(db);
        RequireFreshFile(true);
    }

    private static void VerifyFreshSchema(SqliteConnection db)
    {
            using var cmd=db.CreateCommand();
            object? Scalar(string sql){cmd.CommandText=sql;return cmd.ExecuteScalar();}
            if(Convert.ToInt64(Scalar("PRAGMA user_version;"),CultureInfo.InvariantCulture)!=1||
                !string.Equals(Scalar("PRAGMA journal_mode;") as string,"wal",StringComparison.OrdinalIgnoreCase)||
                !string.Equals(Scalar("PRAGMA integrity_check;") as string,"ok",StringComparison.Ordinal))
                throw new InvalidDataException("AUDIT_FRESH_SCHEMA_INVALID");
            cmd.CommandText="PRAGMA foreign_key_check;";
            using(var reader=cmd.ExecuteReader())
                if(reader.Read())throw new InvalidDataException("AUDIT_FRESH_SCHEMA_INVALID");
            var tables=new HashSet<string>(StringComparer.Ordinal);
            cmd.CommandText="SELECT name FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite_%';";
            using(var reader=cmd.ExecuteReader())while(reader.Read())tables.Add(reader.GetString(0));
            if(!tables.SetEquals(new[]{"operations","activity_receipts","audit_events","audit_export_outbox"})||
                Convert.ToInt64(Scalar("SELECT count(*) FROM sqlite_schema WHERE type IN ('trigger','view');"),CultureInfo.InvariantCulture)!=0)
                throw new InvalidDataException("AUDIT_FRESH_SCHEMA_INVALID");
            foreach(string table in new[]{"operations","activity_receipts","audit_events","audit_export_outbox"})
                if(Convert.ToInt64(Scalar("SELECT count(*) FROM "+table+";"),CultureInfo.InvariantCulture)!=0)
                    throw new InvalidDataException("AUDIT_FRESH_NOT_EMPTY");
    }
}
