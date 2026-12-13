using System.Text;
using TeamsADBot.Core.Audit;
using Xunit;

namespace TeamsADBot.UnitTests;

public sealed class AuditCsvFilePolicyTests
{
    private const string Receipt="12345678901234567890123456789012";
    [Theory]
    [InlineData("../audit")]
    [InlineData("00000000000000000000000000000000")]
    [InlineData("report:stream")]
    public void InvalidReceiptRejected(string value)=>
        Assert.Throws<ArgumentException>(()=>AuditCsvFilePolicy.Name(value,false));
    [Fact]
    public void NamesAreFixedAndPendingSeparate()
    {
        Assert.Equal("audit-export-"+Receipt+".csv",AuditCsvFilePolicy.Name(Receipt,false));
        Assert.Equal("audit-export-"+Receipt+".csv.pending",AuditCsvFilePolicy.Name(Receipt,true));
    }
    [Fact]
    public void EncodingIsBoundedUtf8WithoutBom()
    {
        const string text="event_guid,outcome\r\n\"fixture\",\"NO_OP\"\r\n";
        Assert.Equal(Encoding.UTF8.GetBytes(text),AuditCsvFilePolicy.Encode(new(text,1,Receipt)));
        Assert.Throws<InvalidDataException>(()=>AuditCsvFilePolicy.Encode(new(text,1001,Receipt)));
        Assert.Throws<InvalidDataException>(()=>AuditCsvFilePolicy.Encode(new(new string('x',AuditCsvFilePolicy.MaximumBytes+1),1,Receipt)));
    }
    [Fact]
    public void ReportReadbackAndNoOverwrite()
    {
        string path=Path.Combine(Path.GetTempPath(),"teamsadbot-csv-file-"+Guid.NewGuid().ToString("N"));
        try
        {
            var bytes=AuditCsvFilePolicy.Encode(new("event_guid\r\n\"fixture\"\r\n",1,Receipt));
            using(var file=new FileStream(path,FileMode.CreateNew,FileAccess.ReadWrite,FileShare.None))
            {
                string hash=AuditCsvFilePolicy.WriteNewReport(file,bytes);
                BackupFilePolicy.VerifyCiphertext(file,bytes.Length,hash);
                Assert.Throws<InvalidOperationException>(()=>AuditCsvFilePolicy.WriteNewReport(file,[1]));
            }
            Assert.Equal(bytes,File.ReadAllBytes(path));
        }
        finally{File.Delete(path);}
    }
    [Fact]
    public void EmptyReportRejectedWithoutWriting()
    {
        string path=Path.Combine(Path.GetTempPath(),"teamsadbot-csv-file-"+Guid.NewGuid().ToString("N"));
        try
        {
            using var file=new FileStream(path,FileMode.CreateNew,FileAccess.ReadWrite,FileShare.None);
            Assert.Throws<InvalidDataException>(()=>AuditCsvFilePolicy.WriteNewReport(file,[]));
            Assert.Equal(0L,file.Length);
        }
        finally{File.Delete(path);}
    }
}
