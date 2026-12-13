from pathlib import Path
import re, sqlite3, xml.etree.ElementTree as ET
root=Path(__file__).resolve().parents[1]
xmls=[*root.rglob('*.csproj'), *root.rglob('*.props'), *root.rglob('*.manifest')]
for p in xmls: ET.parse(p)
print(f'PASS: XML parses ({len(xmls)} files)')
apps=[p for p in root.rglob('*.csproj') if ET.parse(p).findtext('.//OutputType')=='WinExe']
assert len(apps)==1 and ET.parse(apps[0]).findtext('.//AssemblyName')=='TeamsADBot'
assert ET.parse(apps[0]).findtext('.//PublishSingleFile')=='true'
print('PASS: single entry project declares single-file publish (static only)')
host=(root/'src/TeamsADBot.App/Hosting/FoundationHost.cs').read_text()
assert 'IPAddress.Loopback' in host and 'p.RequireAssertion(_ => false)' in host and '.RequireAuthorization("FoundationClosed")' in host
print('PASS: closed host wiring markers present (not an HTTP runtime test)')
for p in root.rglob('*'):
    if p.is_file() and '.git' not in p.parts and p.suffix in {'.cs','.md','.xml','.csproj','.props','.ps1','.txt','.sln'}:
        t=p.read_text(encoding='utf-8')
        assert not re.search(r'ufomoviez|10\.73\.99\.',t,re.I),p
print('PASS: supplied corporate domain/IP markers absent from scanned source and documentation (not a full secret scan)')
spec=(root/'SOURCE_OF_TRUTH.md').read_text()
match=re.search(r'```sql\s+(.*?)```',spec,re.S)
assert match
with sqlite3.connect(':memory:') as db:
    db.executescript(match.group(1)); assert len(db.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'").fetchall())==4
print('PASS: canonical SOT SQL executes in Python SQLite (not C# audit implementation)')
