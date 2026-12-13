# Approved Windows x64 development machine; no production credentials or AD access.
[CmdletBinding()] param([switch]$InitializeLocks)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
Set-Location (Split-Path $PSScriptRoot -Parent)
function Invoke-Dotnet { param([string[]]$Arguments)
    & dotnet @Arguments
    if ($LASTEXITCODE -ne 0) { throw "dotnet failed ($LASTEXITCODE)" }
}
if ($env:OS -ne 'Windows_NT' -or [Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString() -ne 'X64') { throw 'Windows x64 build environment required.' }
$lockPaths = @('src/TeamsADBot.App/packages.lock.json','src/TeamsADBot.Core/packages.lock.json','tests/TeamsADBot.UnitTests/packages.lock.json')
if ($InitializeLocks) {
    # Never overwrite previously reviewed SDK or dependency locks.
    foreach ($path in (@('global.json') + $lockPaths)) {
        if (Test-Path -LiteralPath $path) { throw "Existing bootstrap file: $path. Review/archive previous lock candidates before initializing." }
    }
    $sdkList = & dotnet --list-sdks
    if ($LASTEXITCODE -ne 0) { throw 'Cannot enumerate installed SDKs.' }
    $versions = @(foreach ($line in $sdkList) { if ($line -match '^(10\.0\.\d+)\s+\[') { [version]$Matches[1] } })
    if ($versions.Count -eq 0) { throw 'Install an approved stable .NET 10 SDK first.' }
    $sdk = ($versions | Sort-Object -Descending | Select-Object -First 1).ToString()
    $sdkJson = @{sdk=@{version=$sdk;rollForward='disable';allowPrerelease=$false}} | ConvertTo-Json -Depth 4
    try {
        [IO.File]::WriteAllText((Join-Path (Get-Location) 'global.json'), $sdkJson, [Text.UTF8Encoding]::new($false))
        $selected = & dotnet --version
        if ($LASTEXITCODE -ne 0 -or ([string]$selected).Trim() -ne $sdk) { throw 'Pinned SDK selection failed.' }
        Invoke-Dotnet @('restore','TeamsADBot.sln','--force-evaluate')
        foreach ($lock in $lockPaths) { if (!(Test-Path -LiteralPath $lock)) { throw "Missing generated lock: $lock" } }
        Invoke-Dotnet @('restore','TeamsADBot.sln','--locked-mode')
    } catch {
        # Retain failed bootstrap evidence, never leave partial locks looking approved.
        # All files in this set were confirmed absent before the bootstrap began.
        $failed = Join-Path (Get-Location) ('artifacts/failed-bootstrap-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $failed -Force | Out-Null
        foreach ($path in (@('global.json') + $lockPaths)) {
            if (Test-Path -LiteralPath $path -PathType Leaf) {
                $destination = Join-Path $failed $path
                New-Item -ItemType Directory -Path (Split-Path $destination -Parent) -Force | Out-Null
                Move-Item -LiteralPath $path -Destination $destination
            }
        }
        throw
    }
} else {
    if (!(Test-Path -LiteralPath global.json)) { throw 'Initialize reviewed SDK and package locks first.' }
    foreach ($lock in $lockPaths) { if (!(Test-Path -LiteralPath $lock)) { throw "Missing lock: $lock" } }
    $sdk = & dotnet --version
    if ($LASTEXITCODE -ne 0 -or ([string]$sdk).Trim() -notmatch '^10\.0\.\d+$') { throw 'Pinned stable .NET 10 SDK required.' }
    Invoke-Dotnet @('restore','TeamsADBot.sln','--locked-mode')
}
Invoke-Dotnet @('build','TeamsADBot.sln','-c','Release','--no-restore')
$testResults = Join-Path (Get-Location) 'artifacts/tests'
Invoke-Dotnet @('test','tests/TeamsADBot.UnitTests/TeamsADBot.UnitTests.csproj','-c','Release','--no-build','--no-restore','--logger','trx','--results-directory',$testResults)
$publish = Join-Path (Get-Location) 'artifacts/publish/win-x64'
if (Test-Path $publish) { throw 'Publish directory already exists. Archive/review it before another build.' }
Invoke-Dotnet @('publish','src/TeamsADBot.App/TeamsADBot.App.csproj','-c','Release','-r','win-x64','--self-contained','true','--no-restore','-o',$publish)
$files = @(Get-ChildItem -LiteralPath $publish -File -Recurse -Force)
if ($files.Count -ne 1 -or $files[0].Name -ne 'TeamsADBot.exe') { throw 'Single distributable check failed. Do not delete extra files to hide dependency issues.' }
Get-FileHash -Algorithm SHA256 -LiteralPath $files[0].FullName | Format-List
Write-Host 'P0 development build only. Actual Windows startup and official Teams authentication remain separate gates.'
