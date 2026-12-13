# Inactive development EXE smoke only; never registers a service or contacts AD/Teams.
[CmdletBinding()] param([string]$ExePath = 'artifacts/publish/win-x64/TeamsADBot.exe')
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if ($env:OS -ne 'Windows_NT') { throw 'Windows required.' }
Set-Location (Split-Path $PSScriptRoot -Parent)
$exe = (Resolve-Path -LiteralPath $ExePath).Path
if (@(Get-NetTCPConnection -LocalPort 3978 -State Listen -ErrorAction SilentlyContinue).Count -ne 0) { throw 'Port 3978 already in use. Do not interfere with an existing service.' }
Add-Type -AssemblyName System.Net.Http
$http = [System.Net.Http.HttpClient]::new()
$http.Timeout = [TimeSpan]::FromSeconds(2)
$process = $null
try {
    $process = Start-Process -FilePath $exe -ArgumentList '--service' -PassThru
    $ready = $false
    for ($i=0; $i -lt 30; $i++) {
        $process.Refresh()
        if ($process.HasExited) { throw "Foundation exited: $($process.ExitCode)" }
        $listeners = @(Get-NetTCPConnection -LocalPort 3978 -State Listen -ErrorAction SilentlyContinue)
        if ($listeners.Count -gt 0) {
            if (@($listeners | Where-Object { $_.OwningProcess -ne $process.Id -or $_.LocalAddress -ne '127.0.0.1' }).Count -gt 0) { throw 'Unexpected listener owner/address.' }
            $ready = $true; break
        }
        Start-Sleep -Seconds 1
    }
    if (!$ready) { throw 'Loopback startup timed out.' }
    $body = [System.Net.Http.StringContent]::new('{}', [Text.Encoding]::UTF8, 'application/json')
    try {
        $response = $http.PostAsync('http://127.0.0.1:3978/api/messages', $body).GetAwaiter().GetResult()
        try { if ([int]$response.StatusCode -notin @(401,403)) { throw "Expected denial; got $($response.StatusCode)" } }
        finally { $response.Dispose() }
    } finally { $body.Dispose() }
    # A deliberately invalid synthetic bearer must not unlock the closed host.
    $request = [System.Net.Http.HttpRequestMessage]::new([System.Net.Http.HttpMethod]::Post, 'http://127.0.0.1:3978/api/messages')
    try {
        $request.Headers.Authorization = [System.Net.Http.Headers.AuthenticationHeaderValue]::new('Bearer', 'invalid-fixture-token')
        $request.Content = [System.Net.Http.StringContent]::new('{}', [Text.Encoding]::UTF8, 'application/json')
        $response = $http.SendAsync($request).GetAwaiter().GetResult()
        try { if ([int]$response.StatusCode -notin @(401,403)) { throw 'Invalid synthetic bearer was not denied.' } }
        finally { $response.Dispose() }
    } finally { $request.Dispose() }
    foreach ($path in @('/diagnostics','/reset/fixture-reference','/signin-oidc','/manager','/')) {
        $response = $http.GetAsync('http://127.0.0.1:3978' + $path).GetAwaiter().GetResult()
        try { if ([int]$response.StatusCode -ne 404) { throw 'Unexpected public route.' } }
        finally { $response.Dispose() }
    }
    Write-Output 'PASS: bundled development host opened loopback only after native SQLite smoke; unauthenticated and invalid synthetic bearer POST denied; unapproved routes unavailable.'
    Write-Output 'Scope: process mode only, not SCM, WPF interaction, official channel JWT or live AD acceptance.'
} finally {
    $http.Dispose()
    if ($null -ne $process) {
        $process.Refresh()
        if (!$process.HasExited) { Stop-Process -InputObject $process -Force; $process.WaitForExit() }
        $process.Dispose()
    }
}
