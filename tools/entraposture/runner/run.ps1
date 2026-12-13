# Runs inside the hm360-maester container. Reads up to three access tokens from stdin, one per line, runs Maester's
# read-only checks and writes two files to /out:
#   summary.json  { schema: hm360.entraposture/1, tool, engineVersion, tenantId, tenantName, generatedAt, counts, tests, services }
#   report.html   Maester's own report (offered as a download on the Entra posture page, never rendered in it)
# Line 1: Microsoft Graph (required). Line 2: Exchange Online. Line 3: Security & Compliance. Lines 2 and 3 may be empty:
# the app then has no Exchange access and Maester skips the Exchange checks (CISA MS.EXO, ORCA, Exchange MT tests).
# Tokens are never written to disk or printed. Maester's telemetry and version check are turned off.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

# Windows PowerShell pipes a byte order mark before the first line and a CR after each, so take just the token's characters.
function Read-Token { if ("$([Console]::In.ReadLine())" -match '[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*') { $Matches[0] } else { $null } }
$token = Read-Token
if (-not $token) { throw 'No Graph access token on stdin.' }
$exoToken = Read-Token
$ippsToken = Read-Token
$Matches = $null
Connect-MgGraph -AccessToken (ConvertTo-SecureString $token -AsPlainText -Force) -NoWelcome
Remove-Variable token

# Exchange Online and Security & Compliance, read-only (the app's Entra role is Global Reader). Each is optional: a failed
# sign-in is reported in summary.services and the run goes on with Graph only. Errors name the service, never the token.
$services = [ordered]@{ exchangeOnline = $false; securityCompliance = $false }
if ($exoToken -or $ippsToken) {
  # The tenant's initial (default) domain, not a custom one, is what -Organization wants.
  $org = @((Invoke-MgGraphRequest GET '/v1.0/organization?$select=verifiedDomains').value)[0].verifiedDomains |
    Where-Object { $_.isInitial } | Select-Object -First 1 -ExpandProperty name
  if (-not $org) { Write-Warning 'No initial domain found; skipping Exchange Online and Security & Compliance.' }
  else {
    if ($exoToken) {
      try { Connect-ExchangeOnline -AccessToken $exoToken -Organization $org -ShowBanner:$false; $services.exchangeOnline = $true }
      catch { Write-Warning "Exchange Online sign-in failed, its checks will be skipped: $($_.Exception.Message)" }
    }
    if ($ippsToken) {
      try { Connect-IPPSSession -AccessToken $ippsToken -Organization $org -ShowBanner:$false; $services.securityCompliance = $true }
      catch { Write-Warning "Security & Compliance sign-in failed, its checks will be skipped: $($_.Exception.Message)" }
    }
  }
}
Remove-Variable exoToken, ippsToken

$work = '/tmp/maester'
$params = @{
  Path = '/maester/tests'; OutputFolder = $work; OutputFolderFileName = 'maester'
  SkipGraphConnect = $true; NonInteractive = $true; DisableTelemetry = $true; SkipVersionCheck = $true; NoLogo = $true
}
Invoke-Maester @params | Out-Null
$json = Join-Path $work 'maester.json'
if (-not (Test-Path $json)) { throw 'Maester wrote no results.' }
$r = Get-Content -Raw $json | ConvertFrom-Json

$cut = { param($v, $n) $s = [string]$v; if ($s.Length -gt $n) { $s.Substring(0, $n) } else { $s } }
$tests = @(foreach ($t in @($r.Tests)) {
  $id = if ($t.Id) { [string]$t.Id } else { [string]$t.Name }
  [ordered]@{
    id       = (& $cut $id 120)
    title    = (& $cut ($(if ($t.Title) { $t.Title } else { $t.Name })) 500)
    result   = [string]$t.Result
    severity = [string]$t.Severity
    block    = (& $cut $t.Block 200)
    helpUrl  = $(if ([string]$t.HelpUrl -match '^https://[^\s"<>]+$') { & $cut $t.HelpUrl 500 } else { '' })
  }
})
$count = { param($name) @($tests | Where-Object { $_.result -eq $name }).Count }
$summary = [ordered]@{
  schema        = 'hm360.entraposture/1'
  tool          = 'Maester'
  engineVersion = [string](Get-Module Maester).Version
  tenantId      = [string]$r.TenantId
  tenantName    = (& $cut $r.TenantName 200)
  generatedAt   = (Get-Date).ToUniversalTime().ToString('o')
  counts        = [ordered]@{
    total = $tests.Count; passed = (& $count 'Passed'); failed = (& $count 'Failed'); skipped = (& $count 'Skipped')
    notRun = (& $count 'NotRun'); error = (& $count 'Error'); investigate = (& $count 'Investigate')
  }
  tests         = $tests
  services      = $services
}
$html = Join-Path $work 'maester.html'
if (Test-Path $html) { Copy-Item $html /out/report.html }
# Written last, so the host never copies a summary without its report. UTF-8 without a byte order mark.
[IO.File]::WriteAllText('/out/summary.json', ($summary | ConvertTo-Json -Depth 5), [Text.UTF8Encoding]::new($false))
Write-Output ("{0}: {1} passed, {2} failed, {3} skipped of {4} checks." -f $summary.tenantName, $summary.counts.passed, $summary.counts.failed, $summary.counts.skipped, $summary.counts.total)
