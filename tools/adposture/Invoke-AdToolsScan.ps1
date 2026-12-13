<#
.SYNOPSIS
  Runs three free Active Directory checks (ScriptSentry, ADeleginator rules on ADeleg, GPOZaurr) and saves one summary
  per tool for HeatMap 360's AD posture page.

.DESCRIPTION
  Meant to run weekly as a Task Scheduler task on the computer that hosts HeatMap 360, next to the PingCastle task.
  The setup steps are on the "How to set up HeatMap 360" page (#setup).

  Read-only toward the domain. Each tool only reads Active Directory, SYSVOL and NETLOGON:
    ScriptSentry  (github.com/techspence/ScriptSentry)  logon scripts: plaintext credentials, admins with logon scripts,
                  scripts and shares anyone can change, scripts mapped from shares that no longer exist.
    ADeleg        (github.com/mtth-bfft/adeleg, v1.2 command line)  every delegation in the domain, as CSV. This script
                  applies ADeleginator's rules (github.com/techspence/ADeleginator) to it: broad groups (Domain Users,
                  Authenticated Users, Everyone) with owner, write-all, create/delete-child or change-owner rights, and
                  the same on Tier 0 objects.
    GPOZaurr      (PowerShell Gallery module GPOZaurr) Get- cmdlets only: empty, unlinked and disabled GPOs, GPOs broken
                  between AD and SYSVOL, and Group Policy Preferences that still hold a password (cpassword).
  Nothing is changed in the domain or on any computer. It writes only three files in -OutputDir:
    adtools-scriptsentry-<time>.json, adtools-adeleginator-<time>.json, adtools-gpozaurr-<time>.json
  Secrets are never written: for a credential found in a script or a GPO, only the file path is kept, never the value.
  The summaries still name real accounts, groups, GPOs and paths. Keep -OutputDir on a local disk: not synced, not git.

  Sign-in: ScriptSentry and ADeleg use the domain account saved for PingCastle (-CredentialFile, Windows DPAPI).
  GPOZaurr has no credential option, so it runs as the Windows user running this script and is skipped (with the
  reason in its summary) when this computer is not joined to a domain. ADeleg takes the password on its command line,
  so local administrators of this computer could see it while it runs (a few seconds a week), the same as PingCastle.

.EXAMPLE
  .\Invoke-AdToolsScan.ps1 -Domain contoso.example
  Runs the three tools now. -Server dc01.contoso.example picks a domain controller; by default the domain name is used.
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory)][ValidatePattern('^[A-Za-z0-9.-]+$')][string]$Domain,
  [ValidatePattern('^[A-Za-z0-9.-]+$')][string]$Server,
  [string]$ToolsDir = 'C:\src\AdTools',
  [string]$OutputDir,
  [string]$CredentialFile,
  [ValidateSet('ScriptSentry', 'ADeleginator', 'GPOZaurr')][string[]]$Tools = @('ScriptSentry', 'ADeleginator', 'GPOZaurr')
)
$ErrorActionPreference = 'Stop'
$here = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
if (-not $OutputDir) { $OutputDir = Join-Path $here '..\..\data\adposture' }
if (-not $CredentialFile) { $CredentialFile = Join-Path $env:LOCALAPPDATA 'HeatMap360\pingcastle-credential.xml' }
if (-not $Server) { $Server = $Domain }
New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null
$OutputDir = (Resolve-Path $OutputDir).Path
$stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMddHHmmss')
$cred = if (Test-Path $CredentialFile) { Import-Clixml -Path $CredentialFile } else { $null }
$cut = { param($s, [int]$n) $t = [string]$s; if ($t.Length -gt $n) { $t.Substring(0, $n) } else { $t } }

function Save-Summary($tool, $ran, $reason, $version, $findings) {
  $summary = [ordered]@{
    schema = 'hm360.adtools/1'; tool = $tool; domain = $Domain.ToLowerInvariant(); generatedAt = (Get-Date).ToUniversalTime().ToString('o')
    ran = [bool]$ran; reason = [string]$reason; version = [string]$version; findings = @($findings | Select-Object -First 2000)
  }
  $file = Join-Path $OutputDir ("adtools-{0}-{1}.json" -f $tool.ToLowerInvariant(), $stamp)
  [IO.File]::WriteAllText($file, ($summary | ConvertTo-Json -Depth 5), (New-Object Text.UTF8Encoding $false))
  Write-Output ("{0}: {1}. Saved {2}" -f $tool, $(if ($ran) { "$(@($findings).Count) finding(s)" } else { $reason }), $file)
}
function New-Finding($check, $title, $severity, $object, $detail) {
  [ordered]@{ check = (& $cut $check 80); title = (& $cut $title 200); severity = $severity; object = (& $cut $object 400); detail = (& $cut $detail 1000) }
}

# ---- ScriptSentry ----
if ($Tools -contains 'ScriptSentry') {
  $script = Join-Path $ToolsDir 'ScriptSentry\Invoke-ScriptSentry.ps1'
  if (-not (Test-Path $script)) { Save-Summary 'ScriptSentry' $false "Not installed: $script not found." '' @() }
  elseif (-not $cred) { Save-Summary 'ScriptSentry' $false "No saved credential at $CredentialFile. Run Invoke-PingCastleScan.ps1 -SaveCredential once." '' @() }
  else {
    $work = Join-Path $env:TEMP "hm360-scriptsentry-$stamp"
    New-Item -ItemType Directory -Force -Path $work | Out-Null
    try {
      . $script
      $version = if ((Get-Content -Raw $script) -match "Get-Art -Version '([^']+)'") { $Matches[1] } else { '' }
      Invoke-ScriptSentry -SaveOutput $true -OutputDirectory $work -Credential $cred -Server $Server -Domain $Domain *>&1 | Out-Null
      $csv = Join-Path $work 'ScriptSentryResults.csv'
      $sev = @{ 'LSM-Creds' = 'critical'; 'LSM-Access-1' = 'high'; 'LSM-Access-2' = 'high'; 'LSM-Access-3' = 'high'; 'LSM-Access-4' = 'high'; 'LSM-Access-5' = 'high'; 'LSM-Admins-1' = 'medium'; 'LSM-Admins-2' = 'high'; 'LSM-Shares' = 'medium' }
      $rows = if (Test-Path $csv) { @(Import-Csv $csv) } else { @() }
      $findings = foreach ($r in $rows) {
        $id = [string]$r.Misconfiguration
        $detail = [string]$r.Details
        # A credential row holds the matched script line: keep only the script path, never the line.
        if ($id -eq 'LSM-Creds') { $detail = (($detail -split ' - ', 2)[0]) + ' (the matching line is not stored: it holds a credential)' }
        $obj = if ($detail -match ' on (.+)$') { $Matches[1] } else { ($detail -split ' - ', 2)[0] }
        New-Finding $id ([string]$r.Description) $(if ($sev.ContainsKey($id)) { $sev[$id] } else { 'medium' }) $obj $detail
      }
      Save-Summary 'ScriptSentry' $true '' $version @($findings)
    } catch { Save-Summary 'ScriptSentry' $false "ScriptSentry failed: $($_.Exception.Message)" '' @() }
    finally { Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue }
  }
}

# ---- ADeleg with ADeleginator's rules ----
if ($Tools -contains 'ADeleginator') {
  $exe = Join-Path $ToolsDir 'ADeleg\ADeleg.exe'
  if (-not (Test-Path $exe)) { Save-Summary 'ADeleginator' $false "Not installed: $exe not found." '' @() }
  elseif (-not $cred) { Save-Summary 'ADeleginator' $false "No saved credential at $CredentialFile. Run Invoke-PingCastleScan.ps1 -SaveCredential once." '' @() }
  else {
    $work = Join-Path $env:TEMP "hm360-adeleg-$stamp"
    New-Item -ItemType Directory -Force -Path $work | Out-Null
    try {
      $csv = Join-Path $work 'adeleg.csv'
      $user = $cred.UserName; $userDomain = $Domain
      if ($user -match '^([^\\]+)\\(.+)$') { $userDomain = $Matches[1]; $user = $Matches[2] }
      & $exe --server $Server --domain $userDomain --user $user --password $cred.GetNetworkCredential().Password --csv $csv | Out-Null
      if (-not (Test-Path $csv)) { throw "ADeleg wrote no CSV (exit code $LASTEXITCODE). Check the account and that $Server answers on port 389." }
      # ADeleginator's rules (MIT), applied to ADeleg's CSV: Resource, Trustee, Trustee type, Category, Details.
      $unsafeTrustees = 'Domain Users|Authenticated Users|Everyone'
      $tier0 = 'Account Operators|Administrator|Administrators|AdminSDHolder|Backup Operators|Cryptographic Operators|Distributed COM Users|Domain Admins|Domain Controllers|Domain Controllers \(OU\)|Domain root object|DnsAdmins|Enterprise Admins|GPO linked to Tier Zero container|krbtgt|Print Operators|RODC computer object|Schema Admins|Server Operators|Users \(container\)'
      $unsafeRights = 'owns|write all properties|create child objects|delete child objects|Change the owner|add/delete delegations|delete'
      $findings = foreach ($e in @(Import-Csv $csv)) {
        if ($e.Trustee -notmatch $unsafeTrustees -or $e.Category -notmatch 'Allow|Owner' -or $e.Details -notmatch $unsafeRights) { continue }
        if ($e.Resource -match $tier0) { New-Finding 'ADG-Tier0' 'Broad group holds a dangerous right on a Tier 0 object' 'critical' $e.Resource "$($e.Trustee): $($e.Details)" }
        else { New-Finding 'ADG-Trustee' 'Broad group holds a dangerous delegated right' 'high' $e.Resource "$($e.Trustee): $($e.Details)" }
      }
      Save-Summary 'ADeleginator' $true '' ((Get-Item $exe).VersionInfo.ProductVersion) @($findings)
    } catch { Save-Summary 'ADeleginator' $false "ADeleg failed: $($_.Exception.Message)" '' @() }
    finally { Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue }
  }
}

# ---- GPOZaurr (Get- cmdlets only) ----
if ($Tools -contains 'GPOZaurr') {
  $mod = Get-Module -ListAvailable -Name GPOZaurr | Sort-Object Version -Descending | Select-Object -First 1
  if (-not $mod) { Save-Summary 'GPOZaurr' $false 'Not installed: the GPOZaurr PowerShell module is not on this computer.' '' @() }
  elseif (-not (Get-CimInstance Win32_ComputerSystem).PartOfDomain) { Save-Summary 'GPOZaurr' $false 'Not run: GPOZaurr signs in as the Windows user running it, and this computer is not joined to a domain. Run this task on a domain-joined computer as a domain user.' "$($mod.Version)" @() }
  else {
    try {
      Import-Module $mod.Path -ErrorAction Stop
      $findings = @()
      foreach ($g in @(Get-GPOZaurr -Forest $Domain -Type Empty, Unlinked, Disabled)) {
        $why = @(); if ($g.Empty) { $why += 'empty' }; if (-not $g.Linked) { $why += 'not linked' }; if ($g.Enabled -eq $false) { $why += 'disabled' }
        $findings += New-Finding 'GPO-Unused' 'GPO does nothing' 'low' ([string]$g.DisplayName) "$($why -join ', '); last changed $($g.Days) days ago"
      }
      foreach ($g in @(Get-GPOZaurrBroken -Forest $Domain | Where-Object { $_.Status -ne 'Exists' })) {
        $findings += New-Finding 'GPO-Broken' 'GPO broken between AD and SYSVOL' 'medium' ([string]$g.DisplayName) "$($g.Status) ($($g.Path))"
      }
      # GPP passwords (cpassword): anyone in the domain can read and decrypt them. Only the file path is kept.
      foreach ($g in @(Get-GPOZaurrPassword -Forest $Domain)) {
        $findings += New-Finding 'GPO-Password' 'Group Policy Preference holds a password (cpassword)' 'critical' $(if ($g.DisplayName) { [string]$g.DisplayName } else { [string]$g.GUID }) "$($g.PasswordFile) (the password is not stored)"
      }
      Save-Summary 'GPOZaurr' $true '' "$($mod.Version)" $findings
    } catch { Save-Summary 'GPOZaurr' $false "GPOZaurr failed: $($_.Exception.Message)" "$($mod.Version)" @() }
  }
}
