# Deploy HeatMap 360 on your own network

This guide installs HeatMap 360 on one Docker host inside your network (a Linux server, or a Windows PC or server
with Docker Desktop), reached at `https://heatmap-360.contoso.example`. Everything runs in containers: the app, the
bot, the TLS proxy, and even the one-off `openssl` commands. People sign in with their Microsoft Entra ID (Azure)
accounts and must activate a PIM group to see results. Nothing has to be reachable from the Internet.

Every step says **what** it does and **why**, so you can change it with confidence later. Do the steps in order: each
one uses something an earlier step made. Plan about half a day the first time.

## Contents

- [Part A: Understand what you are building](#part-a-understand-what-you-are-building)
- [Part B: Build it](#part-b-build-it) (steps 1 to 12)
- [Part C: Optional posture scans](#part-c-optional-posture-scans)
- [Part D: Run it](#part-d-run-it) (backups, updates, renewals, monitoring, troubleshooting, removal)

---

## Part A: Understand what you are building

### What HeatMap 360 does

1. A PowerShell **scanner** runs on a Windows PC. It inventories that PC (Windows build, updates, programs, drivers,
   firmware, security settings, disk and network health), removes anything personal (no computer name, user name,
   domain, IP or MAC address, serial number or file) and saves one JSON file.
2. The scanner **uploads** that file to HeatMap 360. Uploads are anonymous on purpose: any PC can upload without an
   account, so nothing secret has to be put on the PCs.
3. The **bot** checks each upload against official sources only (Microsoft release health, the winget catalog, CISA's
   Known Exploited Vulnerabilities list, CVE records, NVD, MSRC, HP / Lenovo / Dell catalogs) and writes a result.
4. **Admins** sign in with Entra, activate their PIM group for a few hours, and see every result, "Are we affected?",
   news, service health and incident cases. The person who uploaded gets only their own result.

### The pieces

```
  Windows PCs (scanner)                         Admins' browsers
        |  HTTPS upload                               |  HTTPS, sign in with Microsoft Entra ID
        v                                             v
  +------------------- Docker host  heatmap-360.contoso.example -------------------+
  |  proxy (Caddy): the only open port (443). Holds the TLS certificate and,        |
  |                 with Let's Encrypt, renews it by itself through DNS-01.         |
  |       |  plain HTTP on a private Docker network, never leaves the host          |
  |       v                                                                         |
  |  web (HeatMap 360): upload API, admin pages, Entra sign-in.                     |
  |       |  shares the folder <HM360_ROOT>/data/exchange                           |
  |  bot: every 5 minutes turns new uploads into results.                           |
  +---------------------------------------------------------------------------------+
        |  outbound HTTPS only (Entra, Microsoft Graph, Let's Encrypt, your DNS host's API,
        v  official vulnerability sources, news feeds)
     Internet
```

### Why it is built this way

| Decision | Why |
|---|---|
| Internal only | Uploads are anonymous by design, and the admin pages describe your fleet's weak spots. Internet exposure adds attack surface and gives nothing back: PCs off the network upload the next time they are on VPN or in the office. |
| Everything in containers | The app, Node.js and its libraries, Caddy and every tool live in images you can rebuild or roll back in minutes. Nothing is installed on the host except Docker. |
| Caddy in front | The app speaks plain HTTP. Caddy adds TLS, caps request size and is the only thing listening on the network. The app itself has no published port. |
| Let's Encrypt with the DNS-01 challenge (option A) | Every browser and the scanner already trust Let's Encrypt, so no PC needs a certificate imported. DNS-01 proves you own the name by writing a TXT record through your DNS host's API, so nothing on the Internet ever has to reach the server. Caddy renews it about every 60 days by itself. |
| Your own CA (option B) | For networks with an internal CA (for example AD CS) and no public DNS name. Domain PCs trust the enterprise CA already. |
| Users sign in with Entra ID | Admins use their normal Microsoft work accounts, with your MFA and Conditional Access. HeatMap 360 never sees a password. |
| The app proves itself to Entra with a certificate | When a user signs in, the server must also prove to Entra that it is the real HeatMap 360. It does that with a certificate whose private key never leaves the host, instead of a client secret (a password that could be copied and used from anywhere). |
| PIM groups | Admins have no standing access. They activate for up to 8 hours, which leaves an audit trail and limits what a stolen session can see. |
| Local data folder | Uploads, results and cases are JSON files in one folder. Easy to back up, easy to inspect, no database to run. |

### Who you need

| Role | Needed for |
|---|---|
| Admin of the Docker host | Steps 2, 4, 6a, 7 to 10 |
| Someone who can change your public DNS zone and create a DNS API key (option A), or a DNS admin and a CA enrollee (option B) | Steps 3 and 4 |
| Entra: Application Administrator, plus Privileged Role Administrator for PIM and admin consent | Steps 5, 6 and 12 |
| Licences | PIM for Groups needs Microsoft Entra ID P2 (or Entra ID Governance) for each admin. Without it, see the note in step 6. |

### Values used in this guide

| Placeholder | Meaning |
|---|---|
| `heatmap-360.contoso.example` | The name people and the scanner use. Option A: a name in a public DNS zone you own. |
| `contoso.example` | That DNS zone |
| `192.0.2.50` | The Docker host's fixed LAN address |
| `<HM360_ROOT>` | The folder on the host for data and keys: `/srv/heatmap-360` on Linux, `C:\heatmap-360` on Windows |

---

## Part B: Build it

### Step 1. Choose how you get the TLS certificate

**What:** pick option A or B now; steps 3 and 4 differ between them.

- **Option A, Let's Encrypt (recommended).** You need a public DNS zone you own (`contoso.example`) whose DNS host
  has an API that Caddy supports. This repository builds Caddy with the **GoDaddy** module; for another DNS host
  (Cloudflare, Route 53, Azure DNS and many more, see https://github.com/caddy-dns) change the one `--with` line in
  `deploy/onprem/caddy/Dockerfile` and the `acme_dns` line in `deploy/onprem/Caddyfile`.
- **Option B, your own CA.** For example an AD CS enterprise issuing CA and its built-in Web Server template.

**Why it matters:** with option A every device trusts the site and renewal is automatic. With option B only devices
that trust your CA do, and you renew by hand.

> Let's Encrypt publishes every certificate it issues in public Certificate Transparency logs, so the host name
> `heatmap-360.contoso.example` becomes publicly known (not reachable, just known). If that matters, use a neutral
> name.

### Step 2. Prepare the Docker host

**What:** one computer that is always on, with Docker. 2 CPU cores, 4 GB RAM and 40 GB disk for HeatMap 360 are
plenty: a thousand PCs scanning weekly is a few hundred MB of JSON a year. Give it a **fixed LAN address**
(`192.0.2.50`), because the DNS record in step 3 points at it.

**Linux (Ubuntu Server 24.04 LTS):**
```bash
sudo apt update && sudo apt full-upgrade -y
sudo apt install -y unattended-upgrades git
sudo dpkg-reconfigure -plow unattended-upgrades          # answer Yes: security fixes install daily
sudo install -m 0755 -d /etc/apt/keyrings
sudo curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu $(. /etc/os-release && echo $VERSION_CODENAME) stable" | sudo tee /etc/apt/sources.list.d/docker.list
sudo apt update && sudo apt install -y docker-ce docker-ce-cli containerd.io docker-compose-plugin
sudo docker run --rm hello-world
```
**Why Docker's own repository:** Ubuntu's `docker.io` package lags behind. Limit who can reach port 443 on your
**network firewall** (PC and admin subnets only): Docker writes its own firewall rules for published ports ahead of
`ufw`, so `ufw deny 443` would not block the proxy.

**Windows with Docker Desktop:**
1. Docker Desktop must use the WSL 2 engine (Settings → General). Turn on **Start Docker Desktop when you sign in**.
   **Why:** Docker Desktop runs only while its user is signed in. The account that runs it must sign in after every
   restart, or HeatMap 360 stays down until someone does.
2. Allow port 443 from your LAN only, in an elevated PowerShell:
   ```powershell
   New-NetFirewallRule -DisplayName 'HeatMap 360 https' -Direction Inbound -Protocol TCP -LocalPort 443 -Profile Domain,Private -RemoteAddress LocalSubnet -Action Allow
   ```
   **Why:** the containers' port is published on the host. This rule lets PCs on your network reach it and nobody else.
3. Install Git for Windows (`winget install Git.Git`), for step 7.
4. Keep the host updated with Windows Update and Docker Desktop's own updates.

**Also on both:** the host's clock must be right (Windows: domain time; Linux: `timedatectl` shows `System clock
synchronized: yes`). TLS certificates and Entra sign-in tokens are time-stamped, and a clock a few minutes off makes
sign-in fail with confusing errors.

### Step 3. Create the DNS record

**What:** the name `heatmap-360.contoso.example` must resolve, for every PC that will use HeatMap 360, to the host's
LAN address.

**Option A:** add an **A record** `heatmap-360` → `192.0.2.50` in your public zone, in your DNS host's portal or API.
With GoDaddy, using the same API key as step 4 (`$key`, `$secret`):
```powershell
$h = @{ Authorization = "sso-key $($key):$($secret)" }
Invoke-RestMethod -Method Put -Uri 'https://api.godaddy.com/v1/domains/contoso.example/records/A/heatmap-360' -Headers $h -ContentType 'application/json' -Body '[{"data":"192.0.2.50","ttl":600}]'
Resolve-DnsName heatmap-360.contoso.example
```
**Why a public record:** every PC, domain-joined or not, on any DNS server, finds the name. The record shows anyone
who looks it up the host's **private** address, which they cannot reach from outside. Some routers drop public names
that resolve to private addresses ("DNS rebinding protection"): allow your zone there if `Resolve-DnsName` fails on
the LAN. (Prefer no public record? Create the same A record in your internal DNS instead; the DNS-01 challenge in
step 4 still works, because it only writes a TXT record.)

**Option B:** an A record in your internal DNS, for example on a domain controller:
`Add-DnsServerResourceRecordA -ComputerName DC01 -ZoneName 'contoso.example' -Name 'heatmap-360' -IPv4Address '192.0.2.50' -CreatePtr`.

### Step 4. Set up the TLS certificate

#### Option A: Let's Encrypt through DNS-01 (Caddy does it)

**What:** Caddy asks Let's Encrypt for a certificate for `heatmap-360.contoso.example`, proves it controls the name by
writing a temporary TXT record through your DNS host's API, and repeats this about 30 days before each expiry. You
only give it an API credential.

1. Create the API credential. For GoDaddy: https://developer.godaddy.com/keys → **Create New API Key**, environment
   **Production**. You get a key and a secret.
   **Why it must stay private:** a GoDaddy key can change every DNS record of every domain in that account. It goes
   only into `dns.env`, which only the proxy container reads; the app and the bot never see it.
2. You will save it in step 8 as `GODADDY_API_TOKEN=<key>:<secret>` in `deploy/onprem/dns.env`, and set
   `HM360_ACME_EMAIL` (expiry warnings from Let's Encrypt) in `.env`.

That is all. The key type is EC P-384 (`key_type p384` in the Caddyfile). Caddy keeps its account and certificates in
the `caddy-data` Docker volume.

#### Option B: a certificate from your own CA (for example AD CS)

**What:** the host makes its own private key, the CA signs a certificate for the name, and Caddy uses the files.
**Why the key is made on the host:** it never travels; only the request and the certificate (both public) do.

1. Make the key and the request in a throwaway container (Linux: `ROOT=/srv/heatmap-360`; Windows PowerShell:
   `$ROOT='C:/heatmap-360'`, then use `${ROOT}` the same way):
   ```bash
   mkdir -p "$ROOT/tls"
   docker run --rm -v "$ROOT/tls:/out" alpine:3 sh -c 'apk add -q openssl && cd /out && openssl req -new -newkey rsa:3072 -nodes -keyout heatmap-360.key -out heatmap-360.csr -subj "/CN=heatmap-360.contoso.example" -addext "subjectAltName=DNS:heatmap-360.contoso.example" -addext "extendedKeyUsage=serverAuth" && chmod 400 heatmap-360.key 2>/dev/null; ls -l'
   ```
   **Why the SAN:** browsers check only the Subject Alternative Name, not the CN.
2. On a domain PC, as someone allowed to enroll for the Web Server template (Domain Admins by default; never grant
   Enroll on it to Domain Users, since anyone with Enroll can request a certificate for any name, the "ESC1" attack):
   ```powershell
   certutil -config - -ping      # pick your issuing CA; note "<CA server>\<CA name>"
   certreq -submit -config "<CA server>\<CA name>" -attrib "CertificateTemplate:WebServer" heatmap-360.csr heatmap-360.cer
   certutil -config "<CA server>\<CA name>" -ca.cert issuing-ca.cer
   ```
3. Copy both `.cer` files into `<HM360_ROOT>/tls` and build the chain file (certificate first, then the issuing CA):
   ```bash
   docker run --rm -v "$ROOT/tls:/out" alpine:3 sh -c 'apk add -q openssl && cd /out && for f in heatmap-360.cer issuing-ca.cer; do openssl x509 -in "$f" -inform DER 2>/dev/null || openssl x509 -in "$f"; done > heatmap-360.crt && openssl x509 -in heatmap-360.crt -noout -subject -dates -ext subjectAltName'
   ```
   **Why the chain:** clients trust your root; Caddy must also send the issuing CA in between, or some clients fail
   with "unable to get local issuer certificate".
4. In step 8, set `HM360_CADDYFILE=Caddyfile.files`. Put a renewal reminder 30 days before `notAfter`.

### Step 5. Register HeatMap 360 in Entra ID

**What:** an app registration that lets admins sign in, asking only for `User.Read` (read your own profile and group
memberships). No client secret.

Run in PowerShell 7 on an admin PC, signed in as an Application Administrator + Privileged Role Administrator:
```powershell
Install-Module Microsoft.Graph.Authentication, Microsoft.Graph.Applications, Microsoft.Graph.Identity.SignIns -Scope CurrentUser
$HostName = 'heatmap-360.contoso.example'
Connect-MgGraph -Scopes 'Application.ReadWrite.All','DelegatedPermissionGrant.ReadWrite.All' -NoWelcome
$tenantId = (Get-MgContext).TenantId
$graph    = Get-MgServicePrincipal -Filter "appId eq '00000003-0000-0000-c000-000000000000'"
$userRead = ($graph.Oauth2PermissionScopes | Where-Object Value -eq 'User.Read').Id
$app = New-MgApplication -DisplayName 'HeatMap 360' -SignInAudience AzureADMyOrg `
  -Web @{ RedirectUris = @("https://$HostName/auth/callback") } `
  -RequiredResourceAccess @(@{ ResourceAppId = $graph.AppId; ResourceAccess = @(@{ Id = $userRead; Type = 'Scope' }) })
$sp = New-MgServicePrincipal -AppId $app.AppId
New-MgOauth2PermissionGrant -ClientId $sp.Id -ConsentType AllPrincipals -ResourceId $graph.Id -Scope 'openid profile offline_access User.Read' | Out-Null
"HM360_TENANT_ID=$tenantId"; "HM360_CLIENT_ID=$($app.AppId)"; "Application object id (for step 6): $($app.Id)"
```
**What each part does and why:**
- `SignInAudience AzureADMyOrg`: only accounts from your tenant can sign in.
- The redirect URI is where Entra sends the browser back after sign-in. It must match exactly, including `https`
  and the path. It does not need to be reachable from the Internet: the browser follows it, not Microsoft.
- `User.Read` is the only permission. HeatMap 360 uses it to check whether the signed-in person is an **active**
  member of the PIM groups (step 6). The tenant-wide consent (`AllPrincipals`) means admins are not asked to consent.

Write down `HM360_TENANT_ID`, `HM360_CLIENT_ID` and the application object id.

### Step 6. Create the app's certificate and the PIM groups

#### 6a. The app's own certificate (not the users' sign-in)

**What it is:** people still sign in with their own Entra accounts. During that sign-in, Entra also asks the HeatMap
360 server to prove it is the registered app. The server proves it with this certificate. Entra keeps only the public
half; the private key stays on the host.

**Why not a client secret:** a secret is a password that can be copied and used from anywhere. This key is a file on
one host and never crosses the network. **Why self-signed is fine:** Entra trusts exactly the certificate you upload,
not a chain.

Make it in a throwaway container (Linux: `ROOT=/srv/heatmap-360`; Windows: `$ROOT='C:/heatmap-360'`):
```bash
mkdir -p "$ROOT/secrets"
docker run --rm -v "$ROOT/secrets:/out" alpine:3 sh -c 'apk add -q openssl && cd /out && openssl req -x509 -newkey rsa:3072 -nodes -days 365 -subj "/CN=HeatMap 360 sign-in" -keyout k.pem -out signin.cer && cat signin.cer k.pem > signin.pem && rm k.pem; chown 1000:1000 signin.pem 2>/dev/null; chmod 400 signin.pem 2>/dev/null; ls -l signin.pem'
```
`signin.pem` holds the certificate and its key; owner 1000 is the `node` user the app runs as inside its container.
**Why RSA:** Entra signs client assertions with RSA only. On Windows, also limit the folder to Administrators and
SYSTEM and yourself: `icacls C:\heatmap-360\secrets /inheritance:r /grant:r "Administrators:(OI)(CI)F" "SYSTEM:(OI)(CI)F" "$($env:USERNAME):(OI)(CI)F"` (the Docker Desktop user must keep access).

Upload the public half (`signin.cer`) to the app registration:
```powershell
$appObjectId = '<application object id from step 5>'
$cer = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new('C:\heatmap-360\secrets\signin.cer')
Update-MgApplication -ApplicationId $appObjectId -KeyCredentials @(@{
  Type = 'AsymmetricX509Cert'; Usage = 'Verify'; Key = $cer.RawData; DisplayName = "HeatMap 360 sign-in $($cer.NotAfter.ToString('yyyy-MM-dd'))" })
```
`Update-MgApplication -KeyCredentials` **replaces** the list. At renewal, upload the old and the new certificate
together, then remove the old one after the switch (see [Renewals](#renewals)).

#### 6b. The two PIM groups

**What:** two security groups whose membership people activate for a limited time.
- **HeatMap Admins**: may see all results, cases and pages.
- **Settings Admin**: may also change settings (for example where the findings table lives).

```powershell
Connect-MgGraph -Scopes 'Group.ReadWrite.All','PrivilegedEligibilitySchedule.ReadWrite.AzureADGroup','User.Read.All' -NoWelcome
$admins  = New-MgGroup -DisplayName 'HeatMap Admins' -MailEnabled:$false -MailNickname 'heatmap360-admins' -SecurityEnabled
$project = New-MgGroup -DisplayName 'Settings Admin'  -MailEnabled:$false -MailNickname 'project360-admin'  -SecurityEnabled
"HM360_ADMIN_GROUP_ID=$($admins.Id)"; "HM360_PROJECT_ADMIN_GROUP_ID=$($project.Id)"

# Make a person ELIGIBLE (not active) for one year. Repeat per admin and per group.
function Add-Eligible($groupId, $upn) {
  $u = Get-MgUser -UserId $upn
  New-MgIdentityGovernancePrivilegedAccessGroupEligibilityScheduleRequest -BodyParameter @{
    accessId = 'member'; principalId = $u.Id; groupId = $groupId; action = 'adminAssign'; justification = 'HeatMap 360 admin'
    scheduleInfo = @{ startDateTime = (Get-Date).ToUniversalTime().ToString('o'); expiration = @{ type = 'afterDuration'; duration = 'P365D' } } } | Out-Null
}
Add-Eligible $admins.Id 'alex@contoso.example'
```
**Why eligible, not member:** an eligible person has no access until they activate (Entra → Privileged Identity
Management → My roles → Groups → Activate). Activation lasts up to 8 hours by default, can require MFA and a reason,
and is logged. HeatMap 360 re-checks the active membership at least every 5 minutes and drops access when it ends.
Check the activation rules once in **PIM → Groups → (group) → Settings → Member**: maximum 8 hours, require MFA,
require justification.

> **No Entra ID P2?** Make the people plain members of the groups. Everything works, but access is standing instead
> of just-in-time. Keep the groups small.

### Step 7. Get the code

**What:** download a fixed, reviewed release of HeatMap 360 to the host.
```bash
git clone https://github.com/<your-account>/heatmap-360.git          # Linux: under /opt; Windows: for example C:\heatmap-360-app
cd heatmap-360 && git log -1 --format='%H %ad %s'
```
**Why note the commit:** this is the exact code you run. Updates (Part D) move to a newer commit on purpose, after
reading what changed, and you can always return to this one.

### Step 8. Create the data folders and settings

**What:** the folders the containers read and write, and the two settings files.

Linux:
```bash
ROOT=/srv/heatmap-360
sudo mkdir -p $ROOT/data/{exchange,cache,adposture,attackpaths,entraposture,m365posture} $ROOT/tls
sudo chown -R 1000:1000 $ROOT/data && sudo chmod 750 $ROOT $ROOT/data $ROOT/secrets $ROOT/tls
cd deploy/onprem && cp .env.example .env && cp dns.env.example dns.env && chmod 600 .env dns.env
```
Windows (PowerShell, in the cloned folder):
```powershell
'exchange','cache','adposture','attackpaths','entraposture','m365posture' | ForEach-Object { New-Item -ItemType Directory -Force "C:\heatmap-360\data\$_" | Out-Null }
New-Item -ItemType Directory -Force C:\heatmap-360\tls | Out-Null
Set-Location deploy\onprem; Copy-Item .env.example .env; Copy-Item dns.env.example dns.env
icacls dns.env /inheritance:r /grant:r "Administrators:F" "SYSTEM:F" "$($env:USERNAME):F"
```
Then edit `.env`: `HM360_ROOT` (`/srv/heatmap-360` or `C:/heatmap-360`, forward slashes), `HM360_HTTPS_PORT`,
`HM360_HOSTNAME`, `HM360_PUBLIC_URL` (`https://` + the name, plus `:<port>` if not 443), `HM360_CADDYFILE`,
`HM360_ACME_EMAIL`, and the tenant, client and group IDs from steps 5 and 6. For option A, put
`GODADDY_API_TOKEN=<key>:<secret>` in `dns.env`.

**Why two files:** `.env` holds names and IDs, none secret. `dns.env` holds the only real secret and is read only by
the proxy container. Both are listed in `.gitignore` and must never be committed.

### Step 9. Start HeatMap 360

```bash
cd deploy/onprem
docker compose build --pull
docker compose up -d
docker compose ps
docker compose logs --tail 50
```
(On Linux prefix each with `sudo`.) **What happens:**
- `build --pull` builds the HeatMap 360 image from the code you cloned on the newest Node.js 22 base, with
  production packages only and no package install scripts, and builds Caddy with the DNS module.
- `up -d` starts proxy, web and bot in the background and restarts them after a reboot or crash.
- Every container runs with a **read-only filesystem**, **no Linux capabilities** (Caddy gets back only the one it
  needs to listen on 443) and **no-new-privileges**, so a bug in the app cannot change the image or gain root.
- With option A, `docker compose logs proxy` shows Caddy obtaining the certificate within a minute or two
  (`certificate obtained successfully`).

The web log must show `HeatMap 360 on http://localhost:3460 (data: local)`. If it stops with a certificate message,
see [Troubleshooting](#troubleshooting).

### Step 10. Check it works

1. From a PC on the LAN, open `https://heatmap-360.contoso.example`. The padlock shows a valid certificate with no
   warning.
2. Select **Sign in**, sign in with an admin's Entra account, then activate **HeatMap Admins** in PIM and select
   **Check again**. The Scans page opens.
3. `https://heatmap-360.contoso.example/api/health` returns `{"ok":true}`.
4. Run one scan (step 11) and see it go from queued to done within 5 minutes.
5. From outside your network the name resolves but nothing answers. That is intended.

### Step 11. Roll out the scanner

**What:** each PC runs `Invoke-HeatMapScan.ps1`, which already contains your server's address.

- **One PC, by hand:** open `https://heatmap-360.contoso.example`, **Get the scanner**, download, then in an
  elevated PowerShell: `.\Invoke-HeatMapScan.ps1 -ScanAndUpload`. Elevated, so BitLocker and Secure Boot are included.
- **Every PC, weekly:** copy the downloaded script to a read-only share (for example
  `\\contoso.example\NETLOGON\HeatMap360\`) and create a scheduled task by Group Policy or Intune that runs as
  `SYSTEM`, weekly, at a random time:
  ```
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File \\contoso.example\NETLOGON\HeatMap360\Invoke-HeatMapScan.ps1 -ScanAndUpload -SkipSpeedTest -OutputFolder C:\ProgramData\HeatMap360
  ```
  **Why these switches:** `-SkipSpeedTest` avoids downloading 35 MB from every PC at once. `-OutputFolder` keeps the
  files out of the SYSTEM profile. `-ExecutionPolicy Bypass` applies to this one process only; if your policy is
  `AllSigned`, sign the script with your code signing certificate instead and drop the bypass.
  **Why the share must be read-only for users:** whoever can change the script controls what runs as SYSTEM on every
  PC. Only admins may write there.

The scanner is read-only: it installs, updates and changes nothing, and collects no names or addresses.

### Step 12. Optional: Microsoft 365 service health

The **Service health** page can show Microsoft 365 incidents. Give the app the read-only application permission
`ServiceHealth.Read.All`:
```powershell
Connect-MgGraph -Scopes 'AppRoleAssignment.ReadWrite.All' -NoWelcome
$graph = Get-MgServicePrincipal -Filter "appId eq '00000003-0000-0000-c000-000000000000'"
$role  = ($graph.AppRoles | Where-Object Value -eq 'ServiceHealth.Read.All').Id
$sp    = Get-MgServicePrincipal -Filter "appId eq '<HM360_CLIENT_ID>'"
New-MgServicePrincipalAppRoleAssignment -ServicePrincipalId $sp.Id -PrincipalId $sp.Id -ResourceId $graph.Id -AppRoleId $role
```
**Why it is optional:** it is the only application permission HeatMap 360 can use. Skip it and the page simply says
Microsoft 365 is not connected; everything else works.

---

## Part C: Optional posture scans

The AD posture (PingCastle), Attack paths (BloodHound CE), Entra posture (Maester) and M365 & Azure posture
(Monkey365) pages show reports made by scripts in `tools/`. Those scripts run on a **Windows** computer with
Docker Desktop (it can be the Docker host itself), because the tools are Windows programs or need the Windows certificate store. The in-app page
**How to set up HeatMap 360** has their full steps. In short:

1. **Scan accounts.** PingCastle and BloodHound need one domain account with **no admin rights** (plain Domain Users):
   they only read AD over LDAP. Create it with a long random password, deny interactive logon to it by GPO, and let
   only the scan server's scheduled task use it. Maester and Monkey365 use their own read-only Entra apps with
   certificates (`New-MaesterApp.ps1`, `New-Monkey365App.ps1`), never a user account.
2. **Schedules.** One Task Scheduler task per tool, weekly, at night (for example Sunday 3, 4, 5 and 6 AM), running as
   the admin account that owns the app certificates.
3. **Getting the reports to the server.** Share the scan server's output folders read-only to one dedicated domain
   account and mount them on the Linux server over the existing folders, for example
   `//scanserver/HeatMap360-posture/adposture  <HM360_ROOT>/data/adposture  cifs  ro,credentials=/root/.smbcred,uid=1000,gid=1000  0  0`
   in `/etc/fstab` (`/root/.smbcred` mode 600). On a Windows host, point the scripts' `-OutputDir` straight at `C:\heatmap-360\data\<posture>` instead. The containers already mount these folders read-only.
4. **Before BloodHound:** tell your EDR team first. Its collection looks like an attack, and an EDR may isolate the
   scanning computer.

The reports name real accounts and servers. They stay on these two servers and are never written to the data folder
that holds uploads.

---

## Part D: Run it

### Backups

**What to back up** (nightly, kept 30 days, copied off the host):

| Path | Why |
|---|---|
| `<HM360_ROOT>/data/exchange` | Uploads, results, incident cases and settings. The only data you cannot rebuild. |
| `deploy/onprem/.env` | Your settings. |
| `deploy/onprem/dns.env`, `<HM360_ROOT>/secrets`, `<HM360_ROOT>/tls` | Keys. Optional: you can make new ones instead (steps 4 and 6). If you back them up, encrypt the backup. |

**Not needed:** `data/cache` (re-downloaded), the images (rebuilt from the code), the `caddy-data` volume (Caddy gets
a new certificate).

Linux, `/etc/cron.d/heatmap-360-backup`:
```
15 1 * * * root tar -czf /var/backups/heatmap-360-$(date +\%F).tgz -C /srv/heatmap-360/data exchange && find /var/backups -name 'heatmap-360-*.tgz' -mtime +30 -delete
```
Windows, a daily scheduled task:
```powershell
$a = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -Command `"Compress-Archive -Path C:\heatmap-360\data\exchange -DestinationPath D:\Backups\heatmap-360-`$(Get-Date -f yyyy-MM-dd).zip -Force; Get-ChildItem D:\Backups\heatmap-360-*.zip | Where-Object LastWriteTime -lt (Get-Date).AddDays(-30) | Remove-Item`""
Register-ScheduledTask -TaskName 'HeatMap 360 backup' -Action $a -Trigger (New-ScheduledTaskTrigger -Daily -At 1:15am) -User SYSTEM -RunLevel Highest
```
Then copy the backups to your backup system. **Test a restore** once: `docker compose down`, move `exchange` aside,
unpack a backup in its place (Linux: `chown -R 1000:1000`), `docker compose up -d`, open an old result.

### Updates

| What | How often | How |
|---|---|---|
| Host OS and Docker | Automatic | Linux: unattended-upgrades. Windows: Windows Update and Docker Desktop updates. Reboot monthly; the containers come back by themselves (Windows: after the Docker Desktop user signs in). |
| Node.js base image, packages, Caddy | Monthly | `docker compose build --pull && docker compose up -d` in `deploy/onprem` |
| HeatMap 360 code | When a new version is published | See below. |

```bash
git fetch && git log --oneline HEAD..origin/main      # read what changed, and SECURITY.md
git -c advice.detachedHead=false checkout <new commit>
cd deploy/onprem && docker compose build --pull && docker compose up -d
```
To go back, `checkout` the previous commit and run the same commands. Data stays in `<HM360_ROOT>/data`. Check the
repository's **Security** tab (advisories) every month, and run `docker image prune -f` now and then.

### Renewals

| What | Lifetime | Renew | How |
|---|---|---|---|
| TLS, option A | 90 days | Automatic, about 30 days before expiry | Nothing to do. Check `docker compose logs proxy` if the expiry date in the browser gets close. |
| TLS, option B | Set by your CA (2 years for AD CS Web Server) | 30 days before `notAfter` | Repeat step 4 option B with a new key, then `docker compose restart proxy`. |
| App certificate (`signin.pem`) | 365 days | 30 days before | Make a new one (step 6a) under a new name, upload **old + new** together, swap `signin.pem`, `docker compose restart web bot`, sign in to test, then upload the new one alone. |
| DNS API key (option A) | Until revoked | Yearly, or when someone who knew it leaves | New key at your DNS host, update `dns.env`, `docker compose up -d proxy`, delete the old key. |
| PIM eligibility | 365 days | Before it ends | Repeat `Add-Eligible` (step 6b). |

The app refuses to start with an expired app certificate and says so in `docker compose logs web`.

### Monitoring

- `docker compose ps`: all three `running`; `web` shows `healthy`.
- `docker compose logs -f bot`: one line per processed upload; `bot run failed` means a source was unreachable,
  and the next run retries.
- From your monitoring tool, check `https://heatmap-360.contoso.example/api/health` returns 200 and the certificate
  has more than 20 days left.
- Logs are capped at 5 x 10 MB per container.

### Troubleshooting

| Symptom | Cause and fix |
|---|---|
| Browser certificate warning (option A) | Caddy has no certificate yet: `docker compose logs proxy`. Wrong or non-Production DNS key, or the account may not use the DNS API: fix `dns.env`, `docker compose up -d proxy`. |
| Browser certificate warning (option B) | The PC does not trust your CA, or the chain lacks the issuing CA (step 4 option B.3). |
| Name does not resolve on the LAN | Router DNS rebinding protection (step 3), or the record is missing. |
| `web` exits: "No unencrypted private key" / "does not belong" | `signin.pem` must hold the certificate **and** its key, without a password, both from step 6a. |
| `web` exits: "expired" | Renew the app certificate. |
| Sign-in error AADSTS50011 | The redirect URI in Entra does not match `HM360_PUBLIC_URL` + `/auth/callback` exactly. |
| Sign-in error AADSTS700027 / 700024 | `signin.pem` is not the certificate uploaded in step 6a, or the host clock is wrong. |
| Signed in, but "Activate your PIM group" | Activate in PIM, wait a minute, select **Check again**. The group IDs in `.env` must be the object IDs. |
| Uploads stay "queued" | `docker compose logs bot`; check outbound access. |
| `permission denied` in web or bot logs (Linux) | `sudo chown -R 1000:1000 <HM360_ROOT>/data` and the `signin.pem` owner (step 6a). |
| Port 443 already in use | Set `HM360_HTTPS_PORT` (for example 8443) and add the port to `HM360_PUBLIC_URL` and to the Entra redirect URI. |
| Too many uploads (429) | Per-address limits: 5 per 10 minutes and 20 per day; 500 per day in total. Raise `HM360_UPLOADS_PER_10MIN`, `HM360_UPLOADS_PER_DAY` and `HM360_UPLOADS_GLOBAL_DAY` in `.env` for big roll-outs. |

### Outbound access

The host needs outbound HTTPS (TCP 443) to:
- Sign-in and Graph: `login.microsoftonline.com`, `graph.microsoft.com`
- Certificates (option A): `acme-v02.api.letsencrypt.org` and your DNS host's API (GoDaddy: `api.godaddy.com`)
- Vulnerability and update sources: `www.cisa.gov`, `www.cve.org`, `services.nvd.nist.gov`, `api.msrc.microsoft.com`,
  `learn.microsoft.com`, `support.microsoft.com`, `api.github.com`, `raw.githubusercontent.com`, `api.first.org`,
  `hpia.hpcloud.hp.com`, `download.lenovo.com`, `downloads.dell.com`
- Service status, news and CVE feeds read by the pages: the feed hosts listed in `server/services.mjs`,
  `server/news.mjs`, `server/bluesky.mjs` (`public.api.bsky.app`) and `server/cves.mjs` (`radar.cloudflare.com`)
- Building the images: `registry-1.docker.io`, `production.cloudflare.docker.com`, `registry.npmjs.org`,
  `proxy.golang.org` (Caddy's DNS module), `dl-cdn.alpinelinux.org`

PCs need only TCP 443 to the host (and `speed.cloudflare.com` unless you use `-SkipSpeedTest`).

### Remove HeatMap 360

```bash
cd deploy/onprem && docker compose down --rmi local --volumes
```
Then delete `<HM360_ROOT>` (all uploads and results) and the code folder, the DNS record, the DNS API key, the
**HeatMap 360** app registration and the two groups, and the scanner scheduled task. Option B: revoke the certificate
on the CA.

## Security notes

- Keep it internal. If PCs outside the office must upload, use your VPN.
- Anyone who can reach port 443 can upload. Uploads are validated, size- and rate-limited, never executed, and
  cannot see other people's results.
- Admins see results only while their PIM activation is active.
- The DNS API key is the most powerful secret here: it can change your DNS. Keep `dns.env` readable by admins only.
- Report security problems as described in `SECURITY.md`.
