# Container runner for Maester (maester365/maester): Entra ID and Microsoft 365 security checks, read-only, pinned.
# PowerShell 7 and the Maester, Pester, Microsoft Graph, Exchange Online and DnsClient-PS modules live only in this image;
# nothing is installed on a computer. run.ps1 reads short-lived access tokens from stdin (never an argument or environment
# variable), runs the checks and writes summary.json and report.html to /out. The tokens come from
# tools/entraposture/Invoke-MaesterScan.ps1. ExchangeOnlineManagement lets the CISA SCuBA Exchange checks (MS.EXO) run;
# DnsClient-PS lets the SPF, DKIM and DMARC checks look up public DNS records on Linux. ExchangeOnlineManagement 3.10+
# needs PowerShell 7.6. Microsoft no longer publishes mcr.microsoft.com/powershell (no 7.6 tag), so the base is
# Microsoft's .NET 10 SDK image on Ubuntu 24.04, which ships PowerShell 7.6.
FROM mcr.microsoft.com/dotnet/sdk:10.0-noble
SHELL ["pwsh", "-NoProfile", "-Command", "$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue';"]
RUN Set-PSRepository PSGallery -InstallationPolicy Trusted; \
    Install-Module Microsoft.Graph.Authentication -RequiredVersion 2.32.0 -Scope AllUsers; \
    Install-Module Pester -RequiredVersion 5.7.1 -Scope AllUsers -SkipPublisherCheck; \
    Install-Module Maester -RequiredVersion 2.3.0 -Scope AllUsers; \
    Install-Module ExchangeOnlineManagement -RequiredVersion 3.11.1 -Scope AllUsers; \
    Install-Module DnsClient-PS -RequiredVersion 1.1.1 -Scope AllUsers; \
    New-Item -ItemType Directory /maester | Out-Null; \
    Copy-Item -Recurse (Join-Path (Get-Module -ListAvailable Maester).ModuleBase 'maester-tests') /maester/tests; \
    Remove-Item -Recurse -Force /maester/tests/ad; \
    useradd --create-home --uid 10001 maester; \
    New-Item -ItemType Directory /out | Out-Null; chown -R maester /out /maester
COPY run.ps1 /maester/run.ps1
USER maester
WORKDIR /maester
ENV POWERSHELL_TELEMETRY_OPTOUT=1 POWERSHELL_UPDATECHECK=Off
ENTRYPOINT ["pwsh", "-NoProfile", "-NonInteractive", "-File", "/maester/run.ps1"]
