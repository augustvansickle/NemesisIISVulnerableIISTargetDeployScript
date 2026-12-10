<#
.SYNOPSIS
  Builds a deliberately vulnerable IIS / ASP.NET Framework lab for practising detection of
  NemesIIS (CVE-2026-142748) with nemesiis_scanner.py.

.DESCRIPTION
  Self-contained: embeds every file it deploys. Run in an elevated PowerShell on a Windows x64
  machine. Idempotent - safe to re-run.

  !! This configuration is intentionally insecure (detailed errors, validation disabled,
  !! cookieless sessions, request limits raised). Use only on an isolated lab VM / host-only
  !! network. Never expose it to the internet or a production network.

  Tested on: Windows 10 Enterprise Evaluation 19045 (x64), .NET Framework 4.8 (clr 4.8.4515.0),
  aspnet_filter.dll 4.8.4084.0, WinSxS aspnet_webadmin 4.0.15805.0. Do NOT install cumulative
  updates before testing - a patched host may not be vulnerable.

.PARAMETER Force
  Skip the confirmation prompt.

.EXAMPLE
  Set-ExecutionPolicy -Scope Process Bypass -Force
  .\Setup-NemesIISLab.ps1
#>
#Requires -RunAsAdministrator
[CmdletBinding()]
param([switch]$Force)

$ErrorActionPreference = 'Stop'
$WebRoot  = 'C:\inetpub\wwwroot'
$TempDir  = 'C:\aspnet_temp'
$AppCmd   = "$env:windir\System32\inetsrv\appcmd.exe"

if (-not [Environment]::Is64BitOperatingSystem) { throw 'This lab requires 64-bit Windows.' }

Write-Warning 'This builds an intentionally vulnerable web server. Use an isolated lab network only.'
if (-not $Force) {
  if ((Read-Host 'Type YES to continue') -ne 'YES') { return }
}

# ---------------------------------------------------------------- embedded files
$webConfig = @'
<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <system.web>
    <!-- debug MUST be false: with true the injection lands outside a method (BC30217) -->
    <compilation debug="false" targetFramework="4.8" tempDirectory="C:\aspnet_temp" />
    <!-- Gadget A: legacy path handling (enables multi-dot traversal) -->
    <!-- Gadget C: no invalid path characters -->
    <httpRuntime targetFramework="4.5" maxUrlLength="65534" maxQueryStringLength="65534" requestPathInvalidCharacters="" />
    <!-- Gadget B: cookieless sessions via aspnet_filter.dll; must be UseUri -->
    <sessionState cookieless="UseUri" />
    <customErrors mode="Off" />
    <pages validateRequest="false" />
  </system.web>
  <system.webServer>
    <modules runAllManagedModulesForAllRequests="true" />
    <httpErrors errorMode="Detailed" />
    <security>
      <requestFiltering allowDoubleEscaping="true" allowHighBitCharacters="true">
        <requestLimits maxUrl="65534" maxQueryString="65534" />
        <verbs allowUnlisted="true" />
      </requestFiltering>
    </security>
  </system.webServer>
</configuration>
'@

# Keep minimal: no <script runat="server"> and no <%= %> (they break the injected VB).
$defaultAspx = @'
<%@ Page Language="VB" %>
<!DOCTYPE html>
<html>
<head><title>NemesIIS Lab</title></head>
<body>
<p>NemesIIS lab target</p>
</body>
</html>
'@

$adminConfig = @'
<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <system.webServer>
    <security>
      <authentication>
        <anonymousAuthentication enabled="false" />
        <windowsAuthentication enabled="true" />
      </authentication>
    </security>
  </system.webServer>
</configuration>
'@

$secretAspx = @'
<%@ Page Language="VB" %>
<html><body>admin area</body></html>
'@

function Write-Utf8NoBom($Path, $Text) {
  New-Item -ItemType Directory -Force (Split-Path $Path) | Out-Null
  [IO.File]::WriteAllText($Path, $Text, (New-Object Text.UTF8Encoding($false)))
}

# ---------------------------------------------------------------- 1. IIS features
Write-Host '[1/7] Enabling IIS features'
$features = 'IIS-WebServerRole','IIS-WebServer','IIS-CommonHttpFeatures','IIS-DefaultDocument',
  'IIS-StaticContent','IIS-HttpErrors','IIS-ApplicationDevelopment','IIS-NetFxExtensibility45',
  'IIS-ASPNET45','IIS-ISAPIExtensions','IIS-ISAPIFilter','IIS-ASP','IIS-ApplicationInit',
  'IIS-WindowsAuthentication','IIS-URLAuthorization','IIS-HttpTracing','IIS-RequestMonitor',
  'IIS-IIS6ManagementCompatibility','IIS-Metabase','IIS-ManagementConsole'
$needReboot = $false
foreach ($f in $features) {
  $r = Enable-WindowsOptionalFeature -Online -FeatureName $f -All -NoRestart
  if ($r.RestartNeeded) { $needReboot = $true }
  Write-Host "      $f"
}

# ---------------------------------------------------------------- 2. HTTP.sys
Write-Host '[2/7] HTTP.sys limits'
$k = 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters'
New-Item -Path $k -Force | Out-Null
Set-ItemProperty $k MaxFieldLength       65534 -Type DWord
Set-ItemProperty $k MaxRequestBytes      65534 -Type DWord
Set-ItemProperty $k UrlSegmentMaxLength  32766 -Type DWord

# ---------------------------------------------------------------- 3. temp dir
Write-Host '[3/7] ASP.NET temp directory'
New-Item -ItemType Directory -Force $TempDir | Out-Null
icacls $TempDir /grant 'IIS_IUSRS:(OI)(CI)M' | Out-Null

# ---------------------------------------------------------------- 4. web root
Write-Host '[4/7] Deploying web root'
Write-Utf8NoBom "$WebRoot\web.config"        $webConfig
Write-Utf8NoBom "$WebRoot\Default.aspx"      $defaultAspx
Write-Utf8NoBom "$WebRoot\admin\web.config" $adminConfig
Write-Utf8NoBom "$WebRoot\admin\Secret.aspx" $secretAspx
Remove-Item "$WebRoot\iisstart.htm" -ErrorAction SilentlyContinue

# ---------------------------------------------------------------- 5. IIS config
Write-Host '[5/7] Unlocking auth sections, configuring app pool'
& $AppCmd unlock config -section:system.webServer/security/authentication/windowsAuthentication | Out-Null
& $AppCmd unlock config -section:system.webServer/security/authentication/anonymousAuthentication | Out-Null
& $AppCmd set apppool DefaultAppPool /managedRuntimeVersion:v4.0 /managedPipelineMode:Integrated /enable32BitAppOnWin64:false | Out-Null

# ---------------------------------------------------------------- 6. firewall
Write-Host '[6/7] Firewall rule (TCP 80)'
if (-not (Get-NetFirewallRule -DisplayName 'NemesIIS Lab HTTP 80' -ErrorAction SilentlyContinue)) {
  New-NetFirewallRule -DisplayName 'NemesIIS Lab HTTP 80' -Direction Inbound -Protocol TCP -LocalPort 80 -Action Allow | Out-Null
}

# ---------------------------------------------------------------- 7. restart
Write-Host '[7/7] Restarting HTTP / W3SVC'
net stop http /y 2>&1 | Out-Null
net start w3svc 2>&1 | Out-Null
if ((Get-Service W3SVC).Status -ne 'Running') { Start-Service W3SVC }

# ---------------------------------------------------------------- summary
$component = Get-ChildItem C:\Windows\WinSxS -Filter 'amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_*' -Directory |
  Where-Object { Test-Path "$($_.FullName)\default.aspx" } | Select-Object -First 1 -ExpandProperty Name
$ip = (Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notmatch '^(127\.|169\.254)' } |
  Select-Object -First 1 -ExpandProperty IPAddress)

Write-Host ''
Write-Host '=== Lab ready ===' -ForegroundColor Green
if ($needReboot) { Write-Warning 'Windows requested a reboot. Reboot before testing.' }
Write-Host "Target:               http://$ip/"
Write-Host "aspnet_filter.dll:    $((Get-Item "$env:windir\Microsoft.NET\Framework64\v4.0.30319\aspnet_filter.dll").VersionInfo.FileVersion)"
if ($component) {
  Write-Host "WinSxS component:     $component"
  Write-Host ''
  Write-Host 'Scan from your attacker VM:'
  Write-Host "  python3 nemesiis_scanner.py http://$ip --winsxs-component $component"
} else {
  Write-Warning 'No amd64 aspnet_webadmin WinSxS component with default.aspx was found; the lab will not work on this OS build.'
}
Write-Host ''
Write-Host 'Fingerprint checks (expect 302 / 401 / 302):'
foreach ($u in '/', '/admin/', '/(X(A))/Default.aspx') {
  $code = (curl.exe -s -o NUL -w '%{http_code}' --max-time 30 "http://localhost$u")
  Write-Host ("  {0,-24} {1}" -f $u, $code)
}
