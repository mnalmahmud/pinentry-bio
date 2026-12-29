# Installs or removes pinentry-bio on Windows. Run it as administrator:
#   powershell -ExecutionPolicy Bypass -File install.ps1 [-Uninstall]
param([switch]$Uninstall, [string]$Binary = "$PSScriptRoot\pinentry-bio.exe")
$ErrorActionPreference = 'Stop'

$user = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $user.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this in a terminal that you opened with "Run as administrator".'
}
if ([Environment]::OSVersion.Version.Build -lt 26100) { throw 'This needs Windows 11 24H2 or newer.' }

# Only administrators can change files here, so no other program can replace ours.
$folder = "$env:ProgramFiles\pinentry-bio"
$program = "$folder\pinentry-bio.exe"

if ($Uninstall) {
    if (Test-Path $folder) { Remove-Item -Recurse $folder }
    if ([Diagnostics.EventLog]::SourceExists('pinentry-bio')) {
        [Diagnostics.EventLog]::DeleteEventSource('pinentry-bio')
    }
    Write-Host 'Removed. What you saved is still there, but nothing can open it without pinentry-bio.'
    Write-Host 'Also remove the pinentry-program line from gpg-agent.conf.'
    exit
}

# Before it replaces one that works.
Unblock-File $Binary
& $Binary --version
if ($LASTEXITCODE -ne 0) { throw 'It does not start on this Windows. Install the latest updates.' }
New-Item -ItemType Directory -Force $folder | Out-Null
Copy-Item -Force $Binary $program
if (-not [Diagnostics.EventLog]::SourceExists('pinentry-bio')) {
    [Diagnostics.EventLog]::CreateEventSource('pinentry-bio', 'Application')
}
Write-Host 'Installed. In your own terminal, see what to do next:'
Write-Host "    & `"$program`" --check"
