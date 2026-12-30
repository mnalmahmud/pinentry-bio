# Installs, upgrades or removes pinentry-bio on Windows. Run it as administrator:
#   powershell -ExecutionPolicy Bypass -File install.ps1 [-Uninstall]
# On its own, as in `irm ... | iex`, it first downloads the newest release.
param([switch]$Uninstall, [string]$Binary)

# A block of its own, so that `iex` neither changes the settings of the terminal nor closes it.
& {
    $ErrorActionPreference = 'Stop'
    $user = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not $user.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run this in a terminal that you opened with "Run as administrator".'
    }
    if ([Environment]::OSVersion.Version.Build -lt 26100) { throw 'This needs Windows 11 24H2 or newer.' }

    # Only administrators can change files here, so no other program can replace ours.
    $folder = "$env:ProgramFiles\pinentry-bio"
    $program = "$folder\pinentry-bio.exe"
    $download = "$folder-download"

    if ($Uninstall) {
        if (Test-Path $folder) { Remove-Item -Recurse $folder }
        if ([Diagnostics.EventLog]::SourceExists('pinentry-bio')) {
            [Diagnostics.EventLog]::DeleteEventSource('pinentry-bio')
        }
        Write-Host 'Removed. What you saved is still there, but nothing can open it without pinentry-bio.'
        Write-Host 'Also remove the pinentry-program line from gpg-agent.conf.'
        return
    }

    try {
        if (-not $Binary -and $PSScriptRoot -and (Test-Path "$PSScriptRoot\pinentry-bio.exe")) {
            $Binary = "$PSScriptRoot\pinentry-bio.exe"
        }
        if (-not $Binary) {
            $url = $env:PINENTRY_BIO_URL
            if (-not $url) { $url = 'https://github.com/mnalmahmud/pinentry-bio/releases/latest/download' }
            # Unlike the variable, this also tells the truth to a program made for the other kind.
            $machine = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment'
            $kind = if ((Get-ItemProperty $machine).PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'aarch64' } else { 'x86_64' }
            $name = "pinentry-bio-windows-$kind"
            Write-Host "Downloading $name"
            if (Test-Path $download) { Remove-Item -Recurse $download }
            New-Item -ItemType Directory $download | Out-Null
            foreach ($file in 'SHA256SUMS', "$name.zip") {
                (New-Object Net.WebClient).DownloadFile("$url/$file", "$download\$file")
            }
            # Not Get-FileHash and Expand-Archive: those are scripts, which Windows blocks by default.
            $bytes = [IO.File]::ReadAllBytes("$download\$name.zip")
            $hash = [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($bytes)) -replace '-'
            if ((Get-Content "$download\SHA256SUMS") -notcontains "$hash  $name.zip") {
                throw 'The download is damaged. Nothing was changed.'
            }
            Add-Type -AssemblyName System.IO.Compression.FileSystem
            [IO.Compression.ZipFile]::ExtractToDirectory("$download\$name.zip", $download)
            $Binary = "$download\$name\pinentry-bio.exe"
        }

        # Before it replaces one that works.
        Unblock-File $Binary
        & $Binary --version
        if ($LASTEXITCODE -ne 0) { throw 'It does not start on this Windows. Install the latest updates.' }
        New-Item -ItemType Directory -Force $folder | Out-Null
        Copy-Item -Force $Binary $program
    }
    finally {
        if (Test-Path $download) { Remove-Item -Recurse $download }
    }
    if (-not [Diagnostics.EventLog]::SourceExists('pinentry-bio')) {
        [Diagnostics.EventLog]::CreateEventSource('pinentry-bio', 'Application')
    }
    Write-Host 'Installed. In your own terminal, see what to do next:'
    Write-Host "    & `"$program`" --check"
}
