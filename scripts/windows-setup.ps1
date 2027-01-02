# Run in an ADMINISTRATOR PowerShell from the project folder:   .\scripts\windows-setup.ps1
#Requires -RunAsAdministrator
$hosts = "$env:SystemRoot\System32\drivers\etc\hosts"
foreach ($e in "127.0.0.1 idp.example.com", "127.0.0.1 sp.example.com") {
    if (-not (Select-String -Path $hosts -Pattern ([regex]::Escape($e)) -Quiet)) { Add-Content -Path $hosts -Value $e; Write-Host "added: $e" }
    else { Write-Host "already present: $e" }
}
$ca = Join-Path $PSScriptRoot "..\certs\ca\ca.crt"
if (-not (Test-Path $ca)) { Write-Error "certs\ca\ca.crt not found - run 'docker compose run --rm setup all' first"; exit 1 }
Import-Certificate -FilePath $ca -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
Write-Host "CA trusted for Windows (Chrome/Edge). Firefox: see docs/01-SETUP-GUIDE.md (import ca.crt in Firefox settings)."
