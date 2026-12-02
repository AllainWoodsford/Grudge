# Signs a Grudge build with a code-signing certificate that exists only on this PC.
#   Run from an administrator PowerShell:   .\Sign-Build.ps1 -Path .\build\Grudge-next8.exe
#   Remove the certificate and its trust:   .\Sign-Build.ps1 -Remove
#
# What it does the first time:
#   1. Makes a certificate "Grudge local build (this PC only)" in the computer's certificate store. Its private key cannot be exported and
#      can only be used by administrators and SYSTEM.
#   2. Tells this PC to trust it: the public half is added to Trusted Root Certification Authorities and Trusted Publishers (computer-wide).
#   3. Signs the file.
# After that it reuses the same certificate.
#
# What this does NOT do: it does not make the file trusted on any other PC, and it gives Microsoft Defender no reputation to go on.
# Anything signed with this key shows as validly signed on this PC, so the key is worth protecting: anyone with administrator rights here could use it.
param([string]$Path, [switch]$Remove, [string]$Log)
$ErrorActionPreference = 'Stop'
$subject = 'CN=Grudge local build (this PC only)'
function Say($t) { Write-Host $t; if ($Log) { Add-Content -LiteralPath $Log -Value $t } }
try {
    $admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $admin) { throw 'Run this from an administrator PowerShell window.' }

    if ($Remove) {
        $n = 0
        foreach ($store in 'My', 'Root', 'TrustedPublisher') {
            Get-ChildItem "Cert:\LocalMachine\$store" | Where-Object Subject -eq $subject | ForEach-Object { Remove-Item $_.PSPath -DeleteKey -ErrorAction SilentlyContinue; if (Test-Path $_.PSPath) { Remove-Item $_.PSPath }; $n++ }
        }
        Say "Removed $n certificate entries. Files already signed keep their signature but no longer verify on this PC."
        exit 0
    }

    if (-not $Path) { throw 'Give the file to sign with -Path.' }
    $file = (Resolve-Path -LiteralPath $Path).Path

    $cert = Get-ChildItem Cert:\LocalMachine\My -CodeSigningCert | Where-Object { $_.Subject -eq $subject -and $_.HasPrivateKey -and $_.NotAfter -gt (Get-Date).AddDays(30) } | Sort-Object NotAfter -Descending | Select-Object -First 1
    if (-not $cert) {
        $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject $subject -CertStoreLocation Cert:\LocalMachine\My -KeyExportPolicy NonExportable -KeyAlgorithm RSA -KeyLength 3072 -HashAlgorithm SHA256 -NotAfter (Get-Date).AddYears(5)
        Say "Created certificate $($cert.Thumbprint), valid until $($cert.NotAfter.ToString('yyyy-MM-dd'))."
    } else { Say "Using existing certificate $($cert.Thumbprint)." }

    # trust: the public half only
    $public = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 (, $cert.Export('Cert'))
    foreach ($name in 'Root', 'TrustedPublisher') {
        $store = New-Object System.Security.Cryptography.X509Certificates.X509Store($name, 'LocalMachine')
        $store.Open('ReadWrite')
        if (-not ($store.Certificates | Where-Object Thumbprint -eq $cert.Thumbprint)) { $store.Add($public); Say "Added to the computer's $name store." }
        $store.Close()
    }

    $r = Set-AuthenticodeSignature -LiteralPath $file -Certificate $cert -HashAlgorithm SHA256
    $check = Get-AuthenticodeSignature -LiteralPath $file
    Say "Signed $file : $($check.Status) ($($check.SignerCertificate.Subject))"
    if ($check.Status -ne 'Valid') { throw "The signature does not verify: $($check.StatusMessage)" }
    exit 0
}
catch { Say "FAILED: $($_.Exception.Message)"; exit 1 }
