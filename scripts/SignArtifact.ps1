# SPDX-License-Identifier: GPL-3.0-or-later
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Path)
$ErrorActionPreference = 'Stop'
$thumbprint = "$env:NB_SIGN_THUMBPRINT".Trim()
if (!$thumbprint -and $env:NB_REQUIRE_SIGNING -ne '1') {
    Write-Warning 'Unsigned Windows build. Configure NB_SIGN_THUMBPRINT before public distribution.'
    return
}
if ($thumbprint -notmatch '^[a-fA-F0-9]{40}$') { throw 'Set NB_SIGN_THUMBPRINT to a code signing certificate thumbprint.' }
$cert = Get-Item -LiteralPath "Cert:\CurrentUser\My\$thumbprint"
if (!$cert.HasPrivateKey) { throw 'Code signing key is not available.' }
$timestamp = $env:NB_TIMESTAMP_URL
if (!$timestamp) { $timestamp = 'http://timestamp.digicert.com' }
$null = Set-AuthenticodeSignature -LiteralPath $Path -Certificate $cert -HashAlgorithm SHA256 -TimestampServer $timestamp
$sig = Get-AuthenticodeSignature -LiteralPath $Path
if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Thumbprint -ne $thumbprint -or !$sig.TimeStamperCertificate) {
    throw 'Windows signature, timestamp or signer verification failed.'
}
