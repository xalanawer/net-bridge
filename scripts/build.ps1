# SPDX-License-Identifier: GPL-3.0-or-later
param(
    [ValidateSet('Release', 'Debug')]
    [string]$Configuration = 'Release',
    [ValidatePattern('^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$')]
    [string]$Version = '0.2.0',
    [ValidatePattern('^[0-9A-Za-z._-]*$')]
    [string]$Commit = '',
    [string]$OutDir = '',
    [switch]$BuildServer,
    [switch]$BuildInstaller,
    [switch]$SkipWintun,
    [switch]$SkipTests,
    [switch]$InPlace
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$syso = Join-Path $root 'netbridge_windows_amd64.syso'
$originalSyso = $null
$generated = $false
$embeddedSNI = Join-Path $root 'dist/.selfhost-sni.gz'
$createdSNI = $false
$stageDir = $null

Push-Location -LiteralPath $root
try {
    $goos = (& go env GOOS).Trim()
    $goarch = (& go env GOARCH).Trim()
    if ($LASTEXITCODE -ne 0 -or $goos -ne 'windows' -or $goarch -ne 'amd64') {
        throw "Use a windows/amd64 Go installation (detected $goos/$goarch)."
    }

    if (-not $OutDir) {
        $OutDir = Join-Path $root 'dist'
    } elseif (-not [IO.Path]::IsPathRooted($OutDir)) {
        $OutDir = Join-Path $root $OutDir
    }
    New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
    $OutDir = (Get-Item -LiteralPath $OutDir).FullName
    if ($BuildInstaller -and $Configuration -ne 'Release') { throw 'The installer requires a Release build.' }
    if ($BuildInstaller -and $SkipWintun) { throw 'The release installer requires official wintun.dll (do not combine -BuildInstaller with -SkipWintun).' }

    $wintunDir = $null
    if (-not $SkipWintun) {
        $wintunUrl = 'https://www.wintun.net/builds/wintun-0.14.1.zip'
        $wintunZipSha256 = '07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51'
        $wintunDllSha256 = 'e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce'
        $cacheDir = Join-Path $env:LOCALAPPDATA 'NetBridgeBuildCache'
        $cachedZip = Join-Path $cacheDir 'wintun-0.14.1.zip'
        $haveValidZip = $false
        if (Test-Path -LiteralPath $cachedZip -PathType Leaf) {
            $cachedHash = (Get-FileHash -LiteralPath $cachedZip -Algorithm SHA256).Hash.ToLowerInvariant()
            if ($cachedHash -eq $wintunZipSha256) { $haveValidZip = $true }
        }
        if (-not $haveValidZip) {
            New-Item -ItemType Directory -Path $cacheDir -Force | Out-Null
            $tmpZip = Join-Path $cacheDir ('wintun-' + [Guid]::NewGuid().ToString('N') + '.tmp')
            try {
                [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
                Invoke-WebRequest -Uri $wintunUrl -OutFile $tmpZip -UseBasicParsing -TimeoutSec 60
                $dlHash = (Get-FileHash -LiteralPath $tmpZip -Algorithm SHA256).Hash.ToLowerInvariant()
                if ($dlHash -ne $wintunZipSha256) {
                    throw "wintun-0.14.1.zip SHA-256 mismatch (got $dlHash)."
                }
                Move-Item -LiteralPath $tmpZip -Destination $cachedZip -Force
            }
            finally {
                if (Test-Path -LiteralPath $tmpZip) { Remove-Item -LiteralPath $tmpZip -Force -ErrorAction SilentlyContinue }
            }
        }
        $wintunDir = Join-Path $OutDir 'wintun'
        New-Item -ItemType Directory -Path $wintunDir -Force | Out-Null
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $zipArchive = [IO.Compression.ZipFile]::OpenRead($cachedZip)
        try {
            $dllEntry = $zipArchive.GetEntry('wintun/bin/amd64/wintun.dll')
            $licEntry = $zipArchive.GetEntry('wintun/LICENSE.txt')
            if ($null -eq $dllEntry -or $null -eq $licEntry) {
                throw 'Official wintun-0.14.1.zip is missing expected entries.'
            }
            $dllOut = Join-Path $wintunDir 'wintun.dll'
            $licOut = Join-Path $wintunDir 'LICENSE-wintun.txt'
            [IO.Compression.ZipFileExtensions]::ExtractToFile($dllEntry, $dllOut, $true)
            [IO.Compression.ZipFileExtensions]::ExtractToFile($licEntry, $licOut, $true)
        }
        finally {
            $zipArchive.Dispose()
        }
        $dllHash = (Get-FileHash -LiteralPath (Join-Path $wintunDir 'wintun.dll') -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($dllHash -ne $wintunDllSha256) {
            throw "Extracted wintun.dll SHA-256 mismatch (got $dllHash)."
        }
    }

    $git = Get-Command git -ErrorAction SilentlyContinue
    $hasGit = $git -and (Test-Path -LiteralPath (Join-Path $root '.git'))
    if (-not $Commit) {
        if ($hasGit) {
            $Commit = (& git rev-parse --short=12 HEAD 2>$null)
            if ($LASTEXITCODE -ne 0) { $Commit = '' }
        }
        if (-not $Commit) { $Commit = 'unknown' }
    } elseif ($Commit.Length -gt 12) {
        $Commit = $Commit.Substring(0, 12)
    }

    $epoch = $env:SOURCE_DATE_EPOCH
    if (-not $epoch -and $hasGit) {
        $epoch = (& git log -1 --format=%ct 2>$null)
        if ($LASTEXITCODE -ne 0) { $epoch = '' }
    }
    $buildDate = 'unknown'
    if ($epoch -and ($epoch -match '^\d+$')) {
        $buildDate = [DateTimeOffset]::FromUnixTimeSeconds([long]$epoch).UtcDateTime.ToString('yyyy-MM-ddTHH:mm:ssZ')
    }

    if (-not $SkipTests) {
        & go vet ./...
        if ($LASTEXITCODE -ne 0) { throw 'go vet failed.' }
        & go test -count=1 ./...
        if ($LASTEXITCODE -ne 0) { throw 'Tests failed.' }
    }

    # Generate Windows PE resource object (icon + VS_VERSION_INFO + application manifest).
    if (Test-Path -LiteralPath $syso) {
        $originalSyso = [IO.File]::ReadAllBytes($syso)
    }
    $generated = $true
    & go run ./scripts/genwinres.go -version $Version -ico ui/utils/icon.ico -manifest scripts/NetBridge.manifest -out $syso
    if ($LASTEXITCODE -ne 0) { throw 'Failed to generate Windows PE resources (.syso).' }

    $ldFlagsList = @(
        '-H', 'windowsgui',
        '-X', "main.appVersion=$Version",
        '-X', "main.appCommit=$Commit",
        '-X', "main.appDate=$buildDate"
    )
    if ($Configuration -eq 'Release') {
        $ldFlagsList = @('-s', '-w') + $ldFlagsList
    }
    $ldFlags = $ldFlagsList -join ' '

    $exeName = 'NetBridge.exe'
    if ($Configuration -eq 'Debug') {
        $exeName = 'NetBridge-debug.exe'
    }
    $tmp = Join-Path $OutDir ('.server-staging-' + [Guid]::NewGuid().ToString('N'))
    $stageDir = (New-Item -ItemType Directory -Path $tmp).FullName
    $prevGOOS = $env:GOOS
    $prevGOARCH = $env:GOARCH
    $prevCgo2 = $env:CGO_ENABLED
    $env:GOOS = 'linux'
    $env:GOARCH = 'amd64'
    $env:CGO_ENABLED = '0'
    try {
        $serverLdFlags = if ($Configuration -eq 'Release') { '-s -w' } else { '' }
        $smartdnsBin = Join-Path $stageDir 'netbridge-smartdns'
        & go build -trimpath -buildvcs=false "-ldflags=$serverLdFlags" -o $smartdnsBin ./server/smartdns
        if ($LASTEXITCODE -ne 0) { throw 'smartdns Linux build failed.' }

        if ($BuildServer) {
            $hyDnsBin = Join-Path $stageDir 'netbridge-hysteria-dns'
            & go build -trimpath -buildvcs=false "-ldflags=$serverLdFlags" -o $hyDnsBin ./server/hysteria-dns
            if ($LASTEXITCODE -ne 0) { throw 'hysteria-dns Linux build failed.' }
        }
    }
    finally {
        if ($null -eq $prevGOOS) { Remove-Item Env:GOOS -ErrorAction SilentlyContinue } else { $env:GOOS = $prevGOOS }
        if ($null -eq $prevGOARCH) { Remove-Item Env:GOARCH -ErrorAction SilentlyContinue } else { $env:GOARCH = $prevGOARCH }
        if ($null -eq $prevCgo2) { Remove-Item Env:CGO_ENABLED -ErrorAction SilentlyContinue } else { $env:CGO_ENABLED = $prevCgo2 }
    }

    # Include the matching Linux relay for explicit installation over SSH.
    [void][IO.Directory]::CreateDirectory((Split-Path -Parent $embeddedSNI))
    $payload = [IO.File]::Open($embeddedSNI, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write)
    $createdSNI = $true
    try {
        $zipStream = [IO.Compression.GZipStream]::new($payload, [IO.Compression.CompressionLevel]::Optimal, $true)
        try {
            $inputFile = [IO.File]::OpenRead($smartdnsBin)
            try { $inputFile.CopyTo($zipStream) } finally { $inputFile.Dispose() }
        } finally { $zipStream.Dispose() }
    } finally { $payload.Dispose() }
    $relayDigest = (Get-FileHash -LiteralPath $smartdnsBin -Algorithm SHA256).Hash.ToLowerInvariant()
    $ldFlags += " -X main.embeddedSNIHash=$relayDigest"

    $exe = Join-Path $OutDir $exeName
    $prevCgo = $env:CGO_ENABLED
    $env:CGO_ENABLED = '0'
    try {
        & go build -tags netbridge_sni -trimpath -buildvcs=false "-ldflags=$ldFlags" -o $exe .
        if ($LASTEXITCODE -ne 0) { throw 'Windows client build failed.' }
    }
    finally {
        if ($null -eq $prevCgo) { Remove-Item Env:CGO_ENABLED -ErrorAction SilentlyContinue } else { $env:CGO_ENABLED = $prevCgo }
    }

    if ($Configuration -eq 'Release') { & "$PSScriptRoot/SignArtifact.ps1" -Path $exe }
    if ($InPlace -and $Configuration -eq 'Release') {
        Copy-Item -LiteralPath $exe -Destination (Join-Path $root 'NetBridge.exe') -Force
    }

    $artifacts = [System.Collections.Generic.List[string]]::new()
    $artifacts.Add($exe)

    if ($BuildServer) {
        # Package each Linux server binary with LICENSE and THIRD_PARTY_NOTICES.md (GPL-3.0 / BSD-3-Clause).
        $licensePath = Join-Path $root 'LICENSE'
        $noticesPath = Join-Path $root 'docs\THIRD_PARTY_NOTICES.md'

        $smartdnsTar = Join-Path $OutDir "netbridge-smartdns-$Version-linux-amd64.tar.gz"
        & go run ./scripts/packrelease.go -mode targz -out $smartdnsTar `
            -entry "netbridge-smartdns=${smartdnsBin}:exec" `
            -entry "LICENSE=$licensePath" `
            -entry "THIRD_PARTY_NOTICES.md=$noticesPath"
        if ($LASTEXITCODE -ne 0) { throw 'Failed to package netbridge-smartdns tarball.' }
        $artifacts.Add($smartdnsTar)

        $hyDnsTar = Join-Path $OutDir "netbridge-hysteria-dns-$Version-linux-amd64.tar.gz"
        & go run ./scripts/packrelease.go -mode targz -out $hyDnsTar `
            -entry "netbridge-hysteria-dns=${hyDnsBin}:exec" `
            -entry "LICENSE=$licensePath" `
            -entry "THIRD_PARTY_NOTICES.md=$noticesPath"
        if ($LASTEXITCODE -ne 0) { throw 'Failed to package netbridge-hysteria-dns tarball.' }
        $artifacts.Add($hyDnsTar)

    }

    # Package Portable ZIP deterministically with proper license layout (bundles verified official wintun.dll unless -SkipWintun; never bundles sing-box).
    $anyUI = (& go list -m -f '{{.Dir}}' github.com/kirpicheff/anyui).Trim()
    if ($LASTEXITCODE -ne 0 -or -not $anyUI) { throw 'AnyUI module directory is unavailable.' }

    $zipSuffix = if ($Configuration -eq 'Debug') { '-debug' } else { '' }
    $zip = Join-Path $OutDir "NetBridge-$Version-win-x64$zipSuffix.zip"
    if (Test-Path -LiteralPath $zip) { Remove-Item -LiteralPath $zip -Force }
    $zipArgs = @(
        '-mode', 'zip',
        '-out', $zip,
        '-entry', "NetBridge.exe=${exe}:exec",
        '-entry', "UpdateNetBridgeDomains.bat=$(Join-Path $root 'UpdateNetBridgeDomains.bat'):exec",
        '-entry', "client.example.json=$(Join-Path $root 'client.example.json')",
        '-entry', "LICENSE=$(Join-Path $root 'LICENSE')",
        '-entry', "THIRD_PARTY_NOTICES.md=$(Join-Path $root 'docs\THIRD_PARTY_NOTICES.md')",
        '-entry', "licenses/anyui/LICENSE=$(Join-Path $anyUI 'LICENSE')",
        '-entry', "licenses/anyui/NOTICE=$(Join-Path $anyUI 'NOTICE')"
    )
    if ($wintunDir) {
        $zipArgs += @(
            '-entry', "wintun.dll=$(Join-Path $wintunDir 'wintun.dll')",
            '-entry', "LICENSE-wintun.txt=$(Join-Path $wintunDir 'LICENSE-wintun.txt')"
        )
    }
    & go run ./scripts/packrelease.go @zipArgs
    if ($LASTEXITCODE -ne 0) { throw 'Failed to package portable ZIP.' }
    $artifacts.Add($zip)

    $sbomPath = Join-Path $OutDir 'sbom.cdx.json'
    & go run ./scripts/packrelease.go -mode sbom -src (Join-Path $root 'sbom.cdx.json') -out $sbomPath -version $Version
    if ($LASTEXITCODE -ne 0) { throw 'Failed to generate release SBOM.' }
    $artifacts.Add($sbomPath)

    if ($BuildInstaller) {
        $iscc = (Get-Command iscc.exe -ErrorAction SilentlyContinue).Source
        if (-not $iscc) {
            foreach ($base in @("$env:LOCALAPPDATA\Programs", ${env:ProgramFiles(x86)}, $env:ProgramFiles)) {
                if (-not $base) { continue }
                $candidate = Join-Path $base 'Inno Setup 6\ISCC.exe'
                if (Test-Path -LiteralPath $candidate) { $iscc = $candidate; break }
            }
        }
        if (-not $iscc) { throw 'Install Inno Setup 6.7.3 or later.' }
        $fileVersion = ($Version -split '[-+]', 2)[0] + '.0'
        & $iscc '/Q' "/DAppVersion=$Version" "/DAppFileVersion=$fileVersion" "/DDistDir=$OutDir" "/DAnyUIDir=$anyUI" "/DWintunDir=$wintunDir" (Join-Path $PSScriptRoot 'installer.iss')
        if ($LASTEXITCODE -ne 0) { throw 'Installer compilation failed.' }
        & "$PSScriptRoot/SignArtifact.ps1" -Path (Join-Path $OutDir "NetBridge-$Version-win-x64-setup.exe")
        $artifacts.Add((Join-Path $OutDir "NetBridge-$Version-win-x64-setup.exe"))
    }

    # Write SHA256SUMS.txt in standard sha256sum format (LF line endings).
    $sumLines = foreach ($file in $artifacts) {
        $hash = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant()
        "$hash  $([IO.Path]::GetFileName($file))"
    }
    $sumsPath = Join-Path $OutDir 'SHA256SUMS.txt'
    [IO.File]::WriteAllText($sumsPath, ($sumLines -join "`n") + "`n", [Text.UTF8Encoding]::new($false))

    Get-Item -LiteralPath ($artifacts.ToArray() + @($sumsPath)) | Select-Object Name, Length | Format-Table -AutoSize
}
finally {
    if ($createdSNI) { Remove-Item -LiteralPath $embeddedSNI -Force }
    if ($null -ne $originalSyso) {
        [IO.File]::WriteAllBytes($syso, $originalSyso)
    } elseif ($generated -and (Test-Path -LiteralPath $syso)) {
        Remove-Item -LiteralPath $syso -Force -ErrorAction SilentlyContinue
    }
    if ($stageDir -and (Split-Path -Parent $stageDir) -eq $OutDir -and (Split-Path -Leaf $stageDir) -match '^\.server-staging-[a-f0-9]{32}$') {
        foreach ($binary in @('netbridge-smartdns', 'netbridge-hysteria-dns')) {
            Remove-Item -LiteralPath (Join-Path $stageDir $binary) -Force -ErrorAction SilentlyContinue
        }
        [IO.Directory]::Delete($stageDir, $false)
    }
    Pop-Location
}
