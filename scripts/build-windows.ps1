[CmdletBinding()]
param(
    [switch]$Package,
    [string]$BinaryDirectory,
    [string]$PackageDirectory,
    [ValidateSet('all','amd64','x64','arm64')][string]$Architecture
)

function Assert-PeArchitecture([string]$Path, [int]$Machine) {
    $reader = [IO.BinaryReader]::new([IO.File]::OpenRead($Path))
    try {
        $reader.BaseStream.Position = 0x3c
        $reader.BaseStream.Position = $reader.ReadUInt32()
        if ($reader.ReadUInt32() -ne 0x4550 -or $reader.ReadUInt16() -ne $Machine) {
            throw "Unexpected PE architecture in $Path"
        }
    } finally {
        $reader.Dispose()
    }
}

$ErrorActionPreference = 'Stop'
$project = Split-Path -Parent $PSScriptRoot
$hostArch = (& go env GOHOSTARCH).Trim()
if ($hostArch -notin 'amd64','arm64') { throw "Unsupported build host: $hostArch" }
if (!$Architecture) { $Architecture = if ($Package) { 'all' } else { $hostArch } }
if ($Architecture -eq 'x64') { $Architecture = 'amd64' }
if ($Architecture -eq 'all') {
    if (!$BinaryDirectory) { $BinaryDirectory = Join-Path $project 'dist/build' }
    foreach ($arch in 'amd64','arm64') {
        & $PSCommandPath -Architecture $arch -Package:$Package -PackageDirectory $PackageDirectory `
            -BinaryDirectory (Join-Path $BinaryDirectory "windows-$arch")
    }
    return
}

$targetCPU = if ($Architecture -eq 'amd64') { 'x64' } else { 'arm64' }
$hostCPU = if ($hostArch -eq 'amd64') { 'x64' } else { 'arm64' }
$rustCPU = if ($Architecture -eq 'amd64') { 'x86_64' } else { 'aarch64' }
$rustHost = if ($hostArch -eq 'amd64') { 'x86_64' } else { 'aarch64' }
$rustTarget = "$rustCPU-pc-windows-msvc"
$toolchain = "1.88.0-$rustHost-pc-windows-msvc"
$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio/Installer/vswhere.exe'
$component = if ($Architecture -eq 'arm64') { 'ARM64' } else { 'x86.x64' }
$vs = & $vswhere -latest -products '*' -requires "Microsoft.VisualStudio.Component.VC.Tools.$component" -property installationPath
if (!$vs) { throw "Install the Visual Studio C++ $targetCPU build tools and Windows SDK." }
$devCmd = Join-Path $vs 'Common7/Tools/VsDevCmd.bat'
$environmentBefore = @{}
Get-ChildItem Env: | ForEach-Object { $environmentBefore[$_.Name] = $_.Value }
$resources = Join-Path $project 'assets/windows'
$resource = Join-Path $resources "guestgate_windows_$Architecture.syso"
$temporary = Join-Path $resources ([IO.Path]::GetRandomFileName())
Push-Location -LiteralPath $project
try {
    $devEnv = & $env:ComSpec /d /c "call `"$devCmd`" -no_logo -arch=$targetCPU -host_arch=$hostCPU >nul && set"
    if ($LASTEXITCODE) { throw "Could not initialize the $targetCPU Visual Studio environment." }
    foreach ($line in $devEnv) {
        if ($line -match '^([^=]+)=(.*)$') {
            [Environment]::SetEnvironmentVariable($Matches[1], $Matches[2], 'Process')
        }
    }
    $env:GOOS = 'windows'
    $env:GOARCH = $Architecture
    if ($Architecture -eq 'arm64' -and !(Get-Command clang.exe -ErrorAction SilentlyContinue)) {
        throw 'Add clang.exe to PATH to build the ARM64 recorder.'
    }
    if (Get-Command llvm-windres.exe -ErrorAction SilentlyContinue) {
        & llvm-windres.exe "--target=$rustCPU-w64-mingw32" -i assets/windows/guestgate.rc -O coff -o $temporary
    } elseif (Get-Command llvm-cvtres.exe -ErrorAction SilentlyContinue) {
        & rc.exe /nologo "/fo$temporary.res" assets/windows/guestgate.rc
        if ($LASTEXITCODE) { throw "rc.exe exited with code $LASTEXITCODE" }
        & llvm-cvtres.exe "/machine:$targetCPU" "/out:$temporary" "$temporary.res"
    } elseif ($Architecture -eq 'amd64' -and (Get-Command windres.exe -ErrorAction SilentlyContinue)) {
        $preprocessor = @()
        if (Get-Command cat.exe -ErrorAction SilentlyContinue) { $preprocessor += '--preprocessor=cat' }
        & windres.exe --target=pe-x86-64 @preprocessor -i assets/windows/guestgate.rc -O coff -o $temporary
    } else {
        throw 'Add llvm-windres.exe or llvm-cvtres.exe to PATH to compile executable resources.'
    }
    if ($LASTEXITCODE) { throw "Resource compilation failed ($LASTEXITCODE)" }
    if ([IO.File]::Exists($resource)) {
        [IO.File]::Replace($temporary, $resource, [System.Management.Automation.Language.NullString]::Value)
    } else {
        [IO.File]::Move($temporary, $resource)
    }
    if (!$BinaryDirectory) { $BinaryDirectory = $project }
    New-Item -ItemType Directory -Path $BinaryDirectory -Force | Out-Null
    $exe = Join-Path $BinaryDirectory 'GuestGate.exe'
    $dll = Join-Path $BinaryDirectory 'GuestGateRecorder.dll'
    $cargoOut = Join-Path $project 'native/recorder/target'
    & cargo "+$toolchain" build --release --locked --target $rustTarget --target-dir $cargoOut --manifest-path native/recorder/Cargo.toml
    if ($LASTEXITCODE) { throw "Recorder build failed ($LASTEXITCODE)" }
    Copy-Item -LiteralPath "$cargoOut/$rustTarget/release/guestgate_recorder.dll" -Destination $dll -Force
    & go build -tags production -ldflags '-H windowsgui' -o $exe .
    if ($LASTEXITCODE) { throw "go build exited with code $LASTEXITCODE" }
    $machine = if ($Architecture -eq 'amd64') { 0x8664 } else { 0xAA64 }
    Assert-PeArchitecture $exe $machine
    Assert-PeArchitecture $dll $machine
    if ($Package) {
        $version = (Get-Item -LiteralPath $exe).VersionInfo.ProductVersion
        if (!$PackageDirectory) { $PackageDirectory = Join-Path $project "dist" }
        $output = Join-Path $PackageDirectory "GuestGate-v$version-windows-$Architecture"
        New-Item -ItemType Directory -Force -Path $output | Out-Null
        Copy-Item -LiteralPath $exe,$dll,'wechat-qr.svg' -Destination $output
        $readmeFiles = @('README.md', 'README_EN.md')
        foreach ($file in $readmeFiles) {
            $readme = [IO.File]::ReadAllText((Join-Path $project $file))
            $readme = [regex]::Replace($readme, '(?m)^!\[[^\]]*\]\(\./UI\.png\)\r?\n', '')
            [IO.File]::WriteAllText((Join-Path $output $file), $readme)
        }
        $trust = '../ProxyLane/third_party/tls-trust'
        $thirdParty = [ordered]@{
            'ProxyLane' = '../ProxyLane/LICENSE'
            'TLS trust notices' = "$trust/NOTICE.txt"
            'webpki-root-certs' = "$trust/LICENSE-webpki-root-certs.txt"
            'rustls-platform-verifier' = "$trust/LICENSE-rustls-platform-verifier.txt"
            'h3-quinn' = '../ProxyLane/third_party/h3-quinn/LICENSE'
        }
        $separator = '=' * 72
        $licenseParts = @(
            [IO.File]::ReadAllText((Join-Path $project 'LICENSE'))
            "$separator`r`nThird-Party Software Licenses`r`n$separator"
            foreach ($entry in $thirdParty.GetEnumerator()) {
                "$($entry.Key) ($([IO.Path]::GetFileName($entry.Value)))`r`n$separator"
                [IO.File]::ReadAllText((Join-Path $project $entry.Value))
            }
        )
        [IO.File]::WriteAllText((Join-Path $output 'LICENSE'), ($licenseParts -join "`r`n`r`n"))
        # Use explicit archive entries so old staging directories cannot add obsolete files.
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $archivePath = Join-Path $PackageDirectory ([IO.Path]::GetRandomFileName())
        try {
            $archive = [IO.Compression.ZipFile]::Open($archivePath, [IO.Compression.ZipArchiveMode]::Create)
            try {
                foreach ($entry in (@('GuestGate.exe','GuestGateRecorder.dll','LICENSE','wechat-qr.svg') + $readmeFiles)) {
                    [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive, (Join-Path $output $entry), $entry)
                }
            } finally {
                $archive.Dispose()
            }
            Move-Item -LiteralPath $archivePath -Destination "$output.zip" -Force
        } finally {
            if (Test-Path -LiteralPath $archivePath) { Remove-Item -LiteralPath $archivePath }
        }
    }
} finally {
    foreach ($path in $temporary,"$temporary.res") {
        if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path }
    }
    Get-ChildItem Env: | Where-Object { !$environmentBefore.ContainsKey($_.Name) } |
        ForEach-Object { [Environment]::SetEnvironmentVariable($_.Name, $null, 'Process') }
    foreach ($entry in $environmentBefore.GetEnumerator()) {
        [Environment]::SetEnvironmentVariable($entry.Key, $entry.Value, 'Process')
    }
    Pop-Location
}
