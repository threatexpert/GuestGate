# GuestGate file client. Run from a terminal: .\guestgate-files.ps1 [-Folder PATH]
[CmdletBinding()]
param(
    [Parameter(Position=0)][string] $Gateway,
    [Parameter(Position=1)][int] $Port,
    [Parameter(Position=2)][string] $Folder,
    [string] $Token
)

$ErrorActionPreference = 'Stop'
$chunk = 512 * 1024
$maxFrame = 131072
$defaultGateway = '' # session gateway
$defaultPort = 0 # session port
$defaultToken = '' # session token
$isWin = [IO.Path]::DirectorySeparatorChar -eq '\'
$comparer = if ($isWin) { [StringComparer]::OrdinalIgnoreCase } else { [StringComparer]::Ordinal }
$staged = [Collections.Generic.HashSet[string]]::new($comparer)
$utf8 = [Text.UTF8Encoding]::new($false, $true)
$transfers = @{}
$pages = @{}

function Send-Frame($Message) {
    $line = ConvertTo-Json -InputObject $Message -Depth 6 -Compress
    $data = $utf8.GetBytes($line + [char]10)
    if ($data.Length -gt $maxFrame) { throw 'Reply exceeds frame limit' }
    $stream.Write($data, 0, $data.Length)
}

function Receive-Frame {
    $frame = [IO.MemoryStream]::new()
    try {
        while ($true) {
            if ($incoming.Position -eq $incoming.Count) {
                $incoming.Count = $stream.Read($incoming.Bytes, 0, $incoming.Bytes.Length)
                $incoming.Position = 0
                if ($incoming.Count -eq 0) { throw [IO.EndOfStreamException]::new('GuestGate disconnected') }
            }
            $available = $incoming.Count - $incoming.Position
            $end = [Array]::IndexOf($incoming.Bytes, [byte]10, $incoming.Position, $available)
            $count = if ($end -ge 0) { $end - $incoming.Position } else { $available }
            if ($frame.Length + $count + 1 -gt $maxFrame) { throw 'Frame exceeds limit' }
            $frame.Write($incoming.Bytes, $incoming.Position, $count)
            $incoming.Position += $count
            if ($end -ge 0) {
                $incoming.Position++
                return (ConvertFrom-Json -InputObject $utf8.GetString($frame.ToArray()))
            }
        }
    } finally { $frame.Dispose() }
}

# Receive-Frame can read beyond the header's LF. Consume its buffered bytes
# before reading the rest of the body directly into the reusable transfer buffer.
function Receive-UploadBody([int]$Size) {
    $copied = [Math]::Min($Size, $incoming.Count - $incoming.Position)
    [Buffer]::BlockCopy($incoming.Bytes, $incoming.Position, $transferBuffer, 0, $copied)
    $incoming.Position += $copied
    while ($copied -lt $Size) {
        $n = $stream.Read($transferBuffer, $copied, $Size - $copied)
        if (!$n) { throw [IO.EndOfStreamException]::new('Truncated upload body') }
        $copied += $n
    }
}

function Get-Attributes($Path) {
    try { return [IO.File]::GetAttributes($Path) }
    catch {
        $cause = $_.Exception.GetBaseException()
        if ($cause -is [IO.FileNotFoundException] -or $cause -is [IO.DirectoryNotFoundException]) { return $null }
        throw
    }
}

function Resolve-SharedPath([string]$Relative, [bool]$AllowRoot = $false) {
    if ($Relative.Length -eq 0 -and $AllowRoot) { return $root }
    if ($Relative.Length -eq 0 -or $Relative.Length -gt 4096) { throw 'Invalid relative path' }
    $path = $root
    foreach ($part in $Relative.Split('/')) {
        if ($part -in @('', '.', '..') -or
            $part.IndexOfAny([IO.Path]::GetInvalidFileNameChars()) -ge 0) { throw 'Invalid path component' }
        if ($isWin -and ($part.EndsWith('.') -or $part.EndsWith(' ') -or
            $part -match '^(CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[1-9\u00b9\u00b2\u00b3])(?:\.|$)')) {
            throw 'Invalid Windows path component'
        }
        $path = [IO.Path]::Combine($path, $part)
        if ($staged.Contains($path)) { throw 'Upload is in progress' }
        $attr = Get-Attributes $path
        if ($null -ne $attr -and ($attr -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'Symbolic links and reparse points cannot be opened'
        }
    }
    return $path
}

function Get-EntryKind($Item) {
    if ($Item.Attributes -band [IO.FileAttributes]::ReparsePoint) { return 'link' }
    if ($Item -is [IO.DirectoryInfo]) { return 'dir' }
    if (!$isWin) {
        # FileInfo also represents FIFOs, sockets and devices on Unix.
        $mode = (Get-Item -LiteralPath $Item.FullName -Force).UnixMode
        if (!$mode -or $mode[0] -ne '-') { return 'other' }
    }
    return 'file'
}

function Get-Page($Request) {
    $path = Resolve-SharedPath $Request.path $true
    $cursor = [string]$Request.cursor
    if ($cursor) {
        if (!$pages.ContainsKey($cursor)) { throw 'Directory cursor expired' }
        $page = $pages[$cursor]
        $pages.Remove($cursor)
        if ($page.Path -cne $path) {
            $page.Items.Dispose()
            throw 'Directory cursor does not match'
        }
    } else {
        $page = @{ Path=$path; Items=([IO.DirectoryInfo]::new($path)).EnumerateFileSystemInfos().GetEnumerator() }
    }
    $entries = [Collections.Generic.List[object]]::new()
    $keep = $false
    try {
        while ($page.Items.MoveNext()) {
            $item = $page.Items.Current
            if ($staged.Contains($item.FullName)) { continue }
            if ($item.Name -match '[:\\\p{Cc}]') { continue }
            if (!$item.Exists) { continue }
            $kind = Get-EntryKind $item
            $length = if ($kind -eq 'file') { $item.Length } else { 0 }
            $entries.Add(@{name=$item.Name; kind=$kind; size=$length; modified=([DateTimeOffset]$item.LastWriteTimeUtc).ToUnixTimeSeconds()})
            if ($entries.Count -eq 64) {
                if ($pages.Count -ge 8) {
                    $stale = @($pages.Keys)[0]
                    $pages[$stale].Items.Dispose()
                    $pages.Remove($stale)
                }
                $next = [Guid]::NewGuid().ToString('N')
                $pages[$next] = $page
                $keep = $true
                return @{entries=$entries.ToArray(); cursor=$next}
            }
        }
        return @{entries=$entries.ToArray(); cursor=''}
    } finally {
        if (!$keep) { $page.Items.Dispose() }
    }
}

function Close-Transfer([string]$Key) {
    if (!$transfers.ContainsKey($Key)) { return }
    $state = $transfers[$Key]
    $transfers.Remove($Key)
    try { $state.File.Dispose() } finally {
        if ($state.Temp) {
            [void]$staged.Remove($state.Temp)
            [IO.File]::Delete($state.Temp)
        }
    }
}

function Invoke-FileRequest($Request) {
    $op = [string]$Request.op
    if ($op -ceq 'list') { return Get-Page $Request }
    if ($op -ceq 'delete') {
        $path = Resolve-SharedPath $Request.path
        $kind = Get-EntryKind (Get-Item -LiteralPath $path -Force)
        if ($kind -eq 'dir') { [IO.Directory]::Delete($path, $false) }
        elseif ($kind -eq 'file') { [IO.File]::Delete($path) }
        else { throw 'Only regular files and empty directories can be deleted' }
        return @{}
    }
    $key = [string]$Request.transfer
    if (!$key -or $key.Length -gt 128) { throw 'Invalid transfer identifier' }
    if ($op -cin @('readOpen', 'writeOpen')) {
        if ($transfers.ContainsKey($key) -or $transfers.Count -ge 4) { throw 'Transfer already open or too many transfers' }
        $path = Resolve-SharedPath $Request.path
        if ($op -ceq 'readOpen') {
            if ((Get-EntryKind (Get-Item -LiteralPath $path -Force)) -ne 'file') { throw 'Select a regular file' }
            $file = [IO.File]::Open($path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
            try {
                $size = $file.Length
                $transfers[$key] = @{File=$file; Size=$size}
                return @{size=$size}
            } catch { $file.Dispose(); throw }
        }
        if ([int64]$Request.size -lt 0) { throw 'Invalid upload size' }
        if ($null -ne (Get-Attributes $path)) { throw 'A file with this name already exists' }
        while ($true) {
            $name = [IO.Path]::ChangeExtension([IO.Path]::GetRandomFileName(), '.tmp')
            $temp = [IO.Path]::Combine([IO.Path]::GetDirectoryName($path), $name)
            if ($comparer.Equals($temp, $path)) { continue }
            try {
                $file = [IO.File]::Open($temp, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
                break
            } catch [IO.IOException] {
                if (![IO.File]::Exists($temp) -and ![IO.Directory]::Exists($temp)) { throw }
            }
        }
        [void]$staged.Add($temp)
        $transfers[$key] = @{File=$file; Size=[int64]$Request.size; Temp=$temp; Target=$Request.path}
        return @{}
    }
    if ($op -ceq 'abort') { Close-Transfer $key; return @{} }
    if (!$transfers.ContainsKey($key)) { throw 'Unknown transfer' }
    $state = $transfers[$key]
    $file = $state.File
    if ($op -cin @('read','write') -and [int64]$Request.offset -ne $file.Position) { throw 'Unexpected transfer offset' }
    $remaining = $state.Size - $file.Position
    if ($op -ceq 'read' -and !$state.Temp) {
        if (($Request.size -isnot [int] -and $Request.size -isnot [long]) -or
            $Request.size -le 0 -or $Request.size -gt $chunk) { throw 'Invalid download chunk size' }
        $count = [int][Math]::Min([int64]$Request.size, $remaining)
        $used = 0
        while ($used -lt $count) {
            $n = $file.Read($transferBuffer, $used, $count - $used)
            if (!$n) { throw 'Source file changed during transfer' }
            $used += $n
        }
        return @{encoding='raw'; size=$count; eof=($count -eq $remaining)}
    }
    if ($op -ceq 'write' -and $state.Temp) {
        $count = [int]$Request.size
        if ($count -gt $remaining) { throw 'Invalid upload chunk size' }
        $file.Write($transferBuffer, 0, $count)
        return @{}
    }
    if ($op -ceq 'finish') {
        try {
            if ($file.Position -ne $state.Size) { throw 'Incomplete transfer' }
            $file.Dispose()
            if ($state.Temp) {
                $path = Resolve-SharedPath $state.Target
                [IO.File]::Move($state.Temp, $path)
            }
        } finally { Close-Transfer $key }
        return @{}
    }
    throw 'Unsupported file operation'
}

if (!$PSBoundParameters.ContainsKey('Token')) { $Token = $defaultToken }
if (!$Token) { throw 'Get a new client script from the current GuestGate file manager' }
if (!$PSBoundParameters.ContainsKey('Gateway')) { $Gateway = $defaultGateway }
if (!$PSBoundParameters.ContainsKey('Port')) { $Port = $defaultPort }
if (!$Gateway) { $Gateway = Read-Host 'Virtual gateway IPv4' }
if (!$PSBoundParameters.ContainsKey('Port') -and !$Port) { $Port = [int](Read-Host 'Virtual port') }
if ($Port -lt 1 -or $Port -gt 65535) { throw 'Enter a valid virtual port' }
if (!$PSBoundParameters.ContainsKey('Folder')) {
    $Folder = if ($isWin) { 'C:\' } else { '/' }
}
if ([string]::IsNullOrWhiteSpace($Folder)) { return }
$item = Get-Item -LiteralPath $Folder -Force
if ($item -isnot [IO.DirectoryInfo] -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'Choose an existing directory (not a reparse point)'
}
$root = $item.FullName
$address = [Net.IPAddress]::Parse($Gateway)
if ($address.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork) { throw 'Enter a virtual gateway IPv4 address' }
Write-Host "Sharing for this GuestGate session: $root"

$client = [Net.Sockets.TcpClient]::new()
try {
    $connect = $client.ConnectAsync($address, $Port)
    if (!$connect.Wait(10000)) { throw 'Connection timed out' }
    $client.ReceiveTimeout = 120000
    $client.NoDelay = $true
    $stream = $client.GetStream()
    $incoming = @{Bytes=[byte[]]::new(8192); Position=0; Count=0}
    $transferBuffer = [byte[]]::new($chunk)
    Send-Frame @{op='hello'; token=$Token}
    try { $ready = Receive-Frame }
    catch [IO.EndOfStreamException] { throw 'Session expired or unavailable. Get a new GuestGate client script.' }
    if ($ready.op -cne 'ready') { throw 'Session expired or unavailable. Get a new GuestGate client script.' }
    $client.ReceiveTimeout = 0
    Write-Host 'Connected. Press Ctrl+C or close the file manager to disconnect.'
    while ($true) {
        $request = Receive-Frame
        if ([int64]$request.id -le 0) { throw 'Invalid request identifier' }
        if ($request.PSObject.Properties['data'] -or ($request.PSObject.Properties['encoding'] -and $request.op -cne 'write')) {
            throw 'Unexpected file data in request header'
        }
        if ($request.op -ceq 'write') {
            if ($request.encoding -cne 'raw' -or ($request.size -isnot [int] -and $request.size -isnot [long]) -or
                $request.size -le 0 -or $request.size -gt $chunk) { throw 'Invalid binary upload frame' }
            Receive-UploadBody $request.size
        }
        try { $reply = Invoke-FileRequest $request }
        catch {
            $reason = $_.Exception.GetBaseException().Message
            $reply = @{error=$reason.Substring(0, [Math]::Min(512,$reason.Length))}
        }
        $reply['id'] = $request.id
        Send-Frame $reply
        if ($reply.encoding -ceq 'raw' -and $reply.size) {
            $stream.Write($transferBuffer, 0, $reply.size)
        }
    }
} catch [IO.EndOfStreamException] {
    Write-Host 'Session closed.'
} finally {
    foreach ($key in @($transfers.Keys)) { Close-Transfer $key }
    foreach ($page in $pages.Values) { $page.Items.Dispose() }
    $client.Dispose()
}
