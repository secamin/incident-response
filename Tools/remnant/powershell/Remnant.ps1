#Requires -Version 4.0
<#
.SYNOPSIS
  Remnant for PowerShell, by Secamin. Compromise assessment for one Windows host.
.DESCRIPTION
  Checks this host for leftovers of an intrusion: known-bad files, suspicious events,
  persistence, suspicious processes and network activity. Read-only: it changes nothing
  on the host and writes one case folder with report.html, results.json and findings.jsonl.
  Needs no Python and no install. Run it from an Administrator PowerShell.
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\Remnant.ps1
  Asks for a scan mode, then scans.
.EXAMPLE
  .\Remnant.ps1 -Mode quick -Out E:\cases
.EXAMPLE
  .\Remnant.ps1 -Update
  Downloads the latest public IOC lists (needs internet).
#>
[CmdletBinding()]
param(
    [ValidateSet('', 'quick', 'full', 'deep')] [string] $Mode = '',
    [string]   $Out = '',
    [string[]] $Paths,
    [int]      $Days = 0,
    [string]   $YaraExe = '',
    [switch]   $Resume,
    [switch]   $Fresh,
    [switch]   $Yes,
    [switch]   $Update
)

$RVersion = '1.3.0'
$RHome = Split-Path -Parent $MyInvocation.MyCommand.Path
$RSelf = $MyInvocation.MyCommand.Path
$RIC = [Text.RegularExpressions.RegexOptions]::IgnoreCase
$RUtc = 'yyyy-MM-ddTHH:mm:ss'
$RSevs = @('critical', 'high', 'medium', 'low', 'info')

# ---------------------------------------------------------------- helpers
function Get-RUtc($d) {
    if ($null -eq $d) { return '' }
    try { return ([datetime]$d).ToUniversalTime().ToString($RUtc, [Globalization.CultureInfo]::InvariantCulture) + 'Z' } catch { return '' }
}

function Write-RLog([string] $Text) { Write-Host ('[{0}] {1}' -f (Get-Date).ToString('HH:mm:ss'), $Text) }

function Limit-RText([string] $s, [int] $n) { if ($s.Length -gt $n) { $s.Substring(0, $n) } else { $s } }

function Get-RSev([int] $Score) {
    if ($Score -ge 85) { 'critical' } elseif ($Score -ge 65) { 'high' } elseif ($Score -ge 40) { 'medium' } else { 'low' }
}

function Set-RProgress([double] $Frac, [string] $Detail = '', [string] $Item = '', [switch] $Force) {
    $now = [DateTime]::UtcNow
    if (-not $Force -and ($now - $script:LastDraw).TotalMilliseconds -lt 300) { return }
    $script:LastDraw = $now
    $pct = [int][Math]::Min(100, [Math]::Max(0, $script:StageLo + ($script:StageHi - $script:StageLo) * $Frac))
    $script:Percent = $pct
    $el = $now - $script:T0
    $status = '{0}%  {1}  |  critical {2}  high {3}  |  {4:00}:{5:00}  {6}' -f $pct, $script:StageName, $script:Counts['critical'],
        $script:Counts['high'], [Math]::Floor($el.TotalMinutes), $el.Seconds, $Detail
    $op = if ($Item) { $Item } else { ' ' }
    Write-Progress -Activity "Remnant $RVersion by Secamin" -Status $status -CurrentOperation $op -PercentComplete $pct
}

function Get-RRecommend([string] $Module, [string] $Title, [string] $Desc, $Mitre, [string] $Path) {
    $text = if ($Module -eq 'persistence') { $Title } else { '{0} {1} {2} {3}' -f $Title, $Desc, ($Mitre -join ' '), $Path }
    foreach ($r in $script:RecRules) { if ($r.rx.IsMatch($text)) { return $r.steps } }
    if ($Module -eq 'persistence') { return @($script:Rules.recommend_persistence) }
    $fb = $script:Rules.recommend_fallback.$Module
    if (-not $fb) { $fb = $script:Rules.recommend_fallback.system }
    return @($fb)
}

# Records a finding. The same finding seen again only raises its count, so repeated events stay readable.
function Add-RFinding {
    param([string] $Module, [string] $Severity, [string] $Title, [string] $Desc = '', $Evidence = @{}, $Mitre = @(), [string] $Path = '', [string] $When = '')
    $key = "$Module|$Title|$Desc|$Path"
    if ($script:FindingIndex.ContainsKey($key)) {
        $ev = $script:FindingIndex[$key]['evidence']
        if ($When) {
            $ev['times_seen'] = 1 + [int]$ev['times_seen']
            if ($When -lt $ev['time']) { $ev['time'] = $When }
            if ($When -gt $ev['last_time']) { $ev['last_time'] = $When }
        }
        return
    }
    $n = 1 + [int]$script:TitleCount["$Module|$Title"]
    $script:TitleCount["$Module|$Title"] = $n
    if ($n -gt 200) {
        if ($n -eq 201) { Add-RError $Module "More than 200 different findings titled '$Title'. The rest are left out of the findings list." }
        return
    }
    $e = [ordered]@{}
    foreach ($k in $Evidence.Keys) { $e[$k] = $Evidence[$k] }
    if ($When) { $e['time'] = $When; $e['last_time'] = $When; $e['times_seen'] = 1 }
    $f = [ordered]@{
        id = $script:Findings.Count + 1; module = $Module; severity = $Severity; title = $Title; description = $Desc
        path = $Path; mitre = @($Mitre); evidence = $e; time = (Get-RUtc (Get-Date))
        recommendation = @(Get-RRecommend $Module $Title $Desc $Mitre $Path)
    }
    [void]$script:Findings.Add($f)
    $script:FindingIndex[$key] = $f
    $script:Counts[$Severity]++
    if ($Severity -eq 'critical' -or $Severity -eq 'high') {
        $color = if ($Severity -eq 'critical') { 'Red' } else { 'Yellow' }
        Write-Host ('  [{0}] {1} {2}' -f $Severity.ToUpper(), $Title, $Path) -ForegroundColor $color
    }
}

function Add-RError([string] $Module, [string] $Text) { [void]$script:Errors.Add([ordered]@{ module = $Module; error = $Text }) }

function Add-RTable([string] $Section, [string] $Name, [string[]] $Columns, $Rows, [string] $Note = '') {
    if (-not $script:Tables.Contains($Section)) { $script:Tables[$Section] = New-Object Collections.ArrayList }
    [void]$script:Tables[$Section].Add([ordered]@{ name = $Name; columns = $Columns; rows = $Rows; note = $Note })
}

# Remote access seen on this host. The fleet view uses it to link hosts.
function Add-RLateral([string] $Direction, [string] $Peer, [string] $Account, [string] $Method, [string] $When = '') {
    $p = $Peer.Trim().ToLower() -replace '^::ffff:', ''
    if (-not $p -or $p -in @('-', '::1', '127.0.0.1', 'localhost', 'local', '0.0.0.0', '::')) { return }
    if ($When.Length -gt 19) { $When = $When.Substring(0, 19) }
    $k = "$p|$Account|$Method"
    $d = $script:Lateral[$Direction][$k]
    if (-not $d) {
        $d = [ordered]@{ peer = $p; account = $Account; method = $Method; first = $When; last = $When; count = 0 }
        $script:Lateral[$Direction][$k] = $d
    }
    $d['count']++
    if ($When) {
        if (-not $d['first'] -or $When -lt $d['first']) { $d['first'] = $When }
        if ($When -gt $d['last']) { $d['last'] = $When }
    }
}

function Test-RCommand([string] $Cmd) {
    $score = 0; $why = @()
    if ($Cmd) {
        foreach ($r in $script:CmdRules) {
            if ($r.rx.IsMatch($Cmd)) { $why += $r.why; if ($r.score -gt $score) { $score = $r.score } }
        }
    }
    return @{ score = $score; why = $why }
}

# Path of the program a command line starts, or ''.
function Get-RExePath([string] $Cmd) {
    if (-not $Cmd) { return '' }
    $c = [Environment]::ExpandEnvironmentVariables($Cmd.Trim()) -replace '^\\\?\?\\', ''
    $c = $c -replace '^(?i)\\?SystemRoot\\', "$env:SystemRoot\" -replace '^(?i)system32\\', "$env:SystemRoot\System32\"
    if ($c -match '^"([^"]+)"') { return $Matches[1] }
    if ($c -match '^(?i)(.+?\.(exe|dll|sys|com|bat|cmd|ps1|vbs|js|hta|scr))(\s|,|$)') { return $Matches[1] }
    return ($c -split '\s+')[0]
}

# Signer name if the file carries a valid signature, otherwise ''.
function Get-RSigner([string] $Path) {
    if (-not $Path) { return '' }
    if ($script:SignCache.ContainsKey($Path)) { return $script:SignCache[$Path] }
    $s = ''
    try {
        if (Test-Path -LiteralPath $Path -PathType Leaf) {
            $a = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
            if ([string]$a.Status -eq 'Valid') {
                $s = 'valid signature'
                if ($a.SignerCertificate -and $a.SignerCertificate.Subject -match 'CN="?([^,"]+)') { $s = $Matches[1] }
            }
        }
    } catch { $s = '' }
    $script:SignCache[$Path] = $s
    return $s
}

function Test-RPublicIp([string] $Ip) {
    $a = $null
    if (-not [Net.IPAddress]::TryParse(($Ip -split '%')[0], [ref]$a)) { return $false }
    $b = $a.GetAddressBytes()
    if ($b.Length -eq 16) { return -not ([Net.IPAddress]::IsLoopback($a) -or $a.IsIPv6LinkLocal -or $a.IsIPv6Multicast -or ($b[0] -band 0xfe) -eq 0xfc -or $Ip -eq '::') }
    if ($b[0] -in 0, 10, 127 -or $b[0] -ge 224) { return $false }
    if ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) { return $false }
    if (($b[0] -eq 192 -and $b[1] -eq 168) -or ($b[0] -eq 169 -and $b[1] -eq 254)) { return $false }
    if ($b[0] -eq 100 -and $b[1] -ge 64 -and $b[1] -le 127) { return $false }
    return $true
}

# Small JSON writer. ConvertTo-Json differs between PowerShell versions in how it treats arrays and depth.
function Write-RJsonString([Text.StringBuilder] $Sb, [string] $s) {
    [void]$Sb.Append('"')
    if ($script:JsonRx.IsMatch($s)) {
        foreach ($ch in $s.ToCharArray()) {
            $c = [int]$ch
            if ($c -eq 34) { [void]$Sb.Append('\"') } elseif ($c -eq 92) { [void]$Sb.Append('\\') }
            elseif ($c -lt 32 -or $c -gt 126 -or $c -eq 60) { [void]$Sb.Append('\u' + $c.ToString('x4')) }
            else { [void]$Sb.Append($ch) }
        }
    } else { [void]$Sb.Append($s) }
    [void]$Sb.Append('"')
}
function Write-RJson([Text.StringBuilder] $Sb, $v) {
    if ($null -eq $v) { [void]$Sb.Append('null') }
    elseif ($v -is [string]) { Write-RJsonString $Sb $v }
    elseif ($v -is [bool]) { [void]$Sb.Append($(if ($v) { 'true' } else { 'false' })) }
    elseif ($v -is [int] -or $v -is [long] -or $v -is [uint32] -or $v -is [uint16] -or $v -is [byte]) { [void]$Sb.Append($v.ToString([Globalization.CultureInfo]::InvariantCulture)) }
    elseif ($v -is [double]) { [void]$Sb.Append($v.ToString('0.###', [Globalization.CultureInfo]::InvariantCulture)) }
    elseif ($v -is [Collections.IDictionary]) {
        [void]$Sb.Append('{'); $first = $true
        foreach ($k in @($v.Keys)) {
            if (-not $first) { [void]$Sb.Append(',') }; $first = $false
            Write-RJsonString $Sb ([string]$k); [void]$Sb.Append(':'); Write-RJson $Sb $v[$k]
        }
        [void]$Sb.Append('}')
    }
    elseif ($v -is [Collections.IEnumerable]) {
        [void]$Sb.Append('['); $first = $true
        foreach ($x in $v) { if (-not $first) { [void]$Sb.Append(',') }; $first = $false; Write-RJson $Sb $x }
        [void]$Sb.Append(']')
    }
    else { Write-RJsonString $Sb ([string]$v) }
}
function ConvertTo-RJson($v) { $sb = New-Object Text.StringBuilder; Write-RJson $sb $v; return $sb.ToString() }
function Save-RText([string] $Path, [string] $Text) { [IO.File]::WriteAllText($Path, $Text, (New-Object Text.UTF8Encoding($false))) }

# Registry readers
function Get-RRegValues([string] $Key) {
    $o = [ordered]@{}
    try {
        $k = Get-Item -LiteralPath "Registry::$Key" -ErrorAction Stop
        foreach ($n in $k.GetValueNames()) { $o[$n] = $k.GetValue($n) }
    } catch { }
    return $o
}
function Get-RRegKeys([string] $Key) {
    try { return @(Get-ChildItem -LiteralPath "Registry::$Key" -ErrorAction SilentlyContinue | ForEach-Object { $_.PSChildName }) } catch { return @() }
}

# ---------------------------------------------------------------- rules and IOC lists
function Import-RRules {
    $rf = Join-Path $RHome 'rules.json'
    if (-not (Test-Path -LiteralPath $rf)) { throw "rules.json is missing. It must be in the same folder as Remnant.ps1 ($RHome). If antivirus removed it, restore it and add an exclusion." }
    $script:Rules = Get-Content -LiteralPath $rf -Raw -Encoding UTF8 | ConvertFrom-Json
    $script:CmdRules = @($script:Rules.suspicious_command | ForEach-Object { @{ rx = (New-Object regex($_.rx)); score = [int]$_.score; why = $_.why } })
    $script:ContentRules = @($script:Rules.file_content | ForEach-Object { @{ rx = (New-Object regex($_.rx)); score = [int]$_.score; why = $_.why } })
    $script:RecRules = @($script:Rules.recommend | ForEach-Object { @{ rx = (New-Object regex($_.rx)); steps = @($_.steps) } })
    $script:SysPath = @{}
    $script:Rules.system_process_path.PSObject.Properties | ForEach-Object { $script:SysPath[$_.Name] = ($_.Value -replace '^c:\\windows', $env:SystemRoot).ToLower() }
}

function Import-RSignatures {
    $script:Hashes = @{}; $script:C2 = @{}
    $names = New-Object Collections.ArrayList
    foreach ($r in $script:Rules.file_name) { [void]$names.Add(@{ rx = $r.rx; score = [int]$r.score; src = 'built-in'; fp = '' }) }
    $dir = Join-Path $RHome 'signatures\iocs'
    $script:SigRows = New-Object Collections.ArrayList
    foreach ($f in @(Get-ChildItem -Path $dir -Filter *.txt -ErrorAction SilentlyContinue)) {
        $n = 0
        foreach ($raw in [IO.File]::ReadAllLines($f.FullName)) {
            $ln = $raw.Trim()
            if (-not $ln -or $ln[0] -eq '#') { continue }
            $p = $ln.Split(';')
            if ($f.Name -like '*hash*') {
                $h = $p[0].Trim().ToLower()
                if ($h -match '^([0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})$') { $script:Hashes[$h] = $p[$p.Length - 1].Trim(); $n++ }
            } elseif ($f.Name -like '*filename*') {
                $sc = 60
                if ($p.Length -gt 1) { [void][int]::TryParse($p[1].Trim(), [ref]$sc) }
                $fp = if ($p.Length -gt 2) { $p[2].Trim() } else { '' }
                [void]$names.Add(@{ rx = $p[0]; score = $sc; src = $f.BaseName; fp = $fp }); $n++
            } elseif ($f.Name -like '*c2*') {
                $v = $p[0].Trim().ToLower()
                if ($v) { $script:C2[$v] = $p[$p.Length - 1].Trim(); $n++ }
            }
        }
        [void]$script:SigRows.Add(@($f.Name, "$n entries, file dated $(Get-RUtc $f.LastWriteTime)"))
    }
    if (-not $script:SigRows.Count) { [void]$script:SigRows.Add(@('built-in', 'No IOC lists in signatures\iocs. Run .\Remnant.ps1 -Update on a connected machine.')) }
    # join the patterns into groups: one test per group, details only on a hit
    $script:NameGroups = New-Object Collections.ArrayList
    $good = New-Object Collections.ArrayList
    foreach ($x in $names) { try { [void](New-Object regex($x.rx)); [void]$good.Add($x) } catch { } }
    for ($i = 0; $i -lt $good.Count; $i += 250) {
        $grp = @($good.GetRange($i, [Math]::Min(250, $good.Count - $i)))
        $big = New-Object regex((($grp | ForEach-Object { '(?:' + $_.rx + ')' }) -join '|'), [Text.RegularExpressions.RegexOptions]::Compiled)
        [void]$script:NameGroups.Add(@{ rx = $big; items = $grp })
    }
    Write-RLog ('  signatures: {0} hashes, {1} file names, {2} C2 addresses' -f $script:Hashes.Count, $good.Count, $script:C2.Count)
}

function Find-RNameIoc([string] $Path) {
    $best = $null
    foreach ($g in $script:NameGroups) {
        if (-not $g.rx.IsMatch($Path)) { continue }
        foreach ($x in $g.items) {
            if (($null -eq $best -or $x.score -gt $best.score) -and [regex]::IsMatch($Path, $x.rx)) {
                if ($x.fp) { try { if ([regex]::IsMatch($Path, $x.fp)) { continue } } catch { } }
                $best = $x
            }
        }
    }
    return $best
}

# ---------------------------------------------------------------- 1. system inventory
function Get-RProcesses {
    $owner = @{}
    try { Get-Process -IncludeUserName -ErrorAction SilentlyContinue | ForEach-Object { $owner[[int]$_.Id] = $_.UserName } } catch { }
    foreach ($p in @(Get-CimInstance Win32_Process -ErrorAction Stop)) {
        @{ pid = [int]$p.ProcessId; ppid = [int]$p.ParentProcessId; name = [string]$p.Name; exe = [string]$p.ExecutablePath
           cmd = [string]$p.CommandLine; user = [string]$owner[[int]$p.ProcessId]; start = (Get-RUtc $p.CreationDate) }
    }
}
function Get-RConnections($Names) {
    $r = @()
    try {
        $r += @(Get-NetTCPConnection -ErrorAction Stop | ForEach-Object {
            @{ proto = 'tcp'; local = [string]$_.LocalAddress; lport = [int]$_.LocalPort; remote = [string]$_.RemoteAddress; rport = [int]$_.RemotePort
               state = ([string]$_.State).ToUpper(); pid = [int]$_.OwningProcess; process = [string]$Names[[int]$_.OwningProcess] } })
        $r += @(Get-NetUDPEndpoint -ErrorAction SilentlyContinue | ForEach-Object {
            @{ proto = 'udp'; local = [string]$_.LocalAddress; lport = [int]$_.LocalPort; remote = '*'; rport = 0
               state = ''; pid = [int]$_.OwningProcess; process = [string]$Names[[int]$_.OwningProcess] } })
    } catch { Add-RError 'system' "Network connections could not be read: $($_.Exception.Message)" }
    return $r
}
function Get-RLocalIps {
    try { return @([Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() | Where-Object { [string]$_.OperationalStatus -eq 'Up' } |
        ForEach-Object { $_.GetIPProperties().UnicastAddresses } | ForEach-Object { $_.Address.ToString() -replace '%.*$', '' } |
        Where-Object { $_ -notmatch '^(127\.|169\.254\.|fe80|::1$)' } | Sort-Object -Unique) } catch { return @() }
}

function Invoke-RSystem {
    Write-RLog 'System inventory'
    Set-RProgress 0.1 'processes'
    $script:Procs = @(Get-RProcesses)
    $names = @{}; foreach ($p in $script:Procs) { $names[$p.pid] = $p.name }
    Set-RProgress 0.5 'connections'
    $script:Conns = @(Get-RConnections $names)
    $rows = New-Object Collections.ArrayList
    foreach ($p in ($script:Procs | Sort-Object { $_.pid })) { [void]$rows.Add(@($p.pid, $p.ppid, $p.name, $p.user, $p.exe, (Limit-RText $p.cmd 500), $p.start)) }
    Add-RTable 'system' 'Processes' @('pid', 'ppid', 'name', 'user', 'exe', 'cmdline', 'start') $rows
    $rows = New-Object Collections.ArrayList
    foreach ($c in $script:Conns) { [void]$rows.Add(@($c.proto, $c.local, $c.lport, $c.remote, $c.rport, $c.state, $c.pid, $c.process)) }
    Add-RTable 'system' 'Network connections' @('proto', 'local', 'lport', 'remote', 'rport', 'state', 'pid', 'process') $rows

    Set-RProgress 0.8 'accounts'
    $rows = New-Object Collections.ArrayList
    try { foreach ($u in @(Get-LocalUser -ErrorAction Stop)) { [void]$rows.Add(@($u.Name, [bool]$u.Enabled, (Get-RUtc $u.LastLogon), (Get-RUtc $u.PasswordLastSet), [string]$u.Description)) } }
    catch { Add-RError 'system' "Local accounts not listed (normal on domain controllers): $($_.Exception.Message)" }
    Add-RTable 'system' 'Local accounts' @('account', 'enabled', 'last_logon_utc', 'password_set_utc', 'description') $rows
    $rows = New-Object Collections.ArrayList
    try { foreach ($m in @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop)) { [void]$rows.Add(@($m.Name, [string]$m.ObjectClass, [string]$m.PrincipalSource)) } }
    catch { Add-RError 'system' "Administrators group not listed: $($_.Exception.Message)" }
    Add-RTable 'system' 'Local Administrators group' @('member', 'type', 'source') $rows

    $svc = @{ 22 = 'SSH'; 135 = 'RPC/WMI'; 445 = 'SMB'; 3389 = 'RDP'; 5985 = 'WinRM'; 5986 = 'WinRM' }
    $own = @($script:HostInfo.ips); $now = Get-RUtc (Get-Date)
    foreach ($c in $script:Conns) {
        if ($c.state -ne 'ESTABLISHED' -or $c.remote -in $own -or (Test-RPublicIp $c.remote)) { continue }
        if ($svc.ContainsKey($c.rport)) { Add-RLateral 'outbound' $c.remote '' "live $($svc[$c.rport]) connection" $now }
        elseif ($svc.ContainsKey($c.lport)) { Add-RLateral 'inbound' $c.remote '' "live $($svc[$c.lport]) connection" $now }
    }
    $script:Stats['system'] = @{ processes = $script:Procs.Count; connections = $script:Conns.Count }
}

# ---------------------------------------------------------------- 2. files
function Get-RRoots {
    if ($Paths) { return @($Paths | ForEach-Object { $_ -split ',' } | Where-Object { $_ }) }
    if ($script:RunMode -ne 'quick') { return @([IO.DriveInfo]::GetDrives() | Where-Object { [string]$_.DriveType -eq 'Fixed' -and $_.IsReady } | ForEach-Object { $_.RootDirectory.FullName }) }
    $w = $env:SystemRoot; $d = $env:SystemDrive
    $r = @("$w\Temp", "$w\Tasks", "$w\System32\Tasks", "$w\debug", "$w\System32\inetsrv", "$d\PerfLogs", "$d\inetpub", "$d\`$Recycle.Bin", $env:ProgramData, "$env:PUBLIC",
        "$env:ProgramFiles\Microsoft\Exchange Server\V15\FrontEnd\HttpProxy", "$env:ProgramFiles\Microsoft\Exchange Server\V15\ClientAccess")
    foreach ($u in @(Get-ChildItem "$d\Users" -Directory -Force -ErrorAction SilentlyContinue)) {
        if ($u.Name -in 'Public', 'All Users', 'Default User') { continue }
        foreach ($s in 'AppData\Local\Temp', 'AppData\Roaming', 'Downloads', 'Desktop') { $r += (Join-Path $u.FullName $s) }
    }
    return $r
}

function Get-RFileList($Roots, [int] $Depth) {
    $list = New-Object 'Collections.Generic.List[string]'
    $denied = 0
    $skip = @($RHome.TrimEnd('\', '/'), $script:OutRoot.TrimEnd('\', '/'))
    foreach ($root in $Roots) {
        if (-not (Test-Path -LiteralPath $root -PathType Container)) { continue }
        $stack = New-Object Collections.Stack
        $stack.Push(@($root, 0))
        while ($stack.Count) {
            $cur = $stack.Pop()
            try {
                $di = New-Object IO.DirectoryInfo($cur[0])
                $files = $di.GetFiles(); $dirs = $di.GetDirectories()
            } catch { $denied++; continue }
            foreach ($f in $files) { $list.Add($f.FullName) }
            Set-RProgress 0 ('listing files: {0:N0}' -f $list.Count) $cur[0]
            if ($cur[1] -ge $Depth) { continue }
            for ($i = $dirs.Length - 1; $i -ge 0; $i--) {
                # links are not followed: they repeat folders already covered
                if ($dirs[$i].Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }
                if ($dirs[$i].FullName -in $skip) { continue }
                $stack.Push(@($dirs[$i].FullName, ($cur[1] + 1)))
            }
        }
    }
    $script:Denied = $denied
    return , $list
}

function Invoke-RFiles {
    Write-RLog 'File scan: names, hashes and content'
    Import-RSignatures
    $cfg = $script:Cfg
    $roots = @(Get-RRoots | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -Unique)
    $files = Get-RFileList $roots $cfg.depth
    $total = [Math]::Max(1, $files.Count)
    $start = 0; $scanned = 0; $unread = 0
    if ($script:FilePos) {
        $scanned = [int]$script:FilePos.scanned; $unread = [int]$script:FilePos.unread
        $at = $files.IndexOf([string]$script:FilePos.path)
        $start = if ($at -ge 0) { $at + 1 } else { [Math]::Min([int]$script:FilePos.index, $files.Count) }
        Write-RLog ('  resuming after {0:N0} of {1:N0} files' -f $start, $files.Count)
    }
    $latin = [Text.Encoding]::GetEncoding(28591)
    $sha256 = New-Object Security.Cryptography.SHA256CryptoServiceProvider
    $sha1 = New-Object Security.Cryptography.SHA1CryptoServiceProvider
    $md5 = $null; try { $md5 = New-Object Security.Cryptography.MD5CryptoServiceProvider } catch { Add-RError 'ioc' 'MD5 is disabled on this host (FIPS policy). MD5 indicators were not checked.' }
    $scriptExt = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    '.php .php5 .phtml .asp .aspx .ashx .asmx .jsp .jspx .cfm .shtml .ps1 .psm1 .bat .cmd .vbs .vbe .js .jse .wsf .hta .py .pl .sh'.Split(' ') | ForEach-Object { [void]$scriptExt.Add($_) }
    $hashed = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    '.exe .dll .sys .scr .com .ocx .cpl .msi .lnk .iso .img .zip .7z .rar .cab .doc .docm .docx .xls .xlsm .xlsx .xll .ppt .pptm .rtf .pdf .bin .dat .tmp .jar .chm .one'.Split(' ') | ForEach-Object { [void]$hashed.Add($_) }
    $staging = New-Object regex('\\(windows\\temp|users\\public|perflogs|\$recycle\.bin|appdata\\local\\temp)\\|\\programdata\\[^\\]+$', $RIC)
    $max = [long]$cfg.maxMB * 1MB
    $saved = [DateTime]::UtcNow
    for ($i = $start; $i -lt $files.Count; $i++) {
        $path = $files[$i]; $scanned++
        if ($scanned % 20 -eq 0) {
            Set-RProgress ($i / $total) ('{0:N0} of {1:N0} files' -f $i, $files.Count) $path
            if (([DateTime]::UtcNow - $saved).TotalSeconds -ge 15) {
                $script:FilePos = @{ index = $i; path = $files[$i - 1]; scanned = $scanned - 1; unread = $unread }
                Save-RState; $saved = [DateTime]::UtcNow
            }
        }
        $hits = @(); $top = 0; $kind = @()
        $m = Find-RNameIoc $path
        if ($m) { $hits += ('file name IOC ({0}): {1}' -f $m.src, (Limit-RText $m.rx 80)); $top = $m.score; $kind += 'name' }
        $ext = [IO.Path]::GetExtension($path)
        $h = $null; $fi = $null; $signer = ''
        try { $fi = New-Object IO.FileInfo($path); $len = $fi.Length } catch { $unread++; continue }
        # cloud-only files are left alone: reading one would download it
        $cloud = ([int]$fi.Attributes -band 0x400000) -or ([int]$fi.Attributes -band 0x1000)
        if ($len -gt 0 -and $len -le $max -and -not $cloud) {
            $isScript = $scriptExt.Contains($ext)
            $bytes = $null; $exe = $false
            try {
                $fs = New-Object IO.FileStream($path, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
                try {
                    $b0 = $fs.ReadByte(); $b1 = $fs.ReadByte()
                    $exe = ($b0 -eq 77 -and $b1 -eq 90)
                    if ($exe -or $isScript -or $m -or $script:RunMode -eq 'deep' -or $hashed.Contains($ext)) {
                        $fs.Position = 0; $bytes = New-Object byte[] $len; $off = 0
                        while ($off -lt $len) { $n = $fs.Read($bytes, $off, ($len - $off)); if ($n -le 0) { break }; $off += $n }
                    }
                } finally { $fs.Dispose() }
            } catch { $unread++ }
            if ($bytes) {
                $h = @{ sha256 = [BitConverter]::ToString($sha256.ComputeHash($bytes)).Replace('-', '').ToLower() }
                $known = $script:Hashes[$h.sha256]
                if (-not $known) { $known = $script:Hashes[[BitConverter]::ToString($sha1.ComputeHash($bytes)).Replace('-', '').ToLower()] }
                if (-not $known -and $md5) { $known = $script:Hashes[[BitConverter]::ToString($md5.ComputeHash($bytes)).Replace('-', '').ToLower()] }
                if ($known) { $hits += "hash IOC: $known"; $top = 100; $kind += 'hash' }
                if ($isScript) {
                    $text = $latin.GetString($bytes, 0, [Math]::Min($bytes.Length, 2MB))
                    foreach ($r in $script:ContentRules) { if ($r.rx.IsMatch($text)) { $hits += $r.why; $kind += 'content'; if ($r.score -gt $top) { $top = $r.score } } }
                }
            }
            if ($exe -and $staging.IsMatch($path)) {
                $signer = Get-RSigner $path
                if (-not $signer) { $hits += 'unsigned program in a staging folder'; $kind += 'location'; if ($top -lt 45) { $top = 45 } }
            }
        }
        if (-not $hits.Count) { continue }
        $script:FileHits++
        $mitre = @()
        if ($ext -match '^\.(php5?|phtml|asp|aspx|ashx|asmx|jspx?|cfm)$') { $mitre += 'T1505.003' }
        if ($kind -contains 'location') { $mitre += 'T1074.001' }
        if ($path -match '(?i)\\(ntds\.dit|lsass[^\\]*\.dmp)$') { $mitre += 'T1003' }
        $ev = [ordered]@{ size = [long]$len; mtime = (Get-RUtc $fi.LastWriteTime); ctime = (Get-RUtc $fi.CreationTime) }
        if ($h) { $ev['sha256'] = $h.sha256 }
        $ev['signer'] = if ($signer) { $signer } else { Get-RSigner $path }
        $ev['matches'] = $hits
        Add-RFinding 'ioc' (Get-RSev $top) ('Suspicious file: ' + ($path -split '[\\/]')[-1]) ($hits -join '; ') $ev $mitre $path
        [void]$script:FileRows.Add(@($path, $top, (($kind | Select-Object -Unique) -join ', '), (Limit-RText ($hits -join '; ') 300), $ev.mtime, [string]$ev['sha256']))
    }
    $script:FilePos = $null
    Add-RTable 'ioc' 'File hits' @('path', 'score', 'type', 'matches', 'modified', 'sha256') $script:FileRows ('Scanned {0:N0} files' -f $scanned)
    $rr = New-Object Collections.ArrayList; foreach ($x in $roots) { [void]$rr.Add(@($x)) }
    Add-RTable 'ioc' 'Folders scanned' @('folder') $rr
    if ($script:Denied) { Add-RError 'ioc' "$($script:Denied) folder(s) could not be opened (access denied or path too long)." }
    if ($unread) { Add-RError 'ioc' "$unread file(s) could not be read (locked or access denied)." }

    # C2 list against live connections, DNS cache and hosts file
    $c2 = New-Object Collections.ArrayList
    if ($script:C2.Count) {
        foreach ($c in $script:Conns) {
            $d = $script:C2[$c.remote.ToLower()]
            if ($d) {
                Add-RFinding 'ioc' 'critical' "Connection to known C2 $($c.remote)" "$($c.process) (pid $($c.pid)): $d" @{ remote = $c.remote; port = $c.rport; process = $c.process; pid = $c.pid } @('T1071')
                [void]$c2.Add(@($c.remote, $c.rport, $c.process, $c.pid, $d))
            }
        }
        foreach ($n in (Get-RDnsNames)) {
            $parts = $n.ToLower().TrimEnd('.').Split('.')
            for ($j = 0; $j -lt $parts.Length - 1; $j++) {
                $dom = $parts[$j..($parts.Length - 1)] -join '.'
                $d = $script:C2[$dom]
                if ($d) { Add-RFinding 'ioc' 'high' "Known C2 domain in DNS cache: $n" $d @{ indicator = $dom } @('T1071.004'); [void]$c2.Add(@($n, '', 'DNS cache', '', $d)); break }
            }
        }
    }
    Add-RTable 'ioc' 'C2 indicator hits' @('indicator', 'port', 'process', 'pid', 'description') $c2

    # YARA is optional: it runs when a yara program and rules are supplied
    $yara = $YaraExe
    if (-not $yara) { foreach ($n in 'yara64.exe', 'yara.exe') { $t = Join-Path $RHome $n; if (Test-Path -LiteralPath $t) { $yara = $t; break } } }
    $rulesFiles = @(Get-ChildItem (Join-Path $RHome 'signatures\yara') -Recurse -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '\.yara?$' })
    if ($yara -and $rulesFiles.Count) {
        foreach ($rf in $rulesFiles) {
            foreach ($root in $roots) {
                Set-RProgress 1 "YARA: $($rf.Name)" $root -Force
                & $yara -r -w -N $rf.FullName $root 2>$null | ForEach-Object {
                    if ([string]$_ -match '^(\S+)\s+(.+)$') {
                        $rule = $Matches[1]; $hit = $Matches[2]
                        if (-not $hit.StartsWith($RHome, [StringComparison]::OrdinalIgnoreCase)) {
                            Add-RFinding 'ioc' 'high' "YARA match: $rule" "$rule matched $hit" @{ matches = @("YARA $rule"); mtime = (Get-RUtc (Get-Item -LiteralPath $hit -Force -ErrorAction SilentlyContinue).LastWriteTime) } @() $hit
                        }
                    }
                }
            }
        }
        $script:Stats['yara'] = @{ rule_files = $rulesFiles.Count }
    } else { Add-RError 'ioc' 'YARA rules were not applied: no yara64.exe with rules in signatures\yara. File names, hashes and content patterns were checked.' }
    $script:Stats['ioc'] = @{ files_scanned = $scanned; hits = $script:FileHits }
}

function Get-RDnsNames { try { return @(Get-DnsClientCache -ErrorAction Stop | ForEach-Object { [string]$_.Entry } | Where-Object { $_ } | Sort-Object -Unique) } catch { return @() } }

# ---------------------------------------------------------------- 3. event logs
function Read-REventXml($Query) {
    $xp = '*[System[({0}) and TimeCreated[@SystemTime>=''{1}'']]{2}]' -f (($Query.ids | ForEach-Object { "EventID=$_" }) -join ' or '), $script:Since, $Query.extra
    try { return @(Get-WinEvent -LogName $Query.log -FilterXPath $xp -MaxEvents $script:Cfg.events -ErrorAction Stop | ForEach-Object { $_.ToXml() }) }
    catch {
        if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { Add-RError 'eventlogs' "$($Query.log): $($_.Exception.Message)" }
        return @()
    }
}
function ConvertFrom-REventXml([string] $Xml) {
    $x = New-Object Xml.XmlDocument
    try { $x.LoadXml($Xml) } catch { return $null }
    $s = $x.DocumentElement['System']
    $e = @{ Id = [int]$s['EventID'].InnerText; Time = (Limit-RText $s['TimeCreated'].GetAttribute('SystemTime') 19); Computer = [string]$s['Computer'].InnerText; Channel = [string]$s['Channel'].InnerText }
    $i = 0
    foreach ($part in 'EventData', 'UserData') {
        $n = $x.DocumentElement[$part]
        if (-not $n) { continue }
        foreach ($c in $n.GetElementsByTagName('*')) {
            if ($c.SelectSingleNode('*')) { continue }
            $name = $c.GetAttribute('Name'); if (-not $name) { $name = $c.LocalName }
            if ($name -eq 'Data') { $name = "Data$i"; $i++ }
            $e[$name] = $c.InnerText.Trim()
        }
    }
    return $e
}

function Invoke-REvents {
    $all = $script:Cfg.days -ge 36500
    Write-RLog ('Event logs ({0})' -f $(if ($all) { 'everything the logs still hold' } else { "last $($script:Cfg.days) days" }))
    $script:Since = [DateTime]::UtcNow.AddDays(-$script:Cfg.days).ToString('yyyy-MM-ddTHH:mm:ss.fffZ', [Globalization.CultureInfo]::InvariantCulture)
    $lt = { param($v) " and EventData[Data[@Name='LogonType']='$v']" }
    # busy events are read separately, so they cannot crowd out rare ones such as "log cleared"
    $q = @(
        @{ log = 'Security'; ids = 1102, 4697, 4698, 4702, 4720, 4722, 4724, 4728, 4732, 4756, 4794 },
        @{ log = 'Security'; ids = , 4624; extra = (& $lt 10) }, @{ log = 'Security'; ids = , 4624; extra = (& $lt 9) }, @{ log = 'Security'; ids = , 4624; extra = (& $lt 3) },
        @{ log = 'Security'; ids = , 4625 }, @{ log = 'Security'; ids = , 4648 }, @{ log = 'Security'; ids = , 4688 },
        @{ log = 'Security'; ids = , 4769; extra = " and EventData[Data[@Name='TicketEncryptionType']='0x17']" },
        @{ log = 'System'; ids = 104, 7045, 7040 }, @{ log = 'System'; ids = , 7036 },
        @{ log = 'Microsoft-Windows-PowerShell/Operational'; ids = , 4104 }, @{ log = 'Windows PowerShell'; ids = 400, 800 },
        @{ log = 'Microsoft-Windows-Windows Defender/Operational'; ids = 1006, 1007, 1008, 1015, 1116, 1117, 5001, 5010, 5012 },
        @{ log = 'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational'; ids = , 1149 },
        @{ log = 'Microsoft-Windows-TerminalServices-RDPClient/Operational'; ids = , 1024 },
        @{ log = 'Microsoft-Windows-Sysmon/Operational'; ids = 8, 10, 25 }, @{ log = 'Microsoft-Windows-Sysmon/Operational'; ids = , 1 },
        @{ log = 'Microsoft-Windows-WMI-Activity/Operational'; ids = , 5861 }, @{ log = 'Microsoft-Windows-Bits-Client/Operational'; ids = , 59 }
    )
    $strong = New-Object regex($script:Rules.powershell_strong); $weak = New-Object regex($script:Rules.powershell_weak)
    $secsvc = New-Object regex('defender|windefend|\bsense\b|event ?log|mpssvc|firewall|sysmon', $RIC)
    $rows = New-Object Collections.ArrayList
    $logon = @{}; $fail = @{}; $failIp = @{}; $rdp = @{}
    $qi = 0
    foreach ($one in $q) {
        Set-RProgress (0.9 * $qi / $q.Count) ('query {0} of {1}' -f ($qi + 1), $q.Count) $one.log -Force; $qi++
        $xml = @(Read-REventXml $one)
        if ($xml.Count -ge $script:Cfg.events) { Add-RError 'eventlogs' "$($one.log), events $($one.ids -join ','): only the newest $($script:Cfg.events) were read. Use -Mode deep for more." }
        $done = 0
        foreach ($xs in $xml) {
            $done++; if ($done % 50 -eq 0) { Set-RProgress (0.9 * ($qi - 1 + $done / $xml.Count) / $q.Count) ('{0:N0} events' -f $done) $one.log }
            $e = ConvertFrom-REventXml $xs
            if (-not $e) { continue }
            $id = $e.Id; $t = $e.Time; $sev = ''; $title = ''; $sum = ''; $mitre = @()
            $acct = '{0}\{1}' -f $e['TargetDomainName'], $e['TargetUserName']
            if ($one.log -eq 'Security') {
                switch ($id) {
                    1102 { $sev = 'critical'; $title = 'Security log cleared'; $mitre = @('T1070.001'); $sum = "by $($e['SubjectUserName'])" }
                    4624 {
                        $ip = [string]$e['IpAddress']; $ty = $e['LogonType']
                        if ($ty -eq '9') { $sev = 'medium'; $title = 'Logon type 9 (runas /netonly, also a pass-the-hash pattern)'; $mitre = @('T1550.002'); $sum = "$acct via $($e['ProcessName'])" }
                        elseif ($ip -and $ip -notin '-', '::1', '127.0.0.1') {
                            $k = "$acct|$ip|$ty"; $logon[$k] = 1 + [int]$logon[$k]
                            if ([string]$e['TargetUserName'] -notmatch '\$$|^ANONYMOUS LOGON$') { Add-RLateral 'inbound' $ip $acct $(if ($ty -eq '10') { 'rdp' } else { 'network logon' }) $t }
                        }
                    }
                    4625 { $ip = [string]$e['IpAddress']; $k = "$ip|$($e['TargetUserName'])"; $fail[$k] = 1 + [int]$fail[$k]; $failIp[$ip] = 1 + [int]$failIp[$ip] }
                    4648 {
                        $g = [string]$e['TargetServerName']; $me = $e.Computer.ToLower()
                        if ($g -and $g.ToLower() -notin 'localhost', $me, $me.Split('.')[0]) { Add-RLateral 'outbound' $g $acct 'explicit credentials' $t }
                    }
                    4688 { $c = [string]$e['CommandLine']; $r = Test-RCommand $c; if ($r.score -and $c -notlike '*Remnant.ps1*') { $sev = Get-RSev $r.score; $title = 'Suspicious process creation'; $mitre = @('T1059'); $sum = "$(Limit-RText $c 300) ($($r.why -join ', '))" } }
                    4769 { if ([string]$e['ServiceName'] -notmatch '\$$|^krbtgt$') { $sev = 'low'; $title = 'RC4 Kerberos service ticket (possible Kerberoasting)'; $mitre = @('T1558.003'); $sum = "$($e['TargetUserName']) requested $($e['ServiceName'])" } }
                    4720 { $sev = 'medium'; $title = 'User account created'; $mitre = @('T1136.001'); $sum = "$($e['TargetUserName']) by $($e['SubjectUserName'])" }
                    { $_ -in 4722, 4724 } { $sev = 'low'; $title = $(if ($id -eq 4722) { 'User account enabled' } else { 'Password reset attempt' }); $mitre = @('T1098'); $sum = "$($e['TargetUserName']) by $($e['SubjectUserName'])" }
                    { $_ -in 4728, 4732, 4756 } {
                        $sum = "$($e['MemberName']) $($e['MemberSid']) added to $($e['TargetUserName']) by $($e['SubjectUserName'])"
                        # -544 and -512 are Administrators and Domain Admins in every language
                        if ($e['TargetUserName'] -match $script:Rules.admin_groups -or $e['TargetSid'] -match '-(544|512|518|519)$') { $sev = 'high'; $title = 'Member added to privileged group'; $mitre = @('T1098') }
                    }
                    { $_ -in 4697, 4698, 4702 } {
                        $c = [string]$e['ServiceFileName'] + [string]$e['TaskContent'] + [string]$e['TaskContentNew']; $r = Test-RCommand $c
                        $title = if ($id -eq 4697) { 'Service installed' } else { 'Scheduled task created or updated' }
                        $mitre = if ($id -eq 4697) { @('T1543.003') } else { @('T1053.005') }
                        $sum = "$($e['ServiceName'])$($e['TaskName']) $($r.why -join ', ')"
                        if ($r.score) { $sev = Get-RSev $r.score }
                    }
                    4794 { $sev = 'high'; $title = 'DSRM administrator password set attempt'; $mitre = @('T1098'); $sum = "by $($e['SubjectUserName'])" }
                }
            } elseif ($one.log -eq 'System') {
                if ($id -eq 104) { $sev = 'critical'; $title = 'Event log cleared'; $mitre = @('T1070.001'); $sum = "$($e['Channel']) by $($e['SubjectUserName'])" }
                elseif ($id -eq 7045) {
                    $c = [string]$e['ImagePath']; $r = Test-RCommand $c; $sc = $r.score; $why = $r.why
                    if ("$c $($e['ServiceName'])" -match '(?i)PSEXESVC|\\ADMIN\$|%COMSPEC%|cmd(\.exe)? /c|powershell') { if ($sc -lt 70) { $sc = 70 }; $why += 'remote-execution style service' }
                    $sev = Get-RSev $sc; $title = 'Service installed (7045)'; $mitre = @('T1543.003', 'T1569.002'); $sum = "$($e['ServiceName']) -> $(Limit-RText $c 250) $($why -join ', ')"
                } elseif ($secsvc.IsMatch([string]$e['param1']) -and ($id -eq 7040 -or [string]$e['param2'] -match 'stopped')) {
                    $sev = 'medium'; $title = 'Security service stopped or start type changed'; $mitre = @('T1562.001'); $sum = "$($e['param1']) $($e['param2']) $($e['param3'])"
                }
            } elseif ($one.log -like '*PowerShell*') {
                $txt = if ($id -eq 4104) { [string]$e['ScriptBlockText'] } else { "$($e['Data0']) $($e['Data1']) $($e['Data2'])" }
                if ([string]$e['Path'] -eq $RSelf -or $txt -like '*Remnant.ps1*') { continue }
                $s = @($strong.Matches($txt) | ForEach-Object { $_.Value.ToLower() } | Sort-Object -Unique)
                $w = @($weak.Matches($txt) | ForEach-Object { $_.Value.ToLower() } | Sort-Object -Unique)
                if ($s.Count) { $sev = 'high' } elseif ($w.Count -ge 2) { $sev = 'medium' } else { continue }
                $title = 'Suspicious PowerShell'; $mitre = @('T1059.001')
                $sum = "keywords: $(Limit-RText (($s + $w) -join ', ') 150) | $(Limit-RText ($txt -replace '\s+', ' ') 300)"
            } elseif ($one.log -like '*Defender*') {
                if ($id -ge 5000) { $sev = 'high'; $title = 'Defender protection turned off'; $mitre = @('T1562.001'); $sum = "event $id" }
                else {
                    $sum = "$($e['Threat Name']) | $($e['Path']) | $($e['Action Name'])"; $title = 'Defender detection'
                    $sev = if ($sum -match '(?i)mimikatz|cobalt|beacon|meterpreter|sliver|webshell|backdoor|hacktool') { 'critical' } else { 'high' }
                }
            } elseif ($id -eq 1149) {
                $u = "$($e['Param2'])\$($e['Param1'])"; $k = "$u|$($e['Param3'])"; $rdp[$k] = 1 + [int]$rdp[$k]
                Add-RLateral 'inbound' ([string]$e['Param3']) $u 'rdp' $t
            } elseif ($id -eq 1024) { Add-RLateral 'outbound' ([string]$e['Value']) '' 'rdp' $t }
            elseif ($one.log -like '*Sysmon*') {
                if ($id -eq 8) { $sev = 'medium'; $title = 'Sysmon: CreateRemoteThread (possible injection)'; $mitre = @('T1055'); $sum = "$($e['SourceImage']) -> $($e['TargetImage'])" }
                elseif ($id -eq 25) { $sev = 'high'; $title = 'Sysmon: process tampering'; $mitre = @('T1055.012'); $sum = [string]$e['Image'] }
                elseif ($id -eq 10) {
                    if ([string]$e['TargetImage'] -match '(?i)\\lsass\.exe$' -and [string]$e['SourceImage'] -notmatch '(?i)\\(MsMpEng|MsSense|wininit|csrss|svchost|lsm|wmiprvse|services)\.exe$') {
                        $sev = 'high'; $title = 'Sysmon: LSASS memory access'; $mitre = @('T1003.001'); $sum = "$($e['SourceImage']) access $($e['GrantedAccess'])"
                    }
                } elseif ($id -eq 1) { $c = [string]$e['CommandLine']; $r = Test-RCommand $c; if ($r.score -and $c -notlike '*Remnant.ps1*') { $sev = Get-RSev $r.score; $title = 'Sysmon: suspicious process'; $mitre = @('T1059'); $sum = "$(Limit-RText $c 300) ($($r.why -join ', ')) parent $($e['ParentImage'])" } }
            } elseif ($id -eq 5861) {
                $sum = Limit-RText "$($e['PossibleCause'])" 300
                if ($sum -notmatch 'SCM Event Log') { $sev = 'medium'; $title = 'WMI permanent event subscription registered'; $mitre = @('T1546.003') }
            } elseif ($id -eq 59) {
                $u = [string]$e['url']
                if ($u -and $u -notmatch '(?i)^https?://[^/]*(microsoft|windowsupdate|msedge|office|google|gvt1|mozilla|adobe)\.') { $sev = 'low'; $title = 'BITS transfer from an unusual address'; $mitre = @('T1197'); $sum = $u }
            }
            if ($sum -and $rows.Count -lt 5000) { [void]$rows.Add(@($t, $e.Channel, $id, $(if ($sev) { $sev } else { 'info' }), $title, (Limit-RText $sum 400))) }
            if ($sev -and $title) { Add-RFinding 'eventlogs' $sev $title (Limit-RText "$sum (event $id)" 500) @{ channel = $e.Channel; event_id = $id } $mitre '' $t }
        }
    }
    Set-RProgress 0.92 'logon patterns' -Force
    foreach ($ip in $failIp.Keys) {
        if ($failIp[$ip] -lt 30 -or -not $ip -or $ip -eq '-') { continue }
        $ok = @($logon.Keys | Where-Object { $_.Split('|')[1] -eq $ip -and $_ -notmatch '\$\||ANONYMOUS' })
        if ($ok.Count) { Add-RFinding 'eventlogs' 'high' "Brute force from $ip followed by successful logon" "$($failIp[$ip]) failed logons, then a successful logon as $((@($ok | ForEach-Object { $_.Split('|')[0] } | Select-Object -Unique -First 5)) -join ', ')" @{ ip = $ip; failed = $failIp[$ip] } @('T1110') }
        else { Add-RFinding 'eventlogs' 'medium' "Brute force from $ip" "$($failIp[$ip]) failed logons, no successful logon from this address" @{ ip = $ip; failed = $failIp[$ip] } @('T1110') }
    }
    $tab = { param($h) $r = New-Object Collections.ArrayList; foreach ($k in @($h.Keys | Sort-Object { - $h[$_] } | Select-Object -First 500)) { [void]$r.Add(@($k.Split('|')) + $h[$k]) }; , $r }
    Add-RTable 'eventlogs' 'Remote logons (4624)' @('account', 'source_ip', 'logon_type', 'count') (& $tab $logon)
    Add-RTable 'eventlogs' 'Failed logons (4625)' @('source_ip', 'account', 'count') (& $tab $fail)
    Add-RTable 'eventlogs' 'RDP sign-ins (1149)' @('account', 'source_ip', 'count') (& $tab $rdp)
    Invoke-RWebLogs
    foreach ($d in @(@('inbound', 'Inbound remote access', 'source'), @('outbound', 'Outbound remote access', 'destination'))) {
        $r = New-Object Collections.ArrayList
        foreach ($x in $script:Lateral[$d[0]].Values) { [void]$r.Add(@($x.peer, $x.account, $x.method, $x.first, $x.last, $x.count)) }
        Add-RTable 'eventlogs' $d[1] @($d[2], 'account', 'method', 'first_seen_utc', 'last_seen_utc', 'count') $r 'Used by the fleet view to link hosts.'
    }
    Add-RTable 'eventlogs' 'Notable events' @('time', 'source', 'event', 'severity', 'title', 'details') $rows 'Times are UTC. Capped at 5,000 rows.'
    $script:Stats['eventlogs'] = @{ notable_events = $rows.Count }
}

function Get-RWebLogFiles { @(Get-ChildItem "$env:SystemDrive\inetpub\logs\LogFiles\*\*.log" -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTimeUtc -ge [DateTime]::UtcNow.AddDays(-$script:Cfg.days) } | Sort-Object LastWriteTime -Descending | Select-Object -First 40) }
function Invoke-RWebLogs {
    $files = @(Get-RWebLogFiles)
    $rx = New-Object regex($script:Rules.web_attack, [Text.RegularExpressions.RegexOptions]::Compiled)
    $run = New-Object regex('(cmd=|exec=|command=|whoami|powershell|cmd\.exe)', $RIC)
    $hits = @{}
    foreach ($f in $files) {
        Set-RProgress 0.95 'IIS logs' $f.FullName
        $col = @{}
        try { $rd = New-Object IO.StreamReader((New-Object IO.FileStream($f.FullName, 'Open', 'Read', 'ReadWrite'))) } catch { Add-RError 'eventlogs' "IIS log not readable: $($f.FullName)"; continue }
        try {
            while ($null -ne ($ln = $rd.ReadLine())) {
                if ($ln.StartsWith('#Fields:')) { $col = @{}; $n = 0; foreach ($c in $ln.Substring(8).Trim().Split(' ')) { $col[$c] = $n; $n++ }; continue }
                if ($ln.StartsWith('#') -or -not $rx.IsMatch($ln)) { continue }
                $p = $ln.Split(' ')
                $g = { param($c) if ($col.ContainsKey($c) -and $col[$c] -lt $p.Length) { $p[$col[$c]] } else { '' } }
                $url = (& $g 'cs-uri-stem') + '?' + (& $g 'cs-uri-query'); $st = & $g 'sc-status'; $ip = & $g 'c-ip'
                $k = "$ip|$(Limit-RText $url 200)|$st"
                if (-not $hits.ContainsKey($k)) { $hits[$k] = @{ ip = $ip; url = (Limit-RText $url 200); st = $st; n = 0; log = $f.FullName; when = "$(& $g 'date')T$(& $g 'time')" } }
                $hits[$k].n++
            }
        } finally { $rd.Dispose() }
    }
    $r = New-Object Collections.ArrayList
    foreach ($h in ($hits.Values | Sort-Object { - $_.n } | Select-Object -First 1000)) {
        [void]$r.Add(@($h.ip, $h.url, $h.st, $h.n, $h.log))
        if ($h.st -like '2*' -and $h.url -match '(?i)\.(php|aspx?|ashx|jspx?)\?' -and $run.IsMatch($h.url)) {
            Add-RFinding 'eventlogs' 'high' "Possible webshell command executed (HTTP $($h.st))" "$($h.ip) requested $($h.url)" @{ client = $h.ip } @('T1505.003') $h.log $h.when
        }
    }
    Add-RTable 'eventlogs' 'Web access log attack patterns' @('client', 'url', 'status', 'count', 'log') $r "$($files.Count) IIS logs checked"
}

# ---------------------------------------------------------------- 4. persistence
function Add-RAutostart([string] $Mech, [string] $Loc, [string] $Name, [string] $Cmd, $Mitre, [int] $Extra = 0, [string] $Why = '', $Time = $null) {
    $r = Test-RCommand $Cmd
    $score = $r.score; $reasons = @($r.why)
    $exe = Get-RExePath $Cmd; $signer = Get-RSigner $exe
    # a valid signature explains an unusual folder, but not an encoded or downloading command
    if ($signer -and $reasons.Count -and -not @($reasons | Where-Object { $_ -notmatch 'staging folder|AppData|ProgramData' }).Count) { $score = 0; $reasons = @() }
    if ($Extra) { if ($Extra -gt $score) { $score = $Extra }; $reasons += $Why }
    $recent = $Time -and ([datetime]$Time).ToUniversalTime() -gt [DateTime]::UtcNow.AddDays(-30)
    if ($recent -and $score -ge 40) { $score = [Math]::Min(100, $score + 10); $reasons += 'recently modified' }
    [void]$script:AutoRows.Add(@($Mech, $Loc, $Name, (Limit-RText $Cmd 600), $score, ($reasons -join ', '), $signer, (Get-RUtc $Time)))
    if ($score -ge 40) {
        Add-RFinding 'persistence' (Get-RSev $score) ('{0}: {1}' -f $Mech, $(if ($Name) { $Name } else { $Loc })) ("Flagged because: $($reasons -join ', '). Entry: $(Limit-RText $Cmd 400)") `
            ([ordered]@{ mechanism = $Mech; location = $Loc; name = $Name; command = $Cmd; signer = $(if ($signer) { $signer } else { 'none or not valid' }); modified = (Get-RUtc $Time) }) $Mitre $Loc
    }
}

function Get-RTaskFiles { @(Get-ChildItem "$env:SystemRoot\System32\Tasks" -Recurse -Force -ErrorAction SilentlyContinue | Where-Object { -not $_.PSIsContainer }) }

function Invoke-RPersistence {
    Write-RLog 'Persistence'
    $script:AutoRows = New-Object Collections.ArrayList
    $lm = 'HKEY_LOCAL_MACHINE'
    Set-RProgress 0.05 'registry autostart keys' -Force
    $run = 'Software\Microsoft\Windows\CurrentVersion\Run', 'Software\Microsoft\Windows\CurrentVersion\RunOnce', 'Software\Microsoft\Windows\CurrentVersion\RunOnceEx',
        'Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run', 'Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce', 'Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run'
    $hives = @($lm) + @(Get-RRegKeys 'HKEY_USERS' | Where-Object { $_ -match '^S-1-(5-21|12-1)-' -and $_ -notlike '*_Classes' } | ForEach-Object { "HKEY_USERS\$_" })
    foreach ($h in $hives) { foreach ($k in $run) { $v = Get-RRegValues "$h\$k"; foreach ($n in $v.Keys) { Add-RAutostart 'Registry Run key' "$h\$k" $n ([string]$v[$n]) @('T1547.001') } } }

    $wl = "$lm\Software\Microsoft\Windows NT\CurrentVersion\Winlogon"; $v = Get-RRegValues $wl
    foreach ($n in 'Shell', 'Userinit') {
        if (-not $v[$n]) { continue }
        $bad = ([string]$v[$n]).Trim().TrimEnd(',') -notmatch '^(?i)(explorer\.exe|([a-z]:\\windows\\system32\\)?userinit\.exe)$'
        Add-RAutostart "Winlogon $n" $wl $n ([string]$v[$n]) @('T1547.004') $(if ($bad) { 80 } else { 0 }) 'non-default Winlogon value'
    }
    foreach ($k in 'Software\Microsoft\Windows NT\CurrentVersion\Windows', 'Software\Wow6432Node\Microsoft\Windows NT\CurrentVersion\Windows') {
        $v = Get-RRegValues "$lm\$k"
        if ($v['AppInit_DLLs']) { Add-RAutostart 'AppInit_DLLs' "$lm\$k" 'AppInit_DLLs' ([string]$v['AppInit_DLLs']) @('T1546.010') 75 'AppInit_DLLs is set' }
    }
    $lsa = "$lm\SYSTEM\CurrentControlSet\Control\Lsa"; $v = Get-RRegValues $lsa
    $std = 'msv1_0', 'kerberos', 'schannel', 'wdigest', 'tspkg', 'pku2u', 'cloudap', 'negoexts', 'livessp', 'scecli', 'rassfm', 'kdcsvc', '', '""'
    foreach ($n in 'Authentication Packages', 'Security Packages', 'Notification Packages') {
        if (-not $v[$n]) { continue }
        $odd = @($v[$n] | Where-Object { $_.Trim('"').ToLower() -notin $std })
        Add-RAutostart "LSA $n" $lsa $n (@($v[$n]) -join ' ') @('T1547.002', 'T1547.005') $(if ($odd.Count) { 70 } else { 0 }) "non-default LSA package: $($odd -join ', ')"
    }
    $wd = "$lm\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest"
    if ((Get-RRegValues $wd)['UseLogonCredential'] -eq 1) { Add-RFinding 'persistence' 'high' 'WDigest cleartext credential caching enabled' 'UseLogonCredential=1 keeps cleartext passwords in memory. Intruders often set it before stealing credentials.' @{ value = 1 } @('T1112', 'T1003.001') $wd }
    $if = "$lm\Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
    foreach ($s in (Get-RRegKeys $if)) { $d = (Get-RRegValues "$if\$s")['Debugger']; if ($d) { Add-RAutostart 'IFEO Debugger' "$if\$s" $s ([string]$d) @('T1546.012') 75 'program start is redirected' } }
    $sp = "$lm\Software\Microsoft\Windows NT\CurrentVersion\SilentProcessExit"
    foreach ($s in (Get-RRegKeys $sp)) { $d = (Get-RRegValues "$sp\$s")['MonitorProcess']; if ($d) { Add-RAutostart 'SilentProcessExit' "$sp\$s" $s ([string]$d) @('T1546.012') 70 'runs when another program exits' } }

    $root = "$lm\SYSTEM\CurrentControlSet\Services"; $keys = @(Get-RRegKeys $root); $i = 0
    foreach ($s in $keys) {
        $i++; Set-RProgress (0.15 + 0.4 * $i / $keys.Count) 'services' $s
        $v = Get-RRegValues "$root\$s"; $img = [string]$v['ImagePath']
        if (-not $img) { continue }
        $dll = [string](Get-RRegValues "$root\$s\Parameters")['ServiceDll']; $x = 0; $why = ''
        if ($img -match '(?i)(cmd(\.exe)?"?\s+/c|powershell|%comspec%)') { $x = 75; $why = 'service launches a shell' }
        else {
            foreach ($bin in @((Get-RExePath $img), [Environment]::ExpandEnvironmentVariables($dll))) {
                if ($bin -match '(?i)\\(users|temp|programdata|perflogs)\\' -and -not (Get-RSigner $bin)) { $x = 65; $why = 'unsigned service program in a user or temp folder' }
            }
        }
        if ($x -or $v['Start'] -in 0, 1, 2) { Add-RAutostart 'Service' "$root\$s" $s ($img + $(if ($dll) { " | ServiceDll=$dll" })) @('T1543.003') $x $why }
    }

    # task files on disk also show tasks hidden from the Task Scheduler window
    $tf = @(Get-RTaskFiles); $i = 0
    foreach ($f in $tf) {
        $i++; Set-RProgress (0.55 + 0.25 * $i / $tf.Count) 'scheduled tasks' $f.Name
        $x = New-Object Xml.XmlDocument
        try { $x.Load($f.FullName) } catch { continue }
        $name = $f.FullName -replace '^.*?\\System32\\Tasks', ''
        $a = $x.GetElementsByTagName('Author'); $author = if ($a.Count) { $a[0].InnerText } else { '' }
        $hid = $x.GetElementsByTagName('Hidden'); $hidden = $hid.Count -and $hid[0].InnerText -eq 'true'
        foreach ($ex in $x.GetElementsByTagName('Exec')) {
            $c = [string]$ex['Command'].InnerText
            $full = ($c + ' ' + $(if ($ex['Arguments']) { $ex['Arguments'].InnerText })).Trim(); $sc = 0; $why = ''
            if ($name -notlike '\Microsoft\*' -and $author -notmatch '^(Microsoft|\$\(@%)' -and $full -match '(?i)(powershell|pwsh|cmd(\.exe)?\b|wscript|cscript|mshta|rundll32|regsvr32)') {
                $sc = 40; $why = 'task runs a script host'; if ($hidden) { $sc = 60; $why += ' and is hidden' }
            }
            Add-RAutostart 'Scheduled task' $f.FullName $name $full @('T1053.005') $sc $why $f.LastWriteTime
        }
    }

    Set-RProgress 0.82 'startup folders and WMI' -Force
    $sd = 'Microsoft\Windows\Start Menu\Programs\Startup'
    $wsh = $null; try { $wsh = New-Object -ComObject WScript.Shell } catch { }
    foreach ($f in @(Get-ChildItem "$env:ProgramData\$sd\*", "$env:SystemDrive\Users\*\AppData\Roaming\$sd\*" -Force -ErrorAction SilentlyContinue)) {
        if ($f.Name -eq 'desktop.ini') { continue }
        $c = $f.FullName; $x = 0
        if ($f.Extension -eq '.lnk') { if ($wsh) { try { $l = $wsh.CreateShortcut($f.FullName); $c = "$($l.TargetPath) $($l.Arguments)".Trim() } catch { } } }
        elseif (-not (Get-RSigner $f.FullName)) { $x = 50 }
        Add-RAutostart 'Startup folder' $f.DirectoryName $f.Name $c @('T1547.001') $x 'unsigned program or script in a Startup folder' $f.LastWriteTime
    }
    foreach ($cl in 'CommandLineEventConsumer', 'ActiveScriptEventConsumer') {
        try {
            foreach ($o in @(Get-CimInstance -Namespace root/subscription -ClassName $cl -ErrorAction Stop)) {
                $c = @($o.CommandLineTemplate, $o.ExecutablePath, $o.ScriptFileName, $o.ScriptText | Where-Object { $_ })[0]
                Add-RAutostart "WMI $cl" 'root\subscription' ([string]$o.Name) ([string]$c) @('T1546.003') 80 'WMI event subscription runs a command'
            }
        } catch { Add-RError 'persistence' "WMI subscriptions ($cl): $($_.Exception.Message)" }
    }

    Set-RProgress 0.95 'logon-screen programs' -Force
    $s32 = "$env:SystemRoot\System32"; $sh = @{}
    foreach ($b in "$s32\cmd.exe", "$s32\WindowsPowerShell\v1.0\powershell.exe", "$env:SystemRoot\explorer.exe") { try { $sh[(Get-FileHash -LiteralPath $b -ErrorAction Stop).Hash] = $b } catch { } }
    foreach ($b in 'sethc', 'utilman', 'osk', 'Magnify', 'Narrator', 'DisplaySwitch', 'AtBroker') {
        try {
            $hh = (Get-FileHash -LiteralPath "$s32\$b.exe" -ErrorAction Stop).Hash
            if ($sh.ContainsKey($hh)) { Add-RFinding 'persistence' 'critical' "Accessibility backdoor: $b.exe is a copy of a shell" "It is identical to $($sh[$hh]), which gives a SYSTEM shell on the logon screen." @{ sha256 = $hh.ToLower() } @('T1546.008') "$s32\$b.exe" }
        } catch { }
    }
    $sorted = New-Object Collections.ArrayList; foreach ($r in ($script:AutoRows | Sort-Object { - $_[4] })) { [void]$sorted.Add($r) }
    Add-RTable 'persistence' 'Autostart inventory' @('mechanism', 'location', 'name', 'command', 'score', 'reasons', 'signer', 'modified') $sorted 'Every autostart entry found. A score of 40 or more is raised as a finding.'
    $script:Stats['persistence'] = @{ entries = $sorted.Count }
}

# ---------------------------------------------------------------- 5. processes
function Get-RModulePaths([int] $ProcId) { try { return @((Get-Process -Id $ProcId -ErrorAction Stop).Modules | ForEach-Object { $_.FileName }) } catch { return @() } }

function Invoke-RProcesses {
    Write-RLog 'Processes and loaded modules'
    $by = @{}; foreach ($p in $script:Procs) { $by[$p.pid] = $p }
    $rows = New-Object Collections.ArrayList; $mods = New-Object Collections.ArrayList
    $stage = New-Object regex('\\(windows\\temp|users\\public|perflogs|\$recycle\.bin|appdata\\local\\temp)\\|\\programdata\\[^\\]+$', $RIC)
    $i = 0; $lsass = 0
    foreach ($p in $script:Procs) {
        $i++; Set-RProgress ($i / $script:Procs.Count) ('process {0} of {1}' -f $i, $script:Procs.Count) $p.name
        if ($p.pid -eq $PID -or $p.pid -le 4) { continue }
        $name = $p.name.ToLower(); $exe = $p.exe.ToLower(); $score = 0; $why = @(); $mitre = @()
        if ($name -eq 'lsass.exe') { $lsass++ }
        $par = $by[$p.ppid]
        # a parent that started later is a reused process id, not the real parent
        $pn = if ($par -and -not ($par.start -and $p.start -and $par.start -gt $p.start)) { $par.name.ToLower() } else { '' }
        if ($pn) {
            if ($name -match $script:Rules.shell_process -and $pn -match $script:Rules.web_parent) { $score = 90; $why += "started by web or database server $pn"; $mitre += 'T1505.003' }
            if ($name -match $script:Rules.shell_process -and $pn -match $script:Rules.office_parent) { $score = [Math]::Max($score, 80); $why += "started by Office program $pn"; $mitre += 'T1204.002' }
            if ($name -eq 'svchost.exe' -and $pn -notin 'services.exe', 'msmpeng.exe') { $score = [Math]::Max($score, 70); $why += "svchost started by $pn" }
            if ($name -eq 'lsass.exe' -and $pn -ne 'wininit.exe') { $score = [Math]::Max($score, 85); $why += "lsass started by $pn" }
        }
        if ($p.cmd -notlike '*Remnant.ps1*') { $r = Test-RCommand $p.cmd; if ($r.score) { $score = [Math]::Max($score, $r.score); $why += $r.why; $mitre += 'T1059' } }
        if ($name -match $script:Rules.lookalike_process) { $score = [Math]::Max($score, 85); $why += 'name imitates a Windows process'; $mitre += 'T1036.005' }
        $exp = $script:SysPath[$name]
        if ($exp -and $exe -and $exe -ne $exp -and $exe -ne $exp.Replace('\system32\', '\syswow64\')) { $score = [Math]::Max($score, 90); $why += 'Windows process name running from the wrong folder'; $mitre += 'T1036.005' }
        if ($exe -and $stage.IsMatch($exe) -and -not (Get-RSigner $p.exe)) { $score = [Math]::Max($score, 65); $why += 'unsigned program running from a staging folder'; $mitre += 'T1036' }
        if ($score) {
            $why = @($why | Select-Object -Unique)
            [void]$rows.Add(@($p.pid, $p.name, $pn, $p.exe, (Limit-RText $p.cmd 300), $score, ($why -join '; ')))
            if ($score -ge 40) { Add-RFinding 'memory' (Get-RSev $score) "Suspicious process: $($p.name) (pid $($p.pid))" ($why -join '; ') ([ordered]@{ pid = $p.pid; parent = $pn; exe = $p.exe; cmdline = (Limit-RText $p.cmd 800); user = $p.user; start = $p.start }) @($mitre | Select-Object -Unique) $p.exe }
        }
        foreach ($m in (Get-RModulePaths $p.pid)) {
            if ($m -and $m -ne $p.exe -and $stage.IsMatch($m) -and -not (Get-RSigner $m)) {
                [void]$mods.Add(@($p.pid, $p.name, $m))
                Add-RFinding 'memory' 'high' "Unsigned module from a staging folder in $($p.name)" "$($p.name) (pid $($p.pid)) has loaded $m" @{ pid = $p.pid; module = $m } @('T1574.002', 'T1055') $m
            }
        }
    }
    if ($lsass -gt 1) { Add-RFinding 'memory' 'critical' 'Multiple lsass.exe processes' "$lsass are running. Only one should exist." @{ count = $lsass } @('T1036.005') }
    Add-RTable 'memory' 'Suspicious processes' @('pid', 'name', 'parent', 'exe', 'cmdline', 'score', 'reasons') $rows
    Add-RTable 'memory' 'Unsigned modules from staging folders' @('pid', 'process', 'module') $mods 'The PowerShell version checks processes and the files they loaded. It does not read raw process memory; use remnant.exe or the Python version for that.'
    $script:Stats['memory'] = @{ processes = $script:Procs.Count; suspicious_processes = $rows.Count; raw_memory_scan = $false }
}

# ---------------------------------------------------------------- 6. network
function Get-RHostsLines { try { return @(Get-Content -LiteralPath "$env:SystemRoot\System32\drivers\etc\hosts" -ErrorAction Stop) } catch { return @() } }
function Invoke-RNetwork {
    Write-RLog 'Network'
    $exe = @{}; foreach ($p in $script:Procs) { $exe[$p.pid] = $p.exe }
    $stage = '(?i)\\(windows\\temp|users\\public|perflogs|appdata\\local\\temp|\$recycle\.bin)\\'
    $ports = @($script:Rules.attack_ports)
    $ls = New-Object Collections.ArrayList; $ext = New-Object Collections.ArrayList
    Set-RProgress 0.2 'listeners and outside connections' -Force
    foreach ($c in $script:Conns) {
        $x = [string]$exe[$c.pid]; $ev = @{ process = $c.process; pid = $c.pid; exe = $x; local = "$($c.local):$($c.lport)"; remote = $c.remote; port = $c.rport }
        if ($c.state -in 'LISTEN', 'LISTENING' -or $c.proto -eq 'udp') {
            [void]$ls.Add(@($c.proto, $c.local, $c.lport, $c.pid, $c.process, $x))
            if ($x -match $stage) { Add-RFinding 'system' 'high' "Listener run from a staging folder: port $($c.lport)" "$($c.process) listens on $($c.local):$($c.lport), program $x" $ev @('T1571') $x }
            elseif ($c.proto -eq 'tcp' -and $c.lport -in $ports) { Add-RFinding 'system' 'medium' "Listener on a port often used by attack tools: $($c.lport)" "$($c.process) (pid $($c.pid)). Confirm this service is expected." $ev @('T1571') $x }
        } elseif (Test-RPublicIp $c.remote) {
            [void]$ext.Add(@($c.process, $c.pid, $c.remote, $c.rport, $c.state, $x))
            if ($c.pid -eq $PID) { continue }
            if ($c.process -match $script:Rules.lolbin) { Add-RFinding 'system' 'high' "System tool connected to a public address: $($c.process)" "$($c.process) (pid $($c.pid)) to $($c.remote):$($c.rport). These tools rarely hold outside connections." $ev @('T1218', 'T1071') $x }
            elseif ($x -match $stage) { Add-RFinding 'system' 'high' 'Program in a staging folder connected to a public address' "$x to $($c.remote):$($c.rport)" $ev @('T1071') $x }
            elseif ($c.rport -in $ports) { Add-RFinding 'system' 'medium' "Connection to a port often used by attack tools: $($c.remote):$($c.rport)" "$($c.process) (pid $($c.pid))" $ev @('T1571') $x }
        }
    }
    Add-RTable 'system' 'Listening ports' @('proto', 'address', 'port', 'pid', 'process', 'binary') $ls
    Add-RTable 'system' 'Connections to public addresses' @('process', 'pid', 'remote', 'port', 'state', 'binary') $ext

    Set-RProgress 0.6 'hosts file, DNS, port forwarding, firewall' -Force
    $r = New-Object Collections.ArrayList
    foreach ($ln in (Get-RHostsLines)) {
        $p = @(($ln -split '#')[0].Trim() -split '\s+' | Where-Object { $_ })
        if ($p.Count -lt 2) { continue }
        $n = @($p[1..($p.Count - 1)]); [void]$r.Add(@($p[0], ($n -join ' ')))
        if ($n -match $script:Rules.security_domains) { Add-RFinding 'system' 'high' 'Hosts file redirects a security or update domain' "$($n -join ', ') points to $($p[0])" @{ line = $ln.Trim() } @('T1562.001') "$env:SystemRoot\System32\drivers\etc\hosts" }
    }
    Add-RTable 'system' 'Hosts file entries' @('address', 'names') $r
    $r = New-Object Collections.ArrayList; foreach ($n in (Get-RDnsNames)) { [void]$r.Add(@($n)) }
    Add-RTable 'system' 'DNS cache' @('name') $r
    $r = New-Object Collections.ArrayList
    foreach ($k in 'v4tov4', 'v4tov6', 'v6tov4', 'v6tov6') {
        $key = "HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\PortProxy\$k\tcp"; $v = Get-RRegValues $key
        foreach ($n in $v.Keys) { [void]$r.Add(@($n, [string]$v[$n])); Add-RFinding 'system' 'high' "Port forwarding rule: $n to $($v[$n])" 'This host relays traffic to another machine. Common for pivoting, rare otherwise.' @{ listen = $n; connect = [string]$v[$n] } @('T1090.001') $key }
    }
    Add-RTable 'system' 'Port forwarding rules' @('listen', 'connect') $r
    try {
        $off = @(Get-NetFirewallProfile -ErrorAction Stop | Where-Object { [string]$_.Enabled -eq 'False' } | ForEach-Object { $_.Name })
        if ($off.Count) { Add-RFinding 'system' 'medium' "Windows Firewall is off for: $($off -join ', ')" 'Confirm this is intended. Intruders often turn it off.' @{ profiles = $off } @('T1562.004') }
    } catch { Add-RError 'network' "Firewall state: $($_.Exception.Message)" }
    $script:Stats['network'] = @{ listeners = $ls.Count; public_connections = $ext.Count }
}

# ---------------------------------------------------------------- checkpoint, report, update
function Save-RState {
    $st = @{ version = $RVersion; host = $script:HostInfo; started = $script:Started; mode = $script:RunMode; cfg = $script:Cfg; paths = $Paths; percent = $script:Percent; stage = $script:StageName
        done = $script:Done; findings = $script:Findings; tables = $script:Tables; errors = $script:Errors; stats = $script:Stats; lateral = $script:Lateral
        procs = $script:Procs; conns = $script:Conns; filePos = $script:FilePos; fileRows = $script:FileRows; fileHits = $script:FileHits; titles = $script:TitleCount; sig = $script:SigRows }
    try {
        $f = Join-Path $script:Case 'state.xml'
        $st | Export-Clixml -LiteralPath "$f.tmp" -Depth 12 -Force
        Move-Item -LiteralPath "$f.tmp" -Destination $f -Force
    } catch { Write-RLog "  checkpoint not written: $($_.Exception.Message)" }
}
function Copy-RList($x) { $l = New-Object Collections.ArrayList; foreach ($i in $x) { [void]$l.Add($i) }; return , $l }

function Restore-RState($st) {
    $script:Started = $st.started; $script:RunMode = $st.mode; $script:Cfg = $st.cfg; $script:Stats = $st.stats; $script:Done = Copy-RList $st.done
    if ($st.paths) { $script:Paths = @($st.paths) }
    $script:Findings = Copy-RList $st.findings; $script:Errors = Copy-RList $st.errors; $script:FileRows = Copy-RList $st.fileRows
    $script:Lateral = $st.lateral; $script:Procs = @($st.procs); $script:Conns = @($st.conns); $script:FilePos = $st.filePos; $script:FileHits = [int]$st.fileHits
    $script:TitleCount = $st.titles; $script:SigRows = $st.sig
    foreach ($k in @($st.tables.Keys)) { $script:Tables[$k] = Copy-RList $st.tables[$k] }
    foreach ($f in $script:Findings) { $script:Counts[$f.severity]++; $script:FindingIndex["$($f.module)|$($f.title)|$($f.description)|$($f.path)"] = $f }
}

function Write-RReport([bool] $Stopped) {
    $c = $script:Counts
    $v = if ($c['critical']) { 'Suspected compromise - critical indicators found, confirm before acting' }
        elseif ($c['high'] -ge 2) { 'Possible compromise - multiple high indicators to investigate' }
        elseif ($c['high']) { 'Suspicious - investigate the high finding' }
        elseif ($c['medium']) { 'Review needed - medium findings to validate' } else { 'No strong indicators found' }
    $cnt = [ordered]@{}; foreach ($s in $RSevs) { $cnt[$s] = $c[$s] }
    $points = 100 * $c['critical'] + 60 * $c['high'] + 25 * $c['medium'] + 5 * $c['low']
    $sb = New-Object Text.StringBuilder
    foreach ($f in $script:Findings) {
        $row = [ordered]@{}; foreach ($k in @($f.Keys)) { $row[$k] = $f[$k] }
        $row['host'] = $script:HostInfo.hostname; $row['scan_started'] = $script:Started; $row['tool'] = 'remnant'
        Write-RJson $sb $row; [void]$sb.Append("`n")
    }
    Save-RText (Join-Path $script:Case 'findings.jsonl') $sb.ToString()
    $art = New-Object Collections.ArrayList
    $jl = Get-Item -LiteralPath (Join-Path $script:Case 'findings.jsonl')
    [void]$art.Add(@($jl.Name, [long]$jl.Length, (Get-FileHash -LiteralPath $jl.FullName).Hash.ToLower()))
    $data = [ordered]@{
        tool = 'Remnant Compromise Assessment'; edition = 'PowerShell'; author = 'Secamin'; version = $RVersion; mode = $script:RunMode; started = $script:Started; finished = (Get-RUtc (Get-Date))
        host = $script:HostInfo; summary = [ordered]@{ verdict = $v; score = [int][Math]::Min(100, [Math]::Floor($points / 3)); counts = $cnt }
        module_stats = $script:Stats; findings = $script:Findings
        lateral = [ordered]@{ inbound = @($script:Lateral['inbound'].Values); outbound = @($script:Lateral['outbound'].Values) }
        tables = $script:Tables; errors = $script:Errors; artifacts = $art; signatures = $script:SigRows; interrupted = $Stopped
    }
    $json = ConvertTo-RJson $data
    Save-RText (Join-Path $script:Case 'results.json') $json
    $rep = Join-Path $script:Case 'report.html'
    Save-RText $rep ([IO.File]::ReadAllText((Join-Path $RHome 'report_template.html')).Replace('/*__DATA__*/', $json))
    return @($rep, $v)
}

function Update-RSignatures {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    $dir = Join-Path $RHome 'signatures\iocs'
    if (-not (Test-Path -LiteralPath $dir)) { [void](New-Item -ItemType Directory -Path $dir -Force) }
    $bad = 0
    foreach ($s in @(@('sigbase-hash-iocs.txt', 'https://raw.githubusercontent.com/Neo23x0/signature-base/master/iocs/hash-iocs.txt'),
            @('sigbase-filename-iocs.txt', 'https://raw.githubusercontent.com/Neo23x0/signature-base/master/iocs/filename-iocs.txt'),
            @('sigbase-c2-iocs.txt', 'https://raw.githubusercontent.com/Neo23x0/signature-base/master/iocs/c2-iocs.txt'),
            @('feodo-c2-iocs.txt', 'https://feodotracker.abuse.ch/downloads/ipblocklist.txt'))) {
        $t = Join-Path $dir $s[0]
        try {
            Invoke-WebRequest -Uri $s[1] -OutFile "$t.new" -UseBasicParsing -TimeoutSec 120 -ErrorAction Stop
            Move-Item -LiteralPath "$t.new" -Destination $t -Force
            Write-Host ('  updated  {0}' -f $s[0])
        } catch { $bad++; Write-Host ('  failed   {0}: {1}' -f $s[0], $_.Exception.Message) -ForegroundColor Yellow }
    }
    if ($bad) { return 2 }
    return 0
}

function Show-RBanner {
    Write-Host ''
    Write-Host "  Remnant $RVersion for PowerShell  by Secamin" -ForegroundColor Cyan
    Write-Host '  Compromise assessment for one Windows host. Read-only: it looks for leftovers'
    Write-Host '  of an intrusion and writes an offline HTML report. Nothing on the host is changed.'
    Write-Host ''
    Write-Host '  Developed by  Secamin  (https://github.com/secamin)'
    Write-Host '  Commands      .\Remnant.ps1                asks for a mode, then scans'
    Write-Host '                .\Remnant.ps1 -Mode quick    quick, full or deep'
    Write-Host '                .\Remnant.ps1 -Resume        continue a stopped scan'
    Write-Host '                .\Remnant.ps1 -Update        download the latest IOC lists'
    Write-Host '                Get-Help .\Remnant.ps1       all options'
    Write-Host ''
}

function Read-RAnswer([string] $Prompt, [string] $Default) {
    try { $a = (Read-Host "  $Prompt [$Default]").Trim().ToLower(); if ($a) { return $a } } catch { }
    return $Default.ToLower()
}

function Invoke-RMain {
    Show-RBanner
    if ($Update) { return (Update-RSignatures) }
    $script:OutRoot = if ($Out) { $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Out) } else { Join-Path $RHome 'cases' }
    $script:Counts = @{}; foreach ($s in $RSevs) { $script:Counts[$s] = 0 }
    $script:Findings = New-Object Collections.ArrayList; $script:FindingIndex = @{}; $script:TitleCount = @{}; $script:Tables = [ordered]@{}; $script:Errors = New-Object Collections.ArrayList
    $script:Lateral = @{ inbound = [ordered]@{}; outbound = [ordered]@{} }; $script:Stats = @{}; $script:Done = New-Object Collections.ArrayList
    $script:Procs = @(); $script:Conns = @(); $script:FilePos = $null; $script:FileRows = New-Object Collections.ArrayList; $script:FileHits = 0; $script:SigRows = New-Object Collections.ArrayList
    $script:SignCache = @{}; $script:LastDraw = [DateTime]::MinValue; $script:T0 = [DateTime]::UtcNow; $script:Percent = 0; $script:StageName = ''; $script:Denied = 0
    $script:JsonRx = New-Object regex('[^\x20-\x7e]|["\\<]')
    Import-RRules

    $admin = Test-RAdmin
    $os = Get-ROsInfo
    $script:HostInfo = [ordered]@{ hostname = [Environment]::MachineName; os = 'Windows'; platform = $os.name; os_version = $os.version; installed = $os.installed
        arch = [string]$env:PROCESSOR_ARCHITECTURE; powershell = $PSVersionTable.PSVersion.ToString(); is_admin = $admin; ips = @(Get-RLocalIps) }
    if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
        Add-RError 'system' 'Run in 32-bit PowerShell on 64-bit Windows: some files and registry keys were hidden from the scan. Use the 64-bit PowerShell.'
        Write-Host '  WARNING: this is 32-bit PowerShell. Close it and open the normal 64-bit one for a complete scan.' -ForegroundColor Yellow
    }

    # an unfinished scan of this host
    $state = $null
    if (-not $Fresh -and (Test-Path -LiteralPath $script:OutRoot)) {
        foreach ($d in @(Get-ChildItem -LiteralPath $script:OutRoot -Directory | Where-Object { $_.Name -like "$($script:HostInfo.hostname)_*" } | Sort-Object Name -Descending)) {
            $sf = Join-Path $d.FullName 'state.xml'
            if (Test-Path -LiteralPath $sf) { try { $state = Import-Clixml -LiteralPath $sf; $script:Case = $d.FullName; break } catch { $state = $null } }
        }
    }
    if ($state) {
        Write-Host '  An unfinished scan was found'
        Write-Host "    Started  $($state.started), mode $($state.mode)"
        Write-Host "    Stopped  at $($state.percent)% during $($state.stage)"
        $a = if ($Resume) { 'r' } else { Read-RAnswer 'R to resume, S to start again' 'R' }
        Write-Host ''
        if ($a -like 'r*') { Restore-RState $state } else { $state = $null }
    } elseif ($Resume) { Write-Host '  No unfinished scan was found. Starting a new one.' }
    if (-not $state) {
        $m = $Mode
        if (-not $m) {
            Write-Host '  Choose a scan mode'
            Write-Host '    1  quick   critical folders, last 7 days of events. Minutes.'
            Write-Host '    2  full    all local drives, last 30 days of events. An hour or more.'
            Write-Host '    3  deep    all local drives, larger files, everything the logs still hold. Many hours.'
            $a = Read-RAnswer 'Mode' '1'
            $m = @{ '1' = 'quick'; '2' = 'full'; '3' = 'deep'; quick = 'quick'; full = 'full'; deep = 'deep' }[$a]
            if (-not $m) { $m = 'quick' }
            Write-Host ''
        }
        if ($m -eq 'deep' -and -not $Yes) {
            Write-Host '  WARNING: deep mode reads every local drive and all event history. It can take many hours and loads disk and CPU.' -ForegroundColor Yellow
            if ((Read-RAnswer 'Continue? Y or N' 'N') -notlike 'y*') { Write-Host '  Cancelled.'; return 1 }
        }
        $script:RunMode = $m
        $script:Cfg = @{ quick = @{ depth = 6; maxMB = 20; days = 7; events = 5000 }; full = @{ depth = 32; maxMB = 30; days = 30; events = 20000 }; deep = @{ depth = 64; maxMB = 100; days = 36500; events = 200000 } }[$m]
        if ($Days -gt 0) { $script:Cfg.days = $Days }
        $script:Started = Get-RUtc (Get-Date)
        $script:Case = Join-Path $script:OutRoot ('{0}_{1}' -f $script:HostInfo.hostname, (Get-Date).ToString('yyyyMMdd-HHmmss'))
        [void](New-Item -ItemType Directory -Path $script:Case -Force)
    }
    Write-Host "  Host      $($script:HostInfo.hostname) ($($os.name)), installed $($os.installed)"
    if ($admin) { Write-Host '  Rights    Administrator' } else { Write-Host '  Rights    NOT Administrator: the Security log and other users'' files will be missing' -ForegroundColor Yellow; Add-RError 'system' 'Not run as Administrator: results are partial.' }
    Write-Host "  Mode      $($script:RunMode)"
    Write-Host "  Output    $($script:Case)"
    Write-Host '  Ctrl+C stops the scan. What was found is kept, and you can resume later.'
    Write-Host ''

    $stages = @(@('system', 'System inventory', 5, 'Invoke-RSystem'), @('ioc', 'File scan', 50, 'Invoke-RFiles'), @('eventlogs', 'Event logs', 25, 'Invoke-REvents'),
        @('persistence', 'Persistence', 10, 'Invoke-RPersistence'), @('memory', 'Processes', 7, 'Invoke-RProcesses'), @('network', 'Network', 3, 'Invoke-RNetwork'))
    $pos = 0; $finished = $false
    if (-not $state) { Save-RState }
    try {
        foreach ($s in $stages) {
            $script:StageName = $s[1]; $script:StageLo = $pos; $script:StageHi = $pos + $s[2]; $pos += $s[2]
            if ($script:Done -contains $s[0]) { continue }
            Set-RProgress 0 -Force
            try { & $s[3] | Out-Null } catch { Add-RError $s[0] "$($_.Exception.Message) $($_.ScriptStackTrace)"; Write-RLog "  $($s[1]) stopped early: $($_.Exception.Message). Continuing." }
            [void]$script:Done.Add($s[0]); Save-RState
        }
        $finished = $true
    } finally {
        # also runs on Ctrl+C
        Write-Progress -Activity "Remnant $RVersion by Secamin" -Completed
        $rep = Write-RReport (-not $finished)
        if ($finished) { Remove-Item -LiteralPath (Join-Path $script:Case 'state.xml') -Force -ErrorAction SilentlyContinue }
        $c = $script:Counts; $el = [DateTime]::UtcNow - $script:T0
        Write-Host ''
        Write-Host ('  ' + '=' * 66)
        Write-Host ('  {0}{1}' -f $rep[1], $(if ($finished) { '' } else { '  (stopped early, incomplete)' })) -ForegroundColor $(if ($c['critical']) { 'Red' } elseif ($c['high']) { 'Yellow' } else { 'Green' })
        Write-Host ('  ' + '=' * 66)
        Write-Host ('  Findings  ' + (($RSevs | ForEach-Object { "$_ $($c[$_])" }) -join '   '))
        if ($script:Errors.Count) { Write-Host "  $($script:Errors.Count) check(s) were limited. See Run details in the report." }
        Write-Host ('  Time      {0:00}:{1:00}' -f [Math]::Floor($el.TotalMinutes), $el.Seconds)
        Write-Host "  Report    $($rep[0])"
        if (-not $finished) { Write-Host '  To continue, run Remnant.ps1 again and choose R.' }
        Write-Host ''
    }
    if ($c['critical']) { return 20 } elseif ($c['high']) { return 10 } else { return 0 }
}

function Test-RAdmin { (New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) }
function Get-ROsInfo { try { $o = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop; return @{ name = [string]$o.Caption; version = [string]$o.Version; installed = (Get-RUtc $o.InstallDate) } } catch { return @{ name = 'Windows'; version = ''; installed = 'unknown' } } }

# Dot-sourcing loads the functions without starting a scan (used by the tests).
if ($MyInvocation.InvocationName -ne '.') {
    if ($env:OS -ne 'Windows_NT') { Write-Host 'Remnant.ps1 is for Windows. On Linux use: sudo python3 remnant.py scan'; exit 1 }
    try { exit [int](@(Invoke-RMain)[-1]) } catch { Write-Host "  Remnant could not start: $($_.Exception.Message)" -ForegroundColor Red; exit 1 }
}
