<#
.SYNOPSIS
    Read-only Windows G0 inventory and local TCP loopback bind probe for Relay.

.DESCRIPTION
    Implements Gate G0 item 0.1 (F01, F04, F05) from HANDOFF.md:
      - Reports PowerShell, OS build, architecture, RAM, and filesystem free space.
      - Inventories build toolchains on PATH and in standard Windows install directories
        (dotnet, java/JDK, Android Studio/SDK/adb, gradle, protoc, VS Build Tools, git, python, winget).
      - Reports sleep states via `powercfg.exe /a`.
      - Reports active network adapters and network categories (with graceful fallback when CIM is unavailable).
      - Performs ONE local TCP bind to a user-approved interface (default: loopback 127.0.0.1, ephemeral port 0),
        reports the actual bound port, verifies the listening socket, closes cleanly, and confirms that
        no socket and no app-owned firewall rule remains.

    Safety guarantees:
      - Read-only with respect to OS configuration.
      - Does NOT scan peers on the LAN.
      - Does NOT alter firewall or power policy.
      - Does NOT install software or modify personal files.

.PARAMETER BindAddress
    IP address of a local interface approved for the single TCP bind test. Defaults to 127.0.0.1.

.PARAMETER Port
    TCP port to bind. Defaults to 0 (OS-assigned ephemeral port).

.PARAMETER RedactNames
    Redacts network profile names and user profile paths from console output for sharing as evidence.

.EXAMPLE
    .\spike\win-probe.ps1
    .\spike\win-probe.ps1 -RedactNames
    .\spike\win-probe.ps1 -BindAddress 127.0.0.1 -Port 0
#>
[CmdletBinding()]
param(
    [string]$BindAddress = '127.0.0.1',
    [ValidateRange(0, 65535)]
    [int]$Port = 0,
    [switch]$RedactNames
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Format-SafePath {
    param([AllowNull()][string]$Path)
    if ([string]::IsNullOrEmpty($Path)) { return '' }
    if ($RedactNames -and $env:USERPROFILE) {
        return $Path.Replace($env:USERPROFILE, '%USERPROFILE%')
    }
    return $Path
}

function Format-SafeName {
    param([AllowNull()][string]$Name)
    if ([string]::IsNullOrEmpty($Name)) { return '' }
    if ($RedactNames) { return '<redacted>' }
    return $Name
}

function Get-FirewallProbeRules {
    $netsh = Get-Command -Name 'netsh.exe' -ErrorAction SilentlyContinue
    if (-not $netsh) {
        return [PSCustomObject]@{ Available = $false; Count = -1; Rules = @(); Note = 'netsh.exe not found' }
    }
    $output = & $netsh.Source advfirewall firewall show rule name=all 2>&1
    $exit = $LASTEXITCODE
    if ($exit -ne 0) {
        if (($output -join "`n") -match 'No rules match') {
            return [PSCustomObject]@{ Available = $true; Count = 0; Rules = @(); Note = 'none' }
        }
        return [PSCustomObject]@{ Available = $false; Count = -1; Rules = @(); Note = "netsh exit $exit (restricted or unavailable in current session)" }
    }
    $rules = @()
    foreach ($line in $output) {
        if ($line -match '^Rule Name:\s*(.+)$') {
            $name = $Matches[1].Trim()
            if ($name -match 'Relay|SilentBridge|Bridge\.Probe|win-probe') {
                $rules += $name
            }
        }
    }
    return [PSCustomObject]@{ Available = $true; Count = $rules.Count; Rules = $rules; Note = 'ok' }
}

function Test-TcpListenerPresent {
    param(
        [Parameter(Mandatory = $true)][System.Net.IPAddress]$Address,
        [Parameter(Mandatory = $true)][int]$Port
    )
    try {
        $active = [System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpListeners()
        foreach ($ep in $active) {
            if ($ep.Port -eq $Port -and $ep.Address.Equals($Address)) {
                return [PSCustomObject]@{ Checked = $true; Present = $true; Source = 'IPGlobalProperties' }
            }
        }
        return [PSCustomObject]@{ Checked = $true; Present = $false; Source = 'IPGlobalProperties' }
    } catch {
        # Restricted sessions may deny IPGlobalProperties.GetActiveTcpListeners().
        # Fall back to netstat check first; caller also runs an exclusive rebind check after close.
        $netstat = Get-Command -Name 'netstat.exe' -ErrorAction SilentlyContinue
        if ($netstat) {
            $target = "${Address}:${Port}"
            $lines = & $netstat.Source -an -p tcp 2>&1
            if ($LASTEXITCODE -eq 0) {
                $matched = $false
                foreach ($line in $lines) {
                    if ($line -match '^\s*TCP\s+(\S+)\s+\S+\s+LISTENING' -and $Matches[1] -eq $target) {
                        $matched = $true
                        break
                    }
                }
                if ($matched) {
                    return [PSCustomObject]@{ Checked = $true; Present = $true; Source = 'netstat' }
                }
            }
        }
        return [PSCustomObject]@{ Checked = $false; Present = $false; Source = "unavailable ($($_.Exception.GetType().Name))" }
    }
}

function Get-MemorySummary {
    try {
        $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
        return [PSCustomObject]@{
            Source      = 'CIM'
            TotalGB     = [math]::Round(($os.TotalVisibleMemorySize * 1KB) / 1GB, 2)
            AvailableGB = [math]::Round(($os.FreePhysicalMemory * 1KB) / 1GB, 2)
        }
    } catch {
        # Fallback to Win32 GlobalMemoryStatusEx when CIM is restricted (e.g. sandboxed shell).
        if (-not ('SilentBridgeProbe.MemInfo' -as [type])) {
            Add-Type -Namespace 'SilentBridgeProbe' -Name 'MemInfo' -MemberDefinition @'
[System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential)]
public struct MEMORYSTATUSEX {
    public uint dwLength;
    public uint dwMemoryLoad;
    public ulong ullTotalPhys;
    public ulong ullAvailPhys;
    public ulong ullTotalPageFile;
    public ulong ullAvailPageFile;
    public ulong ullTotalVirtual;
    public ulong ullAvailVirtual;
    public ulong ullAvailExtendedVirtual;
}
[System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
public static extern bool GlobalMemoryStatusEx(ref MEMORYSTATUSEX lpBuffer);
public static MEMORYSTATUSEX Query() {
    var m = new MEMORYSTATUSEX();
    m.dwLength = (uint)System.Runtime.InteropServices.Marshal.SizeOf(typeof(MEMORYSTATUSEX));
    GlobalMemoryStatusEx(ref m);
    return m;
}
'@
        }
        $m = [SilentBridgeProbe.MemInfo]::Query()
        return [PSCustomObject]@{
            Source      = 'GlobalMemoryStatusEx'
            TotalGB     = [math]::Round($m.ullTotalPhys / 1GB, 2)
            AvailableGB = [math]::Round($m.ullAvailPhys / 1GB, 2)
        }
    }
}

Write-Output '============================================================'
Write-Output 'Relay G0 Windows Inventory Probe (READ-ONLY)'
Write-Output ('Timestamp (UTC): {0:O}' -f [DateTime]::UtcNow)
Write-Output '============================================================'

# ------------------------------------------------------------------
# 1. PowerShell, OS, Architecture, RAM
# ------------------------------------------------------------------
Write-Output ''
Write-Output '[1] Host & Runtime'
$osReg = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue
$displayVersion = if ($osReg) { $osReg.DisplayVersion } else { 'unknown' }
$currentBuild = if ($osReg) { "$($osReg.CurrentBuild).$($osReg.UBR)" } else { 'unknown' }
$edition = if ($osReg) { $osReg.EditionID } else { 'unknown' }
$productName = if ($osReg) { $osReg.ProductName } else { 'unknown' }

Write-Output "PowerShell     : $($PSVersionTable.PSVersion) ($($PSVersionTable.PSEdition))"
Write-Output "OS Version     : $displayVersion (Build $currentBuild, Edition $edition)"
Write-Output "Registry Label : $productName (note: Windows 11 reports legacy 'Windows 10' string in ProductName)"
Write-Output "OS Arch        : $([System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture)"
Write-Output "Process Arch   : $([System.Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture)"
Write-Output "Logical CPUs   : $([Environment]::ProcessorCount)"

$mem = Get-MemorySummary
Write-Output "Memory ($($mem.Source)): Total $($mem.TotalGB) GiB, Available $($mem.AvailableGB) GiB"

# ------------------------------------------------------------------
# 2. Storage
# ------------------------------------------------------------------
Write-Output ''
Write-Output '[2] Filesystem Drives'
[System.IO.DriveInfo]::GetDrives() | Where-Object { $_.IsReady } | ForEach-Object {
    $totalGiB = [math]::Round($_.TotalSize / 1GB, 2)
    $freeGiB = [math]::Round($_.AvailableFreeSpace / 1GB, 2)
    Write-Output ("  {0,-4} Type={1,-8} Format={2,-6} Total={3,8:N2} GiB  Free={4,8:N2} GiB" -f $_.Name, $_.DriveType, $_.DriveFormat, $totalGiB, $freeGiB)
}

# ------------------------------------------------------------------
# 3. Toolchain Inventory (PATH + Standard Install Dirs + Registry)
# ------------------------------------------------------------------
Write-Output ''
Write-Output '[3] Toolchain Inventory'
Write-Output '  PATH lookup:'
$commands = @('dotnet.exe', 'java.exe', 'javac.exe', 'adb.exe', 'gradle.bat', 'protoc.exe', 'git.exe', 'python.exe', 'winget.exe', 'choco.exe', 'scoop.cmd')
foreach ($cmd in $commands) {
    $found = Get-Command -Name $cmd -ErrorAction SilentlyContinue
    if ($found) {
        Write-Output ("    {0,-12} FOUND -> {1}" -f $cmd, (Format-SafePath $found.Source))
    } else {
        Write-Output ("    {0,-12} ABSENT from PATH" -f $cmd)
    }
}

Write-Output '  Environment variables:'
foreach ($var in @('DOTNET_ROOT', 'JAVA_HOME', 'ANDROID_HOME', 'ANDROID_SDK_ROOT', 'GRADLE_HOME')) {
    $val = [Environment]::GetEnvironmentVariable($var)
    $display = if ([string]::IsNullOrEmpty($val)) { '<unset>' } else { Format-SafePath $val }
    Write-Output ("    {0,-18} = {1}" -f $var, $display)
}

Write-Output '  Standard install directories:'
$dirs = @(
    'C:\Program Files\dotnet',
    'C:\Program Files (x86)\dotnet',
    (Join-Path $env:USERPROFILE '.dotnet'),
    (Join-Path $env:LOCALAPPDATA 'Microsoft\dotnet'),
    'C:\Program Files\Java',
    'C:\Program Files\Eclipse Adoptium',
    'C:\Program Files\Zulu',
    'C:\Program Files\Android',
    'C:\Program Files (x86)\Android',
    (Join-Path $env:LOCALAPPDATA 'Android\Sdk'),
    (Join-Path $env:USERPROFILE '.android'),
    (Join-Path $env:USERPROFILE '.gradle'),
    (Join-Path $env:USERPROFILE '.jdks'),
    'C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools',
    'C:\Program Files (x86)\Windows Kits\10'
)
foreach ($d in $dirs) {
    $state = if (Test-Path -LiteralPath $d) { 'EXISTS ' } else { 'MISSING' }
    Write-Output ("    {0} {1}" -f $state, (Format-SafePath $d))
}

$ndp = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction SilentlyContinue
if ($ndp) {
    Write-Output "  .NET Framework v4 Full : Version=$($ndp.Version) Release=$($ndp.Release)"
}
$hasDotnetReg = (Test-Path 'HKLM:\SOFTWARE\dotnet') -or (Test-Path 'HKLM:\SOFTWARE\WOW6432Node\dotnet')
Write-Output "  .NET SDK/Runtime Reg   : $hasDotnetReg"

$roslynCsc = 'C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\MSBuild\Current\Bin\Roslyn\csc.exe'
if (Test-Path -LiteralPath $roslynCsc) {
    $cscVer = (& $roslynCsc /version 2>&1 | Select-Object -First 1)
    Write-Output "  VS BuildTools Roslyn   : $cscVer"
}

# ------------------------------------------------------------------
# 4. Sleep States (powercfg /a)
# ------------------------------------------------------------------
Write-Output ''
Write-Output '[4] Sleep States (powercfg.exe /a)'
$powerCfgOut = & powercfg.exe /a 2>&1
$powerCfgExit = $LASTEXITCODE
foreach ($line in $powerCfgOut) {
    Write-Output "  $line"
}
Write-Output "  (powercfg exit code: $powerCfgExit)"

# ------------------------------------------------------------------
# 5. Active Network Adapters & Network Categories (No Peer Scanning)
# ------------------------------------------------------------------
Write-Output ''
Write-Output '[5] Active Network Adapters & Categories (no peer scanning)'
$adapters = [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() |
    Where-Object { $_.OperationalStatus -eq 'Up' }
foreach ($a in $adapters) {
    $ipProps = $a.GetIPProperties()
    $addrs = ($ipProps.UnicastAddresses | ForEach-Object { "$($_.Address)/$($_.PrefixLength)" }) -join ', '
    $speedMbps = if ($a.Speed -gt 0) { [math]::Round($a.Speed / 1e6, 1) } else { 0 }
    Write-Output ("  Adapter={0} | Type={1} | Speed={2} Mbps | Addresses={3}" -f $a.Name, $a.NetworkInterfaceType, $speedMbps, $addrs)
}

Write-Output '  Network profiles / categories:'
$gotProfiles = $false
try {
    $profiles = Get-NetConnectionProfile -ErrorAction Stop
    foreach ($p in $profiles) {
        $gotProfiles = $true
        Write-Output ("    Interface={0} | Profile={1} | Category={2} | IPv4={3} | IPv6={4}" -f $p.InterfaceAlias, (Format-SafeName $p.Name), $p.NetworkCategory, $p.IPv4Connectivity, $p.IPv6Connectivity)
    }
} catch {
    # Fallback to Network List Manager COM object when NetTCPIP CIM provider is unavailable.
    try {
        $nlmType = [Type]::GetTypeFromCLSID([Guid]'{DCB00C01-570F-4A9B-8D69-199FDBA5723B}')
        $nlm = [Activator]::CreateInstance($nlmType)
        foreach ($net in $nlm.GetNetworks(1)) {
            $gotProfiles = $true
            $cat = switch ($net.GetCategory()) {
                0 { 'Public' }
                1 { 'Private' }
                2 { 'DomainAuthenticated' }
                default { "Unknown($($net.GetCategory()))" }
            }
            Write-Output ("    Profile={0} | Category={1} | Connected={2} | Internet={3} (source: NLM COM)" -f (Format-SafeName $net.GetName()), $cat, $net.IsConnected, $net.IsConnectedToInternet)
        }
    } catch {
        Write-Output "    Unable to query network category: $($_.Exception.Message)"
    }
}
if (-not $gotProfiles) {
    Write-Output '    No connected network profiles reported.'
}

# ------------------------------------------------------------------
# 6. Single TCP Bind Probe (Local Bind Only; NOT Reachability)
# ------------------------------------------------------------------
Write-Output ''
Write-Output '[6] Local TCP Bind Probe'
[System.Net.IPAddress]$parsedIp = $null
if (-not [System.Net.IPAddress]::TryParse($BindAddress, [ref]$parsedIp)) {
    throw "Invalid BindAddress '$BindAddress'. Expected a valid IPv4 or IPv6 literal."
}

$localIps = @([System.Net.IPAddress]::Loopback, [System.Net.IPAddress]::IPv6Loopback)
foreach ($a in $adapters) {
    foreach ($ua in $a.GetIPProperties().UnicastAddresses) {
        $localIps += $ua.Address
    }
}
$isLocalIp = $false
foreach ($lip in $localIps) {
    if ($lip.Equals($parsedIp)) {
        $isLocalIp = $true
        break
    }
}
if (-not $isLocalIp) {
    throw "BindAddress '$BindAddress' is not assigned to an active local interface or loopback."
}

$rulesBefore = Get-FirewallProbeRules
if ($rulesBefore.Available) {
    Write-Output "  Firewall rules matching Relay/SilentBridge/Bridge.Probe/win-probe BEFORE: $($rulesBefore.Count)"
} else {
    Write-Output "  Firewall rule check BEFORE: UNAVAILABLE ($($rulesBefore.Note))"
}

$listener = $null
$boundEndpoint = $null
$boundPort = -1
$openCheck = $null
$afterCheck = $null
$rebindWhileOpenBlocked = $null
$rebindAfterCloseOk = $null
$closeOk = $false

try {
    $listener = New-Object System.Net.Sockets.TcpListener($parsedIp, $Port)
    $listener.ExclusiveAddressUse = $true
    $listener.Start(1)
    $boundEndpoint = [System.Net.IPEndPoint]$listener.LocalEndpoint
    $boundPort = $boundEndpoint.Port

    $openCheck = Test-TcpListenerPresent -Address $parsedIp -Port $boundPort
    if (-not $openCheck.Checked) {
        # Verify the socket is actually held by attempting a second exclusive bind to the same port.
        $probeDup = $null
        try {
            $probeDup = New-Object System.Net.Sockets.TcpListener($parsedIp, $boundPort)
            $probeDup.ExclusiveAddressUse = $true
            $probeDup.Start(1)
            $rebindWhileOpenBlocked = $false
        } catch [System.Net.Sockets.SocketException] {
            $rebindWhileOpenBlocked = $true
        } finally {
            if ($null -ne $probeDup) { $probeDup.Stop() }
        }
    }

    Write-Output "  Bind result        : SUCCESS"
    Write-Output "  Bound endpoint     : $boundEndpoint (actual port=$boundPort)"
    if ($openCheck.Checked) {
        Write-Output "  Listed while open  : $($openCheck.Present) (source: $($openCheck.Source))"
    } else {
        Write-Output "  Listed while open  : UNAVAILABLE ($($openCheck.Source)); exclusive rebind blocked=$rebindWhileOpenBlocked"
    }
} finally {
    if ($null -ne $listener) {
        $listener.Stop()
        $closeOk = $true
    }
}

$afterCheck = Test-TcpListenerPresent -Address $parsedIp -Port $boundPort
if (-not $afterCheck.Checked) {
    # Verify port is genuinely released by binding and immediately closing the same endpoint once.
    $probeAfter = $null
    try {
        $probeAfter = New-Object System.Net.Sockets.TcpListener($parsedIp, $boundPort)
        $probeAfter.ExclusiveAddressUse = $true
        $probeAfter.Start(1)
        $rebindAfterCloseOk = $true
    } catch {
        $rebindAfterCloseOk = $false
    } finally {
        if ($null -ne $probeAfter) { $probeAfter.Stop() }
    }
}

$rulesAfter = Get-FirewallProbeRules
Write-Output "  Close result       : $(if ($closeOk) { 'CLOSED' } else { 'NOT_STARTED' })"
if ($afterCheck.Checked) {
    Write-Output "  Listed after close : $($afterCheck.Present) (source: $($afterCheck.Source))"
} else {
    Write-Output "  Listed after close : UNAVAILABLE ($($afterCheck.Source)); port immediately reusable & re-closed=$rebindAfterCloseOk"
}
if ($rulesAfter.Available) {
    Write-Output "  Firewall rules matching Relay/SilentBridge/Bridge.Probe/win-probe AFTER : $($rulesAfter.Count)"
} else {
    Write-Output "  Firewall rule check AFTER : UNAVAILABLE ($($rulesAfter.Note))"
}
Write-Output '  NOTE: Local TCP bind confirms OS socket availability only; it does NOT prove LAN reachability.'

$exitCode = 0
$socketLingering = ($afterCheck.Checked -and $afterCheck.Present) -or ($null -ne $rebindAfterCloseOk -and -not $rebindAfterCloseOk)
$rulesChanged = $rulesBefore.Available -and $rulesAfter.Available -and ($rulesAfter.Count -ne $rulesBefore.Count)
if (-not $closeOk -or $socketLingering) {
    Write-Output '  PROBE STATUS       : FAIL (listener did not close cleanly or socket remained bound)'
    $exitCode = 2
} elseif ($rulesChanged) {
    Write-Output '  PROBE STATUS       : FAIL (firewall rule count changed unexpectedly)'
    $exitCode = 3
} elseif (-not $rulesAfter.Available -or -not $afterCheck.Checked) {
    Write-Output '  PROBE STATUS       : PASS_WITH_LIMITS (read-only inventory + bind/close verified; some OS tables restricted in this session)'
} else {
    Write-Output '  PROBE STATUS       : PASS (read-only inventory complete; zero lingering sockets or rules)'
}

exit $exitCode
