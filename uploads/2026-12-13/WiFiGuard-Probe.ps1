#Requires -Version 5.1
<#
  WiFiGuard Probe 1.0  —  فحص شبكة الواي فاي من ويندوز (قراءة فقط)

  الأداة دي بتفحص الشبكة اللي الجهاز متوصل بيها فعليًا وتطلع دليل،
  مش بتغيّر أي إعداد في الراوتر ومش بتعمل أي هجوم.

  الاستخدام:
      .\WiFiGuard-Probe.ps1
      .\WiFiGuard-Probe.ps1 -NoCredTest          # من غير تجربة كلمات السر الافتراضية
      .\WiFiGuard-Probe.ps1 -SkipConfirm         # من غير سؤال التأكيد
      .\WiFiGuard-Probe.ps1 -SelfTest            # اختبار داخلي للأداة نفسها

  للاستخدام على شبكة تملكها أو مأذون لك فيها فقط.
#>

[CmdletBinding()]
param(
    [switch]$SkipConfirm,
    [switch]$NoCredTest,
    [switch]$SelfTest,
    [string]$OutDir = '',
    [int]$PortTimeoutMs = 900,
    [int]$SsdpWaitMs = 5000,
    [int]$HttpTimeoutSec = 8
)

$ErrorActionPreference = 'Continue'
$ProgressPreference    = 'SilentlyContinue'

$script:ToolName    = 'WiFiGuard Probe'
$script:ToolVersion = '1.0'
$script:StartedAt   = Get-Date
$script:Findings    = New-Object System.Collections.ArrayList
$script:Ports       = New-Object System.Collections.ArrayList
$script:SsdpDevices = New-Object System.Collections.ArrayList
$script:HttpProbes  = New-Object System.Collections.ArrayList
$script:CredTries   = New-Object System.Collections.ArrayList
$script:Notes       = New-Object System.Collections.ArrayList
$script:Net         = $null
$script:Wifi        = $null
$script:Drivers     = $null
$script:Router      = $null
$script:Dns         = $null
$script:Consent     = 'لم يتم السؤال (SkipConfirm)'

# ============================================================
#  ترميز الشاشة (عشان العربي يظهر صح)
# ============================================================
try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false) } catch { }
try {
    [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.SecurityProtocolType]'Tls12,Tls11,Tls'
} catch { }
# صفحات الراوتر بشهادة موقعة لنفسها: نتجاهل تحذير الشهادة جوه العملية دي بس
try { [System.Net.ServicePointManager]::ServerCertificateValidationCallback = { $true } } catch { }

# ============================================================
#  أدوات الطباعة
# ============================================================
function Write-Head([string]$Text) {
    Write-Host ''
    Write-Host ('─' * 64) -ForegroundColor DarkGray
    Write-Host ('  ' + $Text) -ForegroundColor Cyan
    Write-Host ('─' * 64) -ForegroundColor DarkGray
}
function Write-Step([string]$Text) { Write-Host ('  · ' + $Text) -ForegroundColor Gray }
function Write-Ok([string]$Text)   { Write-Host ('  [سليم]  ' + $Text) -ForegroundColor Green }
function Write-Info2([string]$Text){ Write-Host ('  [معلومة] ' + $Text) -ForegroundColor Gray }
function Write-Warn2([string]$Text){ Write-Host ('  [تحذير] ' + $Text) -ForegroundColor Yellow }
function Write-Bad([string]$Text)  { Write-Host ('  [خطر]  ' + $Text) -ForegroundColor Red }
function Write-Fail([string]$Text) { Write-Host ('  [فشل]  ' + $Text) -ForegroundColor DarkYellow }

$script:SevRank = @{ 'Critical' = 4; 'High' = 3; 'Medium' = 2; 'Low' = 1; 'Info' = 0; 'Pass' = -1 }
$script:SevAr   = @{ 'Critical' = 'خطير جدًا'; 'High' = 'خطير'; 'Medium' = 'متوسط'; 'Low' = 'منخفض'; 'Info' = 'معلومة'; 'Pass' = 'سليم' }
$script:SevColor= @{ 'Critical' = 'Red'; 'High' = 'Red'; 'Medium' = 'Yellow'; 'Low' = 'DarkYellow'; 'Info' = 'Gray'; 'Pass' = 'Green' }

function Add-Finding {
    param(
        [string]$Id,
        [string]$Title,
        [string]$Category,
        [string]$Severity,
        [string]$Status,
        [string]$Evidence,
        [string]$Why,
        [string]$Fix
    )
    if (-not $script:SevRank.ContainsKey($Severity)) { $Severity = 'Info' }
    $f = [pscustomobject]@{
        Id = $Id; Title = $Title; Category = $Category
        Severity = $Severity; SeverityAr = $script:SevAr[$Severity]
        Status = $Status; Evidence = $Evidence; Why = $Why; Fix = $Fix
    }
    [void]$script:Findings.Add($f)
    $color = $script:SevColor[$Severity]
    $tag = '[' + $script:SevAr[$Severity] + ']'
    Write-Host ('  ' + $tag.PadRight(12) + $Title) -ForegroundColor $color
    if ($Evidence) { Write-Host ('            الدليل: ' + $Evidence) -ForegroundColor DarkGray }
}

function Add-Note([string]$Text) { [void]$script:Notes.Add($Text); Write-Info2 $Text }

# ============================================================
#  أدوات نص و HTML
# ============================================================
function Clean-Text([string]$s) {
    if (-not $s) { return '' }
    $s = [regex]::Replace($s, '(?is)<script.*?</script>', ' ')
    $s = [regex]::Replace($s, '(?is)<style.*?</style>', ' ')
    $s = [regex]::Replace($s, '(?is)<!--.*?-->', ' ')
    $s = [regex]::Replace($s, '(?s)<[^>]+>', ' ')
    try { $s = [System.Net.WebUtility]::HtmlDecode($s) } catch { }
    $s = [regex]::Replace($s, '\s+', ' ').Trim()
    return $s
}

function Get-HtmlTitle([string]$html) {
    if (-not $html) { return '' }
    $m = [regex]::Match($html, '(?is)<title[^>]*>(.*?)</title>')
    if ($m.Success) { return (Clean-Text $m.Groups[1].Value) }
    return ''
}

function Get-Attr([string]$tag, [string]$name) {
    $m = [regex]::Match($tag, '(?is)\b' + [regex]::Escape($name) + '\s*=\s*("([^"]*)"|''([^'']*)''|([^\s>]+))')
    if (-not $m.Success) { return '' }
    if ($m.Groups[2].Success) { return $m.Groups[2].Value }
    if ($m.Groups[3].Success) { return $m.Groups[3].Value }
    return $m.Groups[4].Value
}

function Test-HasPasswordField([string]$html) {
    if (-not $html) { return $false }
    return [regex]::IsMatch($html, '(?is)<input[^>]+type\s*=\s*["'']?password')
}

# ============================================================
#  طلبات HTTP (بدون أي مكتبات خارجية)
# ============================================================
function Invoke-Http {
    param(
        [string]$Url,
        [int]$TimeoutSec = 8,
        [hashtable]$Headers = $null,
        [string]$Method = 'GET',
        [string]$Body = $null,
        [string]$ContentType = 'application/x-www-form-urlencoded',
        [int]$MaxRedirect = 3
    )
    $r = [pscustomobject]@{
        Url = $Url; FinalUrl = $Url; Ok = $false; Status = 0; StatusText = ''
        Server = ''; Title = ''; Body = ''; Length = 0; Error = ''
        Redirected = $false; Location = ''; AuthHeader = ''; SetCookie = $false
        Chain = @()
    }
    $cur = $Url
    for ($hop = 0; $hop -le $MaxRedirect; $hop++) {
        $req = $null; $resp = $null
        try {
            $req = [System.Net.HttpWebRequest]::Create($cur)
            $req.Method = $Method
            $req.Timeout = $TimeoutSec * 1000
            $req.ReadWriteTimeout = $TimeoutSec * 1000
            $req.AllowAutoRedirect = $false
            $req.UserAgent = 'WiFiGuardProbe/' + $script:ToolVersion
            $req.KeepAlive = $false
            try { $req.Proxy = $null } catch { }
            if ($Headers) { foreach ($k in $Headers.Keys) { try { $req.Headers[$k] = [string]$Headers[$k] } catch { } } }
            if ($Body) {
                $bytes = [System.Text.Encoding]::UTF8.GetBytes($Body)
                $req.ContentType = $ContentType
                $req.ContentLength = $bytes.Length
                $st = $req.GetRequestStream()
                $st.Write($bytes, 0, $bytes.Length)
                $st.Close()
            }
            $resp = $req.GetResponse()
        } catch [System.Net.WebException] {
            if ($_.Exception.Response) { $resp = $_.Exception.Response }
            else {
                $r.Error = $_.Exception.Message
                return $r
            }
        } catch {
            $r.Error = $_.Exception.Message
            return $r
        }
        try {
            $code = [int]$resp.StatusCode
            $r.Status = $code
            $r.StatusText = [string]$resp.StatusDescription
            try { $r.Server = [string]$resp.Headers['Server'] } catch { }
            try { $r.Location = [string]$resp.Headers['Location'] } catch { }
            try { if ($resp.Headers['WWW-Authenticate']) { $r.AuthHeader = [string]$resp.Headers['WWW-Authenticate'] } } catch { }
            try { if ($resp.Headers['Set-Cookie']) { $r.SetCookie = $true } } catch { }
            $r.FinalUrl = $cur
            $r.Chain = @($r.Chain) + ($cur + ' -> ' + $code)
            if ($Body -or $Method -eq 'GET') {
                $enc = [System.Text.Encoding]::UTF8
                $cs = ''
                try { $cs = [string]$resp.CharacterSet } catch { }
                if ($cs) { try { $enc = [System.Text.Encoding]::GetEncoding($cs) } catch { } }
                $sr = New-Object System.IO.StreamReader($resp.GetResponseStream(), $enc)
                $txt = $sr.ReadToEnd()
                $sr.Close()
                if ($txt.Length -gt 400000) { $txt = $txt.Substring(0, 400000) }
                $r.Body = $txt
                $r.Length = $txt.Length
                $r.Title = Get-HtmlTitle $txt
            }
            $r.Ok = ($code -ge 200 -and $code -lt 400)
            if ($code -ge 300 -and $code -lt 400 -and $r.Location) {
                $next = $r.Location
                if ($next -notmatch '^https?://') {
                    try { $next = (New-Object System.Uri((New-Object System.Uri($cur)), $next)).AbsoluteUri } catch { $next = '' }
                }
                if ($next) { $r.Redirected = $true; $cur = $next; continue }
            }
            return $r
        } finally {
            try { if ($resp) { $resp.Close() } } catch { }
        }
    }
    return $r
}

# ============================================================
#  اكتشاف الشبكة الحالية
# ============================================================
function Convert-MaskToPrefix([string]$mask) {
    if (-not $mask) { return 0 }
    $bits = 0
    foreach ($oct in $mask.Split('.')) {
        $v = 0
        try { $v = [int]$oct } catch { $v = 0 }
        for ($i = 7; $i -ge 0; $i--) { if (($v -shr $i) -band 1) { $bits++ } }
    }
    return $bits
}

function Test-IsWifiAdapter([string]$desc) {
    if (-not $desc) { return $false }
    return [regex]::IsMatch($desc, '(?i)wi-?fi|wireless|wlan|802\.11|atheros|mediatek|qualcomm')
}

function Get-LocalNetwork {
    $net = [ordered]@{
        Computer = $env:COMPUTERNAME; User = $env:USERNAME; OS = ''
        IPv4 = ''; SubnetMask = ''; Prefix = 0; Gateway = ''; DnsServers = @()
        DhcpEnabled = $null; Adapter = ''; MacAddress = ''; IsWifiAdapter = $false
        PublicIp = ''; PcName = ''
    }
    try { $net.OS = [string](Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop).Caption } catch {
        $net.OS = [System.Environment]::OSVersion.VersionString
    }
    $cfg = $null
    try {
        $all = @(Get-CimInstance -ClassName Win32_NetworkAdapterConfiguration -Filter 'IPEnabled = True' -ErrorAction Stop)
        $withGw = @($all | Where-Object { $_.DefaultIPGateway -and @($_.DefaultIPGateway).Count -gt 0 })
        $wifi = @($withGw | Where-Object { Test-IsWifiAdapter $_.Description })
        if ($wifi.Count -gt 0) { $cfg = $wifi[0] }
        elseif ($withGw.Count -gt 0) { $cfg = $withGw[0] }
        elseif ($all.Count -gt 0) { $cfg = $all[0] }
    } catch { }
    if ($cfg) {
        foreach ($ip in @($cfg.IPAddress)) { if ($ip -match '^\d{1,3}(\.\d{1,3}){3}$') { $net.IPv4 = $ip; break } }
        foreach ($m in @($cfg.IPSubnet)) { if ($m -match '^\d{1,3}(\.\d{1,3}){3}$') { $net.SubnetMask = $m; break } }
        if (@($cfg.DefaultIPGateway).Count -gt 0) { $net.Gateway = [string]@($cfg.DefaultIPGateway)[0] }
        $net.DnsServers = @($cfg.DNSServerSearchOrder | Where-Object { $_ })
        $net.DhcpEnabled = $cfg.DHCPEnabled
        $net.Adapter = [string]$cfg.Description
        $net.MacAddress = ([string]$cfg.MACAddress).ToUpper()
        $net.IsWifiAdapter = Test-IsWifiAdapter $cfg.Description
    }
    if (-not $net.IPv4 -and (Get-Command Get-NetIPConfiguration -ErrorAction SilentlyContinue)) {
        try {
            $ipc = Get-NetIPConfiguration -ErrorAction Stop | Where-Object { $_.IPv4DefaultGateway } | Select-Object -First 1
            if ($ipc) {
                $net.IPv4 = [string]$ipc.IPv4Address.IPAddress
                $net.Gateway = [string]$ipc.IPv4DefaultGateway.NextHop
                $net.Adapter = [string]$ipc.InterfaceDescription
                $net.DnsServers = @($ipc.DNSServer | ForEach-Object { $_.ServerAddresses } | Where-Object { $_ })
            }
        } catch { }
    }
    $net.Prefix = Convert-MaskToPrefix $net.SubnetMask
    return $net
}

function Get-WifiInfo {
    $w = [ordered]@{
        Ssid = ''; Bssid = ''; Auth = ''; Cipher = ''; Signal = ''
        RadioType = ''; Profile = ''; Raw = ''; Connected = $false; Source = ''
    }
    $raw = ''
    try { $raw = (& cmd.exe /c 'chcp 65001>nul & netsh wlan show interfaces' 2>&1 | Out-String) } catch { }
    if (-not $raw) {
        try { $raw = (& netsh wlan show interfaces 2>&1 | Out-String) } catch { }
    }
    $w.Raw = $raw
    foreach ($ln in ($raw -split "`r?`n")) {
        if ($ln -notmatch ':') { continue }
        $i = $ln.IndexOf(':')
        $k = $ln.Substring(0, $i).Trim()
        $v = $ln.Substring($i + 1).Trim()
        if (-not $k -or -not $v) { continue }
        if ($k -match '^(?i)bssid$') { $w.Bssid = $v; continue }
        if ($k -match '^(?i)ssid$') { $w.Ssid = $v; continue }
        if ($v -match '(?i)^(wpa3|wpa2|wpa|wep|open|802\.1x)') { if (-not $w.Auth) { $w.Auth = $v } ; continue }
        if ($v -match '(?i)^(ccmp|tkip|gcmp|wep|none)') { if (-not $w.Cipher) { $w.Cipher = $v }; continue }
        if ($v -match '^(\d{1,3})\s*%$') { $w.Signal = $Matches[1]; continue }
        if ($v -match '^(802\.11[a-zA-Z/ ]{1,12})$') { if (-not $w.RadioType) { $w.RadioType = $v }; continue }
    }
    if (-not $w.Ssid -and (Get-Command Get-NetConnectionProfile -ErrorAction SilentlyContinue)) {
        try {
            $p = Get-NetConnectionProfile -ErrorAction Stop | Where-Object { Test-IsWifiAdapter $_.InterfaceAlias }
            if ($p) {
                $p = @($p)[0]
                $w.Ssid = [string]$p.Name
                $w.Profile = [string]$p.Name
                $w.Connected = $true
                $w.Source = 'Get-NetConnectionProfile'
            }
        } catch { }
    }
    if ($w.Ssid -and -not $w.Source) { $w.Connected = $true; $w.Source = 'netsh wlan show interfaces' }
    return $w
}

function Convert-ArBool([string]$v) {
    if (-not $v) { return 'غير معروف' }
    if ($v -match '(?i)^\s*(yes|نعم|true)\s*$') { return 'Yes' }
    if ($v -match '(?i)^\s*(no|لا|false)\s*$') { return 'No' }
    return $v.Trim()
}

# ============================================================
#  قدرات كارت الواي فاي (مهم لمعرفة إيه المتاح على اللابتوب)
# ============================================================
function Get-WifiDrivers {
    $d = [ordered]@{
        DriverName = ''; Vendor = ''; Version = ''; DriverDate = ''
        RadioTypes = ''; HostedNetwork = ''; FipsMode = ''
        MgmtFrameProtection = ''; MonitorMode = ''; MonitorBasis = ''
        NativeWifi = $false; Raw = ''; Wpa3 = ''
    }
    $raw = ''
    try { $raw = (& cmd.exe /c 'chcp 65001>nul & netsh wlan show drivers' 2>&1 | Out-String) } catch { }
    if (-not $raw) { try { $raw = (& netsh wlan show drivers 2>&1 | Out-String) } catch { } }
    $d.Raw = $raw

    $monitorLine = ''
    foreach ($ln in ($raw -split "`r?`n")) {
        if ($ln -notmatch ':') { continue }
        $i = $ln.IndexOf(':')
        $k = $ln.Substring(0, $i).Trim()
        $v = $ln.Substring($i + 1).Trim()
        if (-not $v) { continue }
        if ($k -match '(?i)^driver$')              { $d.DriverName = $v; continue }
        if ($k -match '(?i)^vendor$')              { $d.Vendor = $v; continue }
        if ($k -match '(?i)^version$')             { $d.Version = $v; continue }
        if ($k -match '(?i)^date$')                { $d.DriverDate = $v; continue }
        if ($k -match '(?i)radio types supported') { $d.RadioTypes = $v; continue }
        if ($k -match '(?i)hosted network supported') { $d.HostedNetwork = Convert-ArBool $v; continue }
        if ($k -match '(?i)fips 140-2')            { $d.FipsMode = Convert-ArBool $v; continue }
        if ($k -match '(?i)management frame protection') { $d.MgmtFrameProtection = Convert-ArBool $v; continue }
        if ($k -match '(?i)^type$' -and $v -match '(?i)native wi-fi') { $d.NativeWifi = $true; continue }
        if ($k -match '(?i)monitor')               { $monitorLine = $k + ': ' + $v; continue }
        if ($v -match '(?i)monitor')               { if (-not $monitorLine) { $monitorLine = $k + ': ' + $v } }
    }
    if ($d.RadioTypes -match '(?i)802\.11ax') { $d.Wpa3 = 'غالبًا مدعوم (Wi-Fi 6 / 802.11ax)' }

    # محاولة إضافية: netsh wlan show wirelesscapabilities (ويندوز 11) وأي خاصية درايفر فيها كلمة Monitor
    $extra = ''
    try { $extra = (& cmd.exe /c 'chcp 65001>nul & netsh wlan show wirelesscapabilities' 2>&1 | Out-String) } catch { }
    if ($extra -and $extra -match '(?i)monitor') {
        $m = [regex]::Match($extra, '(?i)^.*monitor.*$', 'Multiline')
        if ($m.Success -and -not $monitorLine) { $monitorLine = $m.Value.Trim() }
    }
    if (-not $monitorLine -and (Get-Command Get-NetAdapterAdvancedProperty -ErrorAction SilentlyContinue)) {
        try {
            $props = Get-NetAdapterAdvancedProperty -ErrorAction Stop | Where-Object {
                $_.DisplayName -match '(?i)monitor' -or $_.RegistryKeyword -match '(?i)monitor'
            }
            if ($props) { $monitorLine = 'driver advanced property: ' + (@($props)[0].DisplayName) }
        } catch { }
    }
    if ($monitorLine) {
        $d.MonitorMode = 'Yes'
        $d.MonitorBasis = $monitorLine
    } else {
        $d.MonitorMode = 'No'
        $d.MonitorBasis = 'مفيش أي ذكر لـ monitor mode في تقرير الدرايفر ولا في خصائص الكارت — ويندوز بيعرض الكارت بوضع المحطة العادي بس'
    }
    return $d
}

function Get-GatewayMac([string]$Gw) {
    $mac = ''
    if (-not $Gw) { return '' }
    try {
        if (Get-Command Get-NetNeighbor -ErrorAction SilentlyContinue) {
            $n = Get-NetNeighbor -IPAddress $Gw -ErrorAction Stop | Select-Object -First 1
            if ($n -and ([string]$n.LinkLayerAddress) -match '(?i)([0-9a-f]{2}-){5}[0-9a-f]{2}') { $mac = [string]$n.LinkLayerAddress }
        }
    } catch { }
    if (-not $mac) {
        try {
            $arp = (& arp.exe -a $Gw 2>&1 | Out-String)
            $m = [regex]::Match($arp, '(?i)([0-9a-f]{2}-){5}[0-9a-f]{2}')
            if ($m.Success) { $mac = $m.Value }
        } catch { }
    }
    return $mac.ToUpper()
}

# ============================================================
#  فحص المنافذ
# ============================================================
function Test-TcpPort([string]$Ip, [int]$Port, [int]$TimeoutMs = 900) {
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $addr = [System.Net.IPAddress]::Parse($Ip)
        $iar = $client.BeginConnect($addr, $Port, $null, $null)
        $ok = $iar.AsyncWaitHandle.WaitOne($TimeoutMs, $false)
        if (-not $ok) { return 'filtered' }
        $client.EndConnect($iar)
        return 'open'
    } catch {
        return 'closed'
    } finally {
        try { $client.Close() } catch { }
    }
}

function Invoke-PortScan([string]$Ip, [int]$TimeoutMs) {
    $list = @(21, 22, 23, 53, 80, 443, 7547, 8080, 8443)
    $names = @{
        21 = 'FTP'; 22 = 'SSH'; 23 = 'Telnet'; 53 = 'DNS'; 80 = 'HTTP'
        443 = 'HTTPS'; 7547 = 'TR-069 (CWMP)'; 8080 = 'HTTP-alt'; 8443 = 'HTTPS-alt'
    }
    foreach ($p in $list) {
        $st = Test-TcpPort -Ip $Ip -Port $p -TimeoutMs $TimeoutMs
        $o = [pscustomobject]@{ Port = $p; Service = $names[$p]; State = $st }
        [void]$script:Ports.Add($o)
        if ($st -eq 'open') { Write-Host ('    ' + $p.ToString().PadRight(6) + $names[$p].PadRight(16) + 'مفتوح') -ForegroundColor Yellow }
        else { Write-Host ('    ' + $p.ToString().PadRight(6) + $names[$p].PadRight(16) + 'مقفول') -ForegroundColor DarkGray }
    }
}

# ============================================================
#  SSDP / UPnP
# ============================================================
function Get-SsdpDevices([int]$WaitMs) {
    $msg = "M-SEARCH * HTTP/1.1`r`nHOST: 239.255.255.250:1900`r`nMAN: `"ssdp:discover`"`r`nMX: 2`r`nST: ssdp:all`r`nUSER-AGENT: WiFiGuardProbe/1.0 UPnP/1.1`r`n`r`n"
    $bytes = [System.Text.Encoding]::ASCII.GetBytes($msg)
    $udp = $null
    try {
        $udp = New-Object System.Net.Sockets.UdpClient(0)
        $udp.Client.ReceiveTimeout = 1200
        $udp.EnableBroadcast = $true
        $ep = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Parse('239.255.255.250'), 1900)
        for ($k = 0; $k -lt 2; $k++) { [void]$udp.Send($bytes, $bytes.Length, $ep); Start-Sleep -Milliseconds 250 }
        $seen = @{}
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        while ($sw.ElapsedMilliseconds -lt $WaitMs) {
            $remote = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
            try {
                $data = $udp.Receive([ref]$remote)
            } catch {
                Start-Sleep -Milliseconds 120
                continue
            }
            $text = [System.Text.Encoding]::ASCII.GetString($data)
            $h = @{}
            foreach ($ln in ($text -split "`r?`n")) {
                $m = [regex]::Match($ln, '^([A-Za-z\-]+):\s*(.+)$')
                if ($m.Success) { $h[$m.Groups[1].Value.ToUpper()] = $m.Groups[2].Value.Trim() }
            }
            $loc = ''
            if ($h.ContainsKey('LOCATION')) { $loc = $h['LOCATION'] }
            $key = [string]$remote.Address + '|' + $loc
            if ($seen.ContainsKey($key)) { continue }
            $seen[$key] = 1
            [void]$script:SsdpDevices.Add([pscustomobject]@{
                Ip = [string]$remote.Address; Location = $loc
                Server = $(if ($h.ContainsKey('SERVER')) { $h['SERVER'] } else { '' })
                St = $(if ($h.ContainsKey('ST')) { $h['ST'] } else { '' })
                Usn = $(if ($h.ContainsKey('USN')) { $h['USN'] } else { '' })
                FriendlyName = ''; Manufacturer = ''; Model = ''; IsIgd = $false
            })
        }
    } catch {
        Write-Fail ('SSDP: ' + $_.Exception.Message)
    } finally {
        try { if ($udp) { $udp.Close() } } catch { }
    }
    # قراءة ملف الوصف لكل جهاز
    foreach ($dev in $script:SsdpDevices) {
        if (-not $dev.Location) { continue }
        $r = Invoke-Http -Url $dev.Location -TimeoutSec 6
        if (-not $r.Ok -or -not $r.Body) { continue }
        try {
            $xml = [xml]$r.Body
            $root = $xml.root
            if ($root.device) {
                $dev.FriendlyName = [string]$root.device.friendlyName
                $dev.Manufacturer = [string]$root.device.manufacturer
                $dev.Model        = [string]$root.device.modelName
                $svc = @()
                if ($root.device.serviceList -and $root.device.serviceList.service) {
                    $svc = @($root.device.serviceList.service | ForEach-Object { [string]$_.serviceType })
                }
                if ($svc -match 'WANIPConnection|WANPPPConnection') { $dev.IsIgd = $true }
            }
        } catch { }
    }
}

# ============================================================
#  استخراج فورم الدخول
# ============================================================
function Get-LoginForm([string]$Html, [string]$BaseUrl) {
    $out = [ordered]@{ Found = $false; Action = ''; Method = 'post'; UserField = ''; PassField = ''; Fields = @{}; JsOnly = $false }
    if (-not $Html) { return $out }
    $forms = [regex]::Matches($Html, '(?is)<form\b([^>]*)>(.*?)</form>')
    $chosen = $null
    foreach ($f in $forms) {
        if ([regex]::IsMatch($f.Groups[2].Value, '(?is)type\s*=\s*["'']?password')) { $chosen = $f; break }
    }
    if (-not $chosen) {
        if (Test-HasPasswordField $Html) { $out.JsOnly = $true }
        return $out
    }
    $tag = '<form' + $chosen.Groups[1].Value + '>'
    $action = Get-Attr $tag 'action'
    $method = Get-Attr $tag 'method'
    if ($method) { $out.Method = $method.ToLower() }
    if (-not $action) { $out.Action = $BaseUrl }
    elseif ($action -match '^(?i)https?://') { $out.Action = $action }
    else {
        try { $out.Action = (New-Object System.Uri((New-Object System.Uri($BaseUrl)), $action)).AbsoluteUri } catch { $out.Action = $BaseUrl }
    }
    $inputs = [regex]::Matches($chosen.Groups[2].Value, '(?is)<input\b[^>]*>')
    foreach ($inp in $inputs) {
        $t = $inp.Value
        $name = Get-Attr $t 'name'
        if (-not $name) { continue }
        $type = (Get-Attr $t 'type').ToLower()
        $val = Get-Attr $t 'value'
        if ($type -eq 'password') { $out.PassField = $name; continue }
        if ($type -eq 'submit' -or $type -eq 'button' -or $type -eq 'image' -or $type -eq 'reset') { continue }
        if ($type -eq 'checkbox' -or $type -eq 'radio') { continue }
        if ($type -eq 'text' -or $type -eq 'email' -or $type -eq 'tel' -or $type -eq 'number') {
            if (-not $out.UserField) { $out.UserField = $name }
            if ($name -match '(?i)user|login|account|admin|usr|email|name') { $out.UserField = $name }
            continue
        }
        $out.Fields[$name] = $val
    }
    $out.Found = [bool]($out.PassField)
    return $out
}

# ============================================================
#  DNS و captive portal
# ============================================================
function Resolve-A([string]$Name, [string]$Server) {
    $label = 'نظام'
    if ($Server) { $label = $Server }
    $res = [pscustomobject]@{ Name = $Name; Via = $label; Ok = $false; Ips = @(); Error = '' }
    if (-not (Get-Command Resolve-DnsName -ErrorAction SilentlyContinue)) {
        $res.Error = 'Resolve-DnsName مش موجود على النظام ده'
        return $res
    }
    $quick = $false
    try { $quick = (Get-Command Resolve-DnsName).Parameters.ContainsKey('QuickTimeout') } catch { }
    try {
        if ($Server -and $quick) { $r = Resolve-DnsName -Name $Name -Type A -Server $Server -DnsOnly -QuickTimeout -ErrorAction Stop }
        elseif ($Server) { $r = Resolve-DnsName -Name $Name -Type A -Server $Server -DnsOnly -ErrorAction Stop }
        elseif ($quick) { $r = Resolve-DnsName -Name $Name -Type A -QuickTimeout -ErrorAction Stop }
        else { $r = Resolve-DnsName -Name $Name -Type A -ErrorAction Stop }
        $ips = @()
        foreach ($x in @($r)) { if ($x.IPAddress) { $ips += [string]$x.IPAddress } }
        $res.Ips = $ips
        $res.Ok = $true
    } catch {
        $res.Error = $_.Exception.Message
    }
    return $res
}

function Invoke-DnsChecks {
    $d = [ordered]@{
        Servers = @(); CanarySystem = $null; CanaryPublic = $null
        NxSystem = $null; NxPublic = $null; CompareOk = $false
        CaptiveStatus = 0; CaptiveOk = $false; CaptiveDetail = ''
    }
    if ($script:Net) { $d.Servers = @($script:Net.DnsServers) }
    Write-Step ('سيرفرات DNS المستخدمة: ' + (($d.Servers -join ', ')))
    if (-not $d.Servers -or $d.Servers.Count -eq 0) { Write-Info2 'مش قادر أقرأ سيرفرات DNS من النظام' }

    # كاناري ثابت: one.one.one.one لازم يرجّع 1.1.1.1 و 1.0.0.1
    $d.CanarySystem = Resolve-A -Name 'one.one.one.one'
    $d.CanaryPublic = Resolve-A -Name 'one.one.one.one' -Server '1.1.1.1'
    Write-Step ('one.one.one.one عبر النظام: ' + $(if ($d.CanarySystem.Ok) { ($d.CanarySystem.Ips -join ', ') } else { 'فشل: ' + $d.CanarySystem.Error }))
    Write-Step ('one.one.one.one عبر 1.1.1.1: ' + $(if ($d.CanaryPublic.Ok) { ($d.CanaryPublic.Ips -join ', ') } else { 'فشل: ' + $d.CanaryPublic.Error }))

    $rand = 'wxg' + (Get-Random -Minimum 100000 -Maximum 999999)
    $nxName = $rand + '.example.com'
    $d.NxSystem = Resolve-A -Name $nxName
    $d.NxPublic = Resolve-A -Name $nxName -Server '1.1.1.1'
    Write-Step ('دومين مش موجود (' + $nxName + ') عبر النظام: ' + $(if ($d.NxSystem.Ok) { ($d.NxSystem.Ips -join ', ') } else { 'مش موجود (صح)' }))

    $d.CompareOk = ($d.CanarySystem.Ok -and $d.CanaryPublic.Ok)

    if ($d.CompareOk) {
        $expected = @('1.1.1.1', '1.0.0.1')
        $bad = @($d.CanarySystem.Ips | Where-Object { $expected -notcontains $_ })
        if ($bad.Count -gt 0) {
            Add-Finding -Id 'DNS-01' -Category 'DNS' -Severity 'High' -Status 'مؤكد' `
                -Title 'سيرفر DNS بيرجّع عنوان غلط لدومين معروف (احتمال تلاعب)' `
                -Evidence ('one.one.one.one عبر DNS النظام رجّع: ' + ($d.CanarySystem.Ips -join ', ') + ' — والمفروض 1.1.1.1 أو 1.0.0.1') `
                -Why 'ده معناه إن فيه حد في النص بيعدّل نتيجة الاستعلام. النتيجة: ممكن يوجّهك لموقع مزيّف أو صفحة إعلانات.' `
                -Fix 'غيّر سيرفرات DNS على الراوتر أو الجهاز لـ 1.1.1.1 و 1.0.0.1، وشوف الراوتر فيه إعداد DNS متلاعب فيه.'
        } else {
            Add-Finding -Id 'DNS-02' -Category 'DNS' -Severity 'Pass' -Status 'سليم' `
                -Title 'نتيجة DNS مطابقة للسيرفر العام' -Evidence ('one.one.one.one رجّع ' + ($d.CanarySystem.Ips -join ', ')) `
                -Why 'مفيش دليل على تعديل نتيجة الاستعلام في اللحظة دي.' -Fix ''
        }
    } else {
        Add-Note 'مقارنة DNS مع 1.1.1.1 مش متاحة (السيرفر مش مردّ أو الشبكة بتمنع الاستعلام الخارجي) — الاختبار ده غير حاسم.'
    }

    if ($d.NxSystem.Ok -and $d.NxSystem.Ips.Count -gt 0) {
        Add-Finding -Id 'DNS-03' -Category 'DNS' -Severity 'Medium' -Status 'مؤكد' `
            -Title 'دومين غير موجود بيرجّع عنوان IP (اعتراض NXDOMAIN)' `
            -Evidence ('الاسم ' + $nxName + ' رجّع ' + ($d.NxSystem.Ips -join ', ') + ' — المفروض مفيش نتيجة') `
            -Why 'ده أسلوب شائع عند بعض مزوّدي الخدمة: أي دومين غلط يتحوّل لصفحة إعلانات. مش اختراق بحد ذاته، بس معناه إن استعلاماتك مش نظيفة.' `
            -Fix 'استخدم DNS موثوق (1.1.1.1 أو 8.8.8.8) على الراوتر أو الجهاز، وفعّل DNS-over-HTTPS لو متاح.'
    }

    # captive portal
    $cp = Invoke-Http -Url 'http://connectivitycheck.gstatic.com/generate_204' -TimeoutSec 6
    $d.CaptiveStatus = $cp.Status
    $cpDetail = ''
    if ($cp.Error) { $cpDetail = 'فشل الاتصال: ' + $cp.Error }
    elseif ($cp.Status -eq 204) { $cpDetail = '204 زي المتوقع — مفيش اعتراض' ; $d.CaptiveOk = $true }
    elseif ($cp.Redirected -or $cp.Status -ne 204) { $cpDetail = 'الرد ' + $cp.Status + ' وبوّجّه لـ ' + $cp.FinalUrl + ' — فيه اعتراض على الترافيك' }
    $d.CaptiveDetail = $cpDetail
    Write-Step ('اختبار captive portal: ' + $cpDetail)
    if (-not $cp.Error -and $cp.Status -ne 204) {
        Add-Finding -Id 'NET-01' -Category 'شبكة' -Severity 'Medium' -Status 'مؤكد' `
            -Title 'الترافيك بيتعترض (captive portal أو إعادة توجيه)' `
            -Evidence $cpDetail `
            -Why 'طلب بسيط لموقع معروف اتردّ عليه بحاجة تانية، يعني فيه جهاز في النص بيعدّل الردود.' `
            -Fix 'لو إنت في فندق أو مقهى ده طبيعي. لو ده راوتر البيت: شوف إعدادات الـDNS و captive portal في الراوتر.'
    }
    return $d
}

# ============================================================
#  لوحة إدارة الراوتر
# ============================================================
function Get-VendorHint([string]$Text) {
    $map = [ordered]@{
        'TP-?LINK' = 'TP-Link'; 'HUAWEI|EchoLife|HG\d{3,4}' = 'Huawei'; 'ZTE|ZXHN' = 'ZTE'
        'D-Link|DIR-\d' = 'D-Link'; 'Technicolor|Thomson' = 'Technicolor'; 'Sagemcom' = 'Sagemcom'
        'Nokia|Alcatel' = 'Nokia'; 'NETGEAR|R[0-9]{4}' = 'Netgear'; 'ASUS' = 'Asus'
        'MikroTik|RouterOS' = 'MikroTik'; 'Ubiquiti|UniFi' = 'Ubiquiti'; 'Tenda' = 'Tenda'
        'Totolink' = 'Totolink'; 'MERCURY|Mercury' = 'Mercury'; 'Ruijie|Reyee' = 'Ruijie'
        'Arris|Touchstone' = 'Arris'; 'Hitron' = 'Hitron'; 'Zyxel|ZyXEL' = 'Zyxel'
        'TP-Link Deco' = 'TP-Link'; 'Vodafone' = 'Vodafone Station'; 'WE |TE Data|tedata' = 'WE / TE Data'
        'OpenWrt|LuCI' = 'OpenWrt'; 'DD-WRT' = 'DD-WRT'; 'pfSense' = 'pfSense'
    }
    foreach ($k in $map.Keys) { if ($Text -match "(?i)$k") { return $map[$k] } }
    return ''
}

function Invoke-RouterChecks([string]$Gw, [string]$GatewayMac) {
    $res = [ordered]@{
        Gateway = $Gw; Mac = $GatewayMac; Candidates = @(); PrimaryUrl = ''
        LoginPage = $false; Captive = $false; HttpsAvailable = $false; HttpAvailable = $false
        Server = ''; Title = ''; VendorHint = ''; FormMode = ''
    }
    if (-not $Gw) { Add-Note 'مفيش Gateway — مش هقدر أفحص لوحة الراوتر.'; return $res }
    $urls = @(('http://' + $Gw), ('https://' + $Gw), ('http://' + $Gw + ':8080'), ('https://' + $Gw + ':8443'))
    foreach ($u in $urls) {
        $r = Invoke-Http -Url $u -TimeoutSec $HttpTimeoutSec
        $item = [pscustomobject]@{
            Url = $u; Status = $r.Status; Ok = $r.Ok; Title = $r.Title; Server = $r.Server
            Login = (Test-HasPasswordField $r.Body); Length = $r.Length
            Error = $r.Error; FinalUrl = $r.FinalUrl; Redirected = $r.Redirected
        }
        [void]$script:HttpProbes.Add($item)
        $res.Candidates = @($res.Candidates) + $item
        if ($r.Error) { Write-Step ($u + '  ->  ' + $r.Error) }
        else { Write-Step ($u + '  ->  ' + $r.Status + '  ' + $r.Title) }
    }
    foreach ($c in $res.Candidates) {
        if ($c.Ok -and $c.Url -like 'https://*') { $res.HttpsAvailable = $true }
        if ($c.Ok -and $c.Url -like 'http://*')  { $res.HttpAvailable = $true }
    }
    $login = @($res.Candidates | Where-Object { $_.Ok -and $_.Login })
    if ($login.Count -gt 0) {
        $res.LoginPage = $true
        $res.PrimaryUrl = $login[0].Url
        $res.Server = $login[0].Server
        $res.Title = $login[0].Title
    } else {
        $any = @($res.Candidates | Where-Object { $_.Ok -and $_.Length -gt 0 })
        if ($any.Count -gt 0) { $res.PrimaryUrl = $any[0].Url; $res.Server = $any[0].Server; $res.Title = $any[0].Title }
    }
    $probeText = ''
    foreach ($c in $res.Candidates) { $probeText = $probeText + ' ' + $c.Title + ' ' + $c.Server }
    if ($res.PrimaryUrl) {
        $p = Invoke-Http -Url $res.PrimaryUrl -TimeoutSec $HttpTimeoutSec
        $probeText = $probeText + ' ' + (Clean-Text $p.Body).Substring(0, [Math]::Min(4000, (Clean-Text $p.Body).Length))
    }
    $res.VendorHint = Get-VendorHint $probeText

    if ($res.LoginPage) {
        $form = Get-LoginForm -Html $p.Body -BaseUrl $res.PrimaryUrl
        if ($form.JsOnly) { $res.FormMode = 'javascript' } elseif ($form.Found) { $res.FormMode = 'form' } else { $res.FormMode = 'unknown' }
        Add-Finding -Id 'RTR-01' -Category 'الراوتر' -Severity 'Info' -Status 'معلومة' `
            -Title 'صفحة إدارة الراوتر ظاهرة على الشبكة' `
            -Evidence ($res.PrimaryUrl + ' — العنوان: ' + $res.Title + $(if ($res.VendorHint) { ' — النوع المحتمل: ' + $res.VendorHint } else { '' })) `
            -Why 'ده طبيعي لأي راوتر، المهم إعدادات الدخول والتحديثات.' `
            -Fix ''
    } else {
        Add-Finding -Id 'RTR-02' -Category 'الراوتر' -Severity 'Info' -Status 'معلومة' `
            -Title 'مش لاقي صفحة إدارة على العنوان الافتراضي' `
            -Evidence ('جربت: ' + (($res.Candidates | ForEach-Object { $_.Url + '=' + $_.Status }) -join '، ')) `
            -Why 'يا إما الراوتر قافل الإدارة من الشبكة المحلية، يا إما العنوان مختلف.' -Fix ''
    }
    if ($res.LoginPage -and $res.HttpAvailable -and -not $res.HttpsAvailable) {
        Add-Finding -Id 'RTR-03' -Category 'الراوتر' -Severity 'Medium' -Status 'مؤكد' `
            -Title 'لوحة الراوتر بتفتح على HTTP بدون تشفير' `
            -Evidence ($res.PrimaryUrl + ' — و https://' + $Gw + ' مش شغال') `
            -Why 'كلمة سر الراوتر بتتبعت من غير تشفير على الشبكة المحلية؛ أي جهاز على نفس الواي فاي يقدر يقراها بأداة تنصّت.' `
            -Fix 'لو الراوتر بيدعم HTTPS استخدمه، وحدّث الفيرموير، وغيّر كلمة سر الإدارة لكلمة قوية.'
    }
    return $res
}

# ============================================================
#  تجربة كلمات السر الافتراضية (محاولة واحدة لكل زوج)
# ============================================================
function Invoke-CredChecks([string]$Url, [string]$Mode, [string]$Html) {
    $out = [ordered]@{ Tried = @(); Success = $null; Stopped = ''; Mode = $Mode }
    if (-not $Url) { return $out }
    $pairs = @(
        @('admin', 'admin'), @('admin', 'password'), @('admin', '1234'),
        @('admin', ''), @('root', 'admin'), @('user', 'user')
    )
    $base = Invoke-Http -Url $Url -TimeoutSec $HttpTimeoutSec
    $form = $null
    if ($Mode -eq 'form') {
        $form = Get-LoginForm -Html $base.Body -BaseUrl $Url
        if (-not $form.Found) {
            $out.Stopped = 'صفحة الدخول مش فورم عادي (JavaScript أو إطار) — التجربة الافتراضية محتاجة إيدك'
            Write-Warn2 $out.Stopped
            return $out
        }
        Write-Step ('فورم الدخول: action=' + $form.Action + ' | حقل المستخدم=' + $form.UserField + ' | حقل كلمة السر=' + $form.PassField)
    }
    $i = 0
    foreach ($p in $pairs) {
        $i++
        $user = $p[0]; $pass = $p[1]
        $shown = $user + ' / ' + $(if ($pass) { $pass } else { '(فاضي)' })
        Write-Step ('محاولة ' + $i + ': ' + $shown)
        $ok = $false; $detail = ''
        if ($Mode -eq 'basic') {
            $b64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($user + ':' + $pass))
            $h = @{ Authorization = ('Basic ' + $b64) }
            $r = Invoke-Http -Url $Url -Headers $h -TimeoutSec $HttpTimeoutSec
            if ($r.Status -eq 200 -and -not (Test-HasPasswordField $r.Body)) { $ok = $true; $detail = 'HTTP 200 بدون صفحة دخول' }
            else { $detail = 'HTTP ' + $r.Status }
        } else {
            $body = @()
            foreach ($k in $form.Fields.Keys) { $body += ([uri]::EscapeDataString($k) + '=' + [uri]::EscapeDataString([string]$form.Fields[$k])) }
            $body += ([uri]::EscapeDataString($form.UserField) + '=' + [uri]::EscapeDataString($user))
            $body += ([uri]::EscapeDataString($form.PassField) + '=' + [uri]::EscapeDataString($pass))
            $r = Invoke-Http -Url $form.Action -Method 'POST' -Body ($body -join '&') -Headers @{ Referer = $Url } -TimeoutSec $HttpTimeoutSec
            $stillLogin = Test-HasPasswordField $r.Body
            $kw = [regex]::IsMatch($r.Body, '(?i)(logout|log\s*out|sign\s*out|dashboard|wireless|wlan|maintenance|reboot|device\s*info|status)')
            $moved = ($r.Status -ge 300 -and $r.Status -lt 400)
            if (-not $stillLogin -and ($kw -or $moved)) { $ok = $true; $detail = 'صفحة الدخول اختفت (HTTP ' + $r.Status + ')' }
            elseif (-not $stillLogin) { $detail = 'الصفحة اتغيرت بس مفيش دليل قاطع (HTTP ' + $r.Status + ')' }
            else { $detail = 'لسه صفحة الدخول (HTTP ' + $r.Status + ')' }
            if ([regex]::IsMatch($r.Body, '(?i)(too many|locked|lockout|blocked|try again later|captcha|recaptcha)')) {
                $out.Stopped = 'الراوتر قال إنه قفل المحاولات — وقفت فورًا عشان ما يتقفلش'
                Write-Warn2 $out.Stopped
                [void]$script:CredTries.Add([pscustomobject]@{ User = $user; Result = 'توقف (قفل محاولات)' })
                break
            }
        }
        [void]$script:CredTries.Add([pscustomobject]@{ User = $user; Result = $(if ($ok) { 'نجح' } else { $detail }) })
        if ($ok) {
            $out.Success = $shown
            Write-Bad ('دخلت بالبيانات الافتراضية: ' + $shown)
            break
        }
        Start-Sleep -Milliseconds 1400
    }
    if ($out.Success) {
        Add-Finding -Id 'RTR-10' -Category 'الراوتر' -Severity 'Critical' -Status 'مؤكد' `
            -Title 'الراوتر بيدخل بكلمة سر افتراضية' `
            -Evidence ('دخلت على ' + $Url + ' بـ ' + $out.Success + ' — ده دليل قاطع مش تخمين') `
            -Why 'أي حد على الواي فاي (أو أي حد يقدر يوصل للشبكة) يقدر ياخد تحكم كامل في الراوتر: يغيّر كلمة سر الواي فاي، يفتح بورتات، ويعترض الترافيك.' `
            -Fix 'ادخل على الراوتر دلوقتي وغيّر كلمة السر لكلمة قوية، وعطّل الدخول من WAN، وحدّث الفيرموير.'
    } elseif ($out.Tried.Count -gt 0 -or $script:CredTries.Count -gt 0) {
        Add-Finding -Id 'RTR-11' -Category 'الراوتر' -Severity 'Pass' -Status 'سليم' `
            -Title 'كلمات السر الافتراضية الشائعة مش شغالة' `
            -Evidence ('جربت ' + $script:CredTries.Count + ' زوج (admin/admin, admin/password, admin/1234, admin/فاضي, root/admin, user/user) وكلهم فشلوا') `
            -Why 'ده معناه إن الراوتر مش على الإعداد الافتراضي، وده أهم حاجة في الحماية.' -Fix ''
    }
    return $out
}

# ============================================================
#  تحويل البيانات المسجّلة إلى نتائج
# ============================================================
function Add-WirelessFindings {
    $w = $script:Wifi
    if (-not $w -or -not $w.Ssid) {
        Add-Note 'مش متوصل بواي فاي (أو بيانات الواي فاي مش متاحة) — الفحص اتعمل على الشبكة السلكية.'
        return
    }
    $ev = 'SSID: ' + $w.Ssid
    if ($w.Auth) { $ev += ' | التشفير: ' + $w.Auth }
    if ($w.Cipher) { $ev += ' | ' + $w.Cipher }
    if ($w.Signal) { $ev += ' | الإشارة: ' + $w.Signal + '%' }
    if ($w.Bssid) { $ev += ' | BSSID: ' + $w.Bssid }

    if ($w.Auth -match '(?i)open|مفتوح') {
        Add-Finding -Id 'WIFI-01' -Category 'الواي فاي' -Severity 'Critical' -Status 'مؤكد' `
            -Title 'الشبكة مفتوحة بدون كلمة سر' -Evidence $ev `
            -Why 'أي حد قريب من البيت يقدر يدخل الشبكة من غير كلمة سر، ويشوف أجهزتك.' `
            -Fix 'شغّل WPA2 أو WPA3 بكلمة سر طويلة على الراوتر فورًا.'
    } elseif ($w.Auth -match '(?i)wep') {
        Add-Finding -Id 'WIFI-02' -Category 'الواي فاي' -Severity 'High' -Status 'مؤكد' `
            -Title 'الشبكة بتستخدم WEP (تشفير مكسور)' -Evidence $ev `
            -Why 'WEP بيتكسر في دقايق بأدوات جاهزة؛ كلمة السر مش بتحمي حاجة.' `
            -Fix 'غيّر التشفير لـ WPA2-Personal (AES/CCMP) أو WPA3 من إعدادات الراوتر.'
    } elseif ($w.Cipher -match '(?i)tkip') {
        Add-Finding -Id 'WIFI-03' -Category 'الواي فاي' -Severity 'Medium' -Status 'مؤكد' `
            -Title 'الشبكة بتستخدم TKIP (قديم وضعيف)' -Evidence $ev `
            -Why 'TKIP فيه ثغرات معروفة وأبطأ، وبيقلل مستوى الحماية.' `
            -Fix 'خلي التشفير AES/CCMP بس (WPA2-Personal أو WPA3).'
    } elseif ($w.Auth -match '(?i)wpa3') {
        Add-Finding -Id 'WIFI-04' -Category 'الواي فاي' -Severity 'Pass' -Status 'سليم' `
            -Title 'الشبكة على WPA3' -Evidence $ev `
            -Why 'أقوى تشفير متاح حاليًا للأجهزة المنزلية.' -Fix ''
    } elseif ($w.Auth -match '(?i)wpa2|wpa') {
        Add-Finding -Id 'WIFI-05' -Category 'الواي فاي' -Severity 'Info' -Status 'معلومة' `
            -Title 'الشبكة على WPA2' -Evidence $ev `
            -Why 'ده المستوى الطبيعي والمقبول. النقطة الوحيدة: WPA2-Personal بيسمح بـ«التقاط الهاند شيك» وتجربة كسر كلمة السر offline لو حد قدر يسجّل عملية دخول جهاز.' `
            -Fix 'كلمة سر طويلة (12+ حرف عشوائي) بتخلي الكسر ده غير عملي. لو الراوتر بيدعم WPA3 شغّله.'
    } else {
        Add-Finding -Id 'WIFI-06' -Category 'الواي فاي' -Severity 'Info' -Status 'غير حاسم' `
            -Title 'مش قادر أحدد نوع تشفير الواي فاي' -Evidence $ev `
            -Why 'netsh ما رجّعش نوع التشفير (يمكن العربية أو نسخة ويندوز مختلفة).' `
            -Fix 'اتأكد من نوع التشفير من صفحة الراوتر.'
    }
}

function Add-PortFindings {
    $open = @($script:Ports | Where-Object { $_.State -eq 'open' })
    $map = @{
        23   = @('High', 'منفذ Telnet مفتوح', 'Telnet بيبعت كلمة السر من غير تشفير، وده أقدم وأخطر باب خلفي في الراوترات.', 'اقفل Telnet من إعدادات الراوتر، واستخدم HTTPS بس.')
        21   = @('High', 'منفذ FTP مفتوح', 'FTP من غير تشفير؛ لو فيه حساب ضعيف ممكن يتقرا أو يتكتب فيه.', 'اقفل خدمة FTP من الراوتر لو مش مستخدمها.')
        7547 = @('High', 'منفذ TR-069 (إدارة من مزوّد الخدمة) مفتوح', 'ده بروتوكول بيسمح لمزوّد الخدمة (أو أي حد بيعرف بياناته) إنه يتحكم في الراوتر عن بعد. لو مفتوح على الشبكة المحلية من غير حماية، ده سطح هجوم معروف.', 'لو مش محتاجه، اقفله من إعدادات الراوتر (CWMP / TR-069) أو غيّر بياناته لكلمة قوية.')
        22   = @('Medium', 'منفذ SSH مفتوح', 'SSH أمن لو متظبط، بس وجوده بيدي محاولات تخمين على كلمة سر الراوتر.', 'اقفله لو مش بتستخدمه.')
        53   = @('Info', 'منفذ DNS مفتوح على الراوتر', 'ده طبيعي: الراوتر بيشتغل DNS للشبكة المحلية. بس لو مفتوح على الإنترنت (open resolver) بيستخدم في هجمات.', 'اتأكد إنه مقفول من ناحية الإنترنت (WAN).')
        80   = @('Info', 'منفذ HTTP مفتوح (لوحة الراوتر)', 'طبيعي للوحة الإدارة، بس من غير تشفير.', 'استخدم HTTPS لو متاح.')
        443  = @('Info', 'منفذ HTTPS مفتوح', 'طبيعي.', '')
        8080 = @('Low', 'منفذ إدارة إضافي 8080 مفتوح', 'غالبًا لوحة إدارة بديلة أو خدمة إضافية.', 'اتأكد إيه اللي شغال عليه، واقفله لو مش محتاجه.')
        8443 = @('Low', 'منفذ إدارة إضافي 8443 مفتوح', 'غالبًا لوحة إدارة بديلة.', 'اتأكد إيه اللي شغال عليه، واقفله لو مش محتاجه.')
    }
    foreach ($o in $open) {
        if ($map.ContainsKey([int]$o.Port)) {
            $m = $map[[int]$o.Port]
            if ($m[0] -eq 'Info') { continue }
            Add-Finding -Id ('PORT-' + $o.Port) -Category 'المنافذ' -Severity $m[0] -Status 'مؤكد' `
                -Title $m[1] -Evidence ('منفذ ' + $o.Port + ' (' + $o.Service + ') ردّ على الاتصال من ' + $script:Net.Gateway) `
                -Why $m[2] -Fix $m[3]
        }
    }
    $count = $open.Count
    Add-Finding -Id 'PORT-SUM' -Category 'المنافذ' -Severity 'Info' -Status 'معلومة' `
        -Title ('إجمالي المنافذ المفتوحة على الراوتر: ' + $count + ' من 9') `
        -Evidence (($open | ForEach-Object { $_.Port.ToString() + '/' + $_.Service }) -join '، ') `
        -Why 'المنافذ المفتوحة مش كلها خطر؛ المهم إن مفيش إدارة قديمة (Telnet/FTP/TR-069) شغالة.' -Fix ''
}

function Add-UpnpFindings {
    $devs = @($script:SsdpDevices)
    if ($devs.Count -eq 0) {
        Add-Finding -Id 'UPNP-01' -Category 'UPnP' -Severity 'Pass' -Status 'سليم' `
            -Title 'مفيش أجهزة بترد على SSDP/UPnP' -Evidence 'مفيش أي رد على M-SEARCH في 5 ثواني' `
            -Why 'يعني UPnP مش شغال على الشبكة دي (أو مقفول) — ده أفضل.' -Fix ''
        return
    }
    $igd = @($devs | Where-Object { $_.IsIgd })
    $list = ($devs | ForEach-Object { $_.Ip + ' ' + $_.FriendlyName + ' ' + $_.Model }) -join ' | '
    Add-Finding -Id 'UPNP-02' -Category 'UPnP' -Severity 'Info' -Status 'معلومة' `
        -Title ('أجهزة بترد على UPnP: ' + $devs.Count) -Evidence $list `
        -Why 'UPnP بيسهّل الاكتشاف التلقائي، بس بيخلي أي برنامج على الشبكة يشوف الأجهزة دي.' -Fix ''
    if ($igd.Count -gt 0) {
        Add-Finding -Id 'UPNP-03' -Category 'UPnP' -Severity 'Medium' -Status 'مؤكد' `
            -Title 'الراوتر معلن خدمة UPnP IGD (فتح بورتات تلقائي)' `
            -Evidence ((($igd | ForEach-Object { $_.Ip + ' — ' + $_.Model + ' — ' + $_.Location } | Select-Object -First 3)) -join ' | ') `
            -Why 'مع IGD، أي برنامج على الشبكة (أو صفحة ويب خبيثة في المتصفح) يقدر يطلب من الراوتر يفتح بورت من الإنترنت لجوه من غير كلمة سر. ده أسلوب شائع في استغلال أجهزة البيت.' `
            -Fix 'اقفل UPnP من إعدادات الراوتر، وافتح البورتات اللي محتاجها يدويًا.'
    }
}

function Add-AdapterFindings {
    $d = $script:Drivers
    if (-not $d -or -not $d.DriverName) { Add-Note 'مش قادر أقرأ بيانات كارت الواي فاي من netsh wlan show drivers.'; return }
    $ev = 'الكارت: ' + $d.DriverName + ' | الراديو: ' + $d.RadioTypes + ' | Hosted network: ' + $d.HostedNetwork + ' | Monitor mode: ' + $d.MonitorMode
    Add-Finding -Id 'ADP-01' -Category 'الكارت' -Severity 'Info' -Status 'معلومة' `
        -Title ('قدرات كارت الواي فاي: Monitor mode = ' + $d.MonitorMode) -Evidence $ev `
        -Why $d.MonitorBasis `
        -Fix $(if ($d.MonitorMode -eq 'No') { 'لو عايز تلتقط الهاند شيك وتجرّب كسر WPA2، محتاج كارت USB بيدعم monitor mode (زي Alfa AWUS036 أو TP-Link Archer T4U مع درايفر مناسب) أو تشتغل من لينكس.' } else { '' })
}

# ============================================================
#  بناء التقرير
# ============================================================
function Build-Report {
    $finished = Get-Date
    $dur = [int]($finished - $script:StartedAt).TotalSeconds
    $counts = [ordered]@{ 'Critical' = 0; 'High' = 0; 'Medium' = 0; 'Low' = 0; 'Info' = 0; 'Pass' = 0 }
    foreach ($f in $script:Findings) { $counts[$f.Severity] = $counts[$f.Severity] + 1 }
    $risk = 'منخفض'
    if ($counts['Critical'] -gt 0) { $risk = 'مرتفع جدًا' }
    elseif ($counts['High'] -gt 0) { $risk = 'مرتفع' }
    elseif ($counts['Medium'] -gt 0) { $risk = 'متوسط' }
    $verdict = 'مفيش نقط ضعف مؤكدة على الشبكة دي في الفحص الحالي.'
    if ($counts['Critical'] -gt 0) { $verdict = 'فيه نقطة خطر مؤكدة واحدة على الأقل — تتصلّح النهاردة.' }
    elseif ($counts['High'] -gt 0) { $verdict = 'فيه نقط ضعف مؤكدة محتاجة تصليح.' }
    elseif ($counts['Medium'] -gt 0) { $verdict = 'مفيش كارثة، بس فيه نقط محتاجة تحسين.' }
    $rep = [ordered]@{
        tool = [ordered]@{
            name = $script:ToolName; version = $script:ToolVersion
            started = $script:StartedAt.ToString('yyyy-MM-dd HH:mm:ss')
            finished = $finished.ToString('yyyy-MM-dd HH:mm:ss')
            durationSeconds = $dur
            computer = $env:COMPUTERNAME; user = $env:USERNAME
            consent = $script:Consent
            options = [ordered]@{
                skipConfirm = [bool]$SkipConfirm; noCredTest = [bool]$NoCredTest
                portTimeoutMs = $PortTimeoutMs; ssdpWaitMs = $SsdpWaitMs; httpTimeoutSec = $HttpTimeoutSec
            }
        }
        summary = [ordered]@{ counts = $counts; overallRisk = $risk; verdict = $verdict }
        network = $script:Net
        wireless = $script:Wifi
        adapter = $script:Drivers
        router = $script:Router
        ports = @($script:Ports)
        upnp = [ordered]@{ devices = @($script:SsdpDevices); igdDetected = [bool](@($script:SsdpDevices | Where-Object { $_.IsIgd }).Count -gt 0) }
        dns = $script:Dns
        httpProbes = @($script:HttpProbes)
        credentialAttempts = @($script:CredTries)
        findings = @($script:Findings)
        notes = @($script:Notes)
        limits = @(
            'الأداة دي بتقرا وبتختبر بس. مش بتغيّر أي إعداد في الراوتر ومش بتعمل أي هجوم حجب خدمة.'
            'تجربة كلمات السر الافتراضية: محاولة واحدة لكل زوج، 6 أزواج كحد أقصى، وبتبطّل فورًا لو الراوتر قال إنه قفل المحاولات.'
            'كسر WPA2 بالهاند شيك و WPS مش داخل الأداة: محتاجين كارت بيدعم monitor mode + أداة منفصلة.'
            'لوحة الراوتر بتتفحص على العنوان الافتراضي بتاعها بس (الـgateway) والمنافذ الإدارية الشائعة.'
            'مفيش أي بيانات اعتماد خاصة بالمستخدم بتتخزن أو تتبعت؛ الأداة شغالة على الجهاز بس والتقرير محلي.'
            'بعض الراوترات بترفض الدخول من غير كوكي جلسة أو Referer، فنتيجة تجربة البيانات الافتراضية ممكن تطلع «غير حاسمة» بدل قاطعة.'
            'حكم Monitor mode مبني على اللي ويندوز بيعرضه عن الدرايفر. ممكن الكارت يدعمها على لينكس بس، ومش ممكن نتأكد من جوه ويندوز.'
            'فحص WPS مش متاح من غير الدخول على الراوتر، ومحاولة كسر WPS نفسه محتاجة أداة منفصلة.'
        )
    }
    return $rep
}

function ConvertTo-JsonReadable($Obj) {
    $json = $Obj | ConvertTo-Json -Depth 8
    $sb = New-Object System.Text.StringBuilder
    $i = 0
    while ($i -lt $json.Length) {
        $c = $json[$i]
        if ($c -eq '\' -and ($i + 5) -lt $json.Length -and $json[$i + 1] -eq 'u') {
            $hex = $json.Substring($i + 2, 4)
            $code = 0
            $parsed = [int]::TryParse($hex, [System.Globalization.NumberStyles]::HexNumber, $null, [ref]$code)
            if ($parsed -and $code -ge 128) { [void]$sb.Append([char]$code); $i += 6; continue }
        }
        [void]$sb.Append($c)
        $i++
    }
    return $sb.ToString()
}

function Write-JsonReport([string]$Path, $Rep) {
    $text = ConvertTo-JsonReadable $Rep
    [System.IO.File]::WriteAllText($Path, $text, (New-Object System.Text.UTF8Encoding($false)))
}

# ============================================================
#  تقرير HTML
# ============================================================
function HtmlEnc([string]$s) {
    if ($null -eq $s) { return '' }
    return [System.Net.WebUtility]::HtmlEncode([string]$s)
}

function Write-HtmlReport([string]$Path, $Rep) {
    $sevClass = @{ 'Critical' = 'critical'; 'High' = 'high'; 'Medium' = 'medium'; 'Low' = 'low'; 'Info' = 'info'; 'Pass' = 'pass' }
    $sevColor = @{ 'Critical' = '#b91c1c'; 'High' = '#dc2626'; 'Medium' = '#d97706'; 'Low' = '#a16207'; 'Info' = '#4b5563'; 'Pass' = '#15803d' }
    $sb = New-Object System.Text.StringBuilder

    [void]$sb.Append(@'
<!doctype html>
<html lang="ar" dir="rtl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>WiFiGuard Probe — تقرير فحص الشبكة</title>
<style>
:root{--cream:#f7f2e7;--green:#14532d;--green2:#1d6b3f;--ink:#1c2b23;--line:#dcd2bb;--card:#fffdf8}
*{box-sizing:border-box}
body{margin:0;background:var(--cream);color:var(--ink);font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Tahoma,Arial,sans-serif;line-height:1.75}
header{padding:28px 18px 12px;text-align:center;border-bottom:1px solid var(--line);background:linear-gradient(180deg,#fffdf8,#f7f2e7)}
h1{margin:0;font-size:24px;color:var(--green)}
.sub{margin:6px auto 0;max-width:560px;font-size:13px;opacity:.75}
main{max-width:860px;margin:0 auto;padding:18px 14px 60px}
.verdict{border-radius:16px;padding:16px 18px;margin:18px 0;background:#fffdf8;border:1px solid var(--line);box-shadow:0 1px 2px rgba(20,83,45,.06)}
.verdict b{font-size:17px;display:block;margin-bottom:4px}
.chips{display:flex;flex-wrap:wrap;gap:8px;margin:10px 0 0}
.chip{font-size:12px;padding:5px 11px;border-radius:999px;background:#fff;border:1px solid var(--line)}
h2{font-size:16px;color:var(--green);margin:30px 0 12px;padding-bottom:7px;border-bottom:1px solid var(--line)}
.card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:13px 15px;margin:0 0 11px}
.card h3{margin:0 0 6px;font-size:15px;display:flex;gap:8px;align-items:baseline;flex-wrap:wrap}
.badge{font-size:11px;padding:2px 9px;border-radius:999px;color:#fff;font-weight:600;white-space:nowrap}
.badge.critical{background:#b91c1c}.badge.high{background:#dc2626}.badge.medium{background:#d97706}
.badge.low{background:#a16207}.badge.info{background:#6b7280}.badge.pass{background:#15803d}
.status{font-size:11px;padding:1px 8px;border-radius:6px;background:#eee;color:#444}
.row{margin:5px 0;font-size:13.5px}
.row span.k{display:inline-block;min-width:64px;opacity:.6}
.ev{font-family:ui-monospace,Consolas,monospace;font-size:12px;background:#f3efe4;border-radius:8px;padding:7px 9px;direction:ltr;text-align:left;word-break:break-word;margin-top:5px}
table{width:100%;border-collapse:collapse;font-size:13px;background:var(--card);border:1px solid var(--line);border-radius:12px;overflow:hidden}
th,td{padding:8px 10px;text-align:right;border-bottom:1px solid var(--line)}
th{background:#f1ecdd;font-weight:600;font-size:12.5px}
tr:last-child td{border-bottom:0}
td.mono{font-family:ui-monospace,Consolas,monospace;direction:ltr;text-align:right;font-size:12px}
.ok{color:#15803d;font-weight:700}.no{color:#b91c1c;font-weight:700}
ul{margin:6px 0;padding-inline-start:20px;font-size:13.5px}
footer{text-align:center;font-size:12px;opacity:.6;padding:22px 16px 40px}
details{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:10px 14px;margin-bottom:10px}
summary{cursor:pointer;font-size:13.5px;font-weight:600;color:var(--green)}
pre{white-space:pre-wrap;word-break:break-word;font-size:11.5px;background:#f3efe4;border-radius:8px;padding:9px;direction:ltr;text-align:left;max-height:340px;overflow:auto}
</style>
</head>
<body>
'@)

    $title = 'تقرير WiFiGuard Probe — ' + $Rep.tool.finished
    [void]$sb.AppendLine('<header>')
    [void]$sb.AppendLine('<h1>WiFiGuard Probe — تقرير فحص الشبكة</h1>')
    $subline = 'الجهاز: ' + $Rep.tool.computer + ' · الوقت: ' + $Rep.tool.finished + ' · مدة الفحص: ' + $Rep.tool.durationSeconds + ' ثانية'
    if ($Rep.wireless -and $Rep.wireless.Ssid) { $subline = $subline + ' · الشبكة: ' + $Rep.wireless.Ssid }
    [void]$sb.AppendLine('<p class="sub">' + (HtmlEnc $subline) + '</p>')
    [void]$sb.AppendLine('</header>')
    [void]$sb.AppendLine('<main>')

    $riskColor = '#15803d'
    if ($Rep.summary.counts['Critical'] -gt 0) { $riskColor = '#b91c1c' }
    elseif ($Rep.summary.counts['High'] -gt 0) { $riskColor = '#dc2626' }
    elseif ($Rep.summary.counts['Medium'] -gt 0) { $riskColor = '#d97706' }
    [void]$sb.AppendLine('<div class="verdict">')
    [void]$sb.AppendLine('<b style="color:' + $riskColor + '">مستوى الخطر العام: ' + (HtmlEnc $Rep.summary.overallRisk) + '</b>')
    [void]$sb.AppendLine('<div>' + (HtmlEnc $Rep.summary.verdict) + '</div>')
    [void]$sb.Append('<div class="chips">')
    foreach ($k in @('Critical', 'High', 'Medium', 'Low', 'Info', 'Pass')) {
        $n = $Rep.summary.counts[$k]
        $lbl = $script:SevAr[$k]
        $col = $sevColor[$k]
        [void]$sb.Append('<span class="chip" style="border-color:' + $col + ';color:' + $col + '">' + (HtmlEnc $lbl) + ': ' + $n + '</span>')
    }
    [void]$sb.AppendLine('</div>')
    [void]$sb.AppendLine('</div>')

    # ---------- النتائج ----------
    [void]$sb.AppendLine('<h2>النتائج والدليل</h2>')
    $sorted = @($Rep.findings | Sort-Object -Property @{ Expression = { $script:SevRank[$_.Severity] } } -Descending)
    foreach ($f in $sorted) {
        $cls = $sevClass[$f.Severity]
        [void]$sb.AppendLine('<div class="card">')
        [void]$sb.AppendLine('<h3><span class="badge ' + $cls + '">' + (HtmlEnc $f.SeverityAr) + '</span>' + (HtmlEnc $f.Title) + '<span class="status">' + (HtmlEnc $f.Status) + '</span></h3>')
        if ($f.Evidence) { [void]$sb.AppendLine('<div class="row"><span class="k">الدليل:</span> ' + (HtmlEnc $f.Evidence) + '</div>') }
        if ($f.Why)      { [void]$sb.AppendLine('<div class="row"><span class="k">المعنى:</span> ' + (HtmlEnc $f.Why) + '</div>') }
        if ($f.Fix)      { [void]$sb.AppendLine('<div class="row"><span class="k">التصليح:</span> ' + (HtmlEnc $f.Fix) + '</div>') }
        [void]$sb.AppendLine('</div>')
    }

    # ---------- الشبكة ----------
    [void]$sb.AppendLine('<h2>بيانات الشبكة</h2>')
    [void]$sb.AppendLine('<table>')
    $rows = @(
        @('الجهاز', ($Rep.network.Computer + ' — ' + $Rep.network.OS)),
        @('IP المحلي', $Rep.network.IPv4),
        @('Subnet mask', ($Rep.network.SubnetMask + '  (/' + $Rep.network.Prefix + ')')),
        @('Gateway', $Rep.network.Gateway),
        @('MAC الراوتر', $(if ($Rep.router) { $Rep.router.Mac } else { '' })),
        @('نوع الراوتر (محتمل)', $(if ($Rep.router) { $Rep.router.VendorHint } else { '' })),
        @('سيرفرات DNS', (($Rep.network.DnsServers) -join '، ')),
        @('DHCP', $(if ($Rep.network.DhcpEnabled -eq $true) { 'مفعّل' } elseif ($Rep.network.DhcpEnabled -eq $false) { 'مقفول' } else { '' })),
        @('كارت الشبكة', $Rep.network.Adapter)
    )
    foreach ($r in $rows) {
        [void]$sb.AppendLine('<tr><th style="width:170px">' + (HtmlEnc $r[0]) + '</th><td>' + (HtmlEnc ([string]$r[1])) + '</td></tr>')
    }
    [void]$sb.AppendLine('</table>')

    # ---------- الواي فاي + الكارت ----------
    [void]$sb.AppendLine('<h2>الواي فاي وقدرات الكارت</h2>')
    [void]$sb.AppendLine('<table>')
    $w = $Rep.wireless
    $wrows = @(
        @('SSID', $w.Ssid), @('BSSID', $w.Bssid), @('التشفير', $w.Auth),
        @('Cipher', $w.Cipher), @('الإشارة', $(if ($w.Signal) { $w.Signal + '%' } else { '' })),
        @('نوع الراديو', $w.RadioType)
    )
    foreach ($r in $wrows) { [void]$sb.AppendLine('<tr><th style="width:170px">' + (HtmlEnc $r[0]) + '</th><td class="mono">' + (HtmlEnc ([string]$r[1])) + '</td></tr>') }
    $ad = $Rep.adapter
    if ($ad) {
        $monCls = 'no'; if ($ad.MonitorMode -eq 'Yes') { $monCls = 'ok' }
        $drows = @(
            @('درايفر الكارت', $ad.DriverName), @('الشركة', $ad.Vendor), @('إصدار الدرايفر', $ad.Version),
            @('أنواع الراديو المدعومة', $ad.RadioTypes),
            @('Hosted network', $ad.HostedNetwork),
            @('حماية أطر الإدارة (802.11w)', $ad.MgmtFrameProtection),
            @('WPA3', $ad.Wpa3)
        )
        foreach ($r in $drows) { [void]$sb.AppendLine('<tr><th style="width:170px">' + (HtmlEnc $r[0]) + '</th><td class="mono">' + (HtmlEnc ([string]$r[1])) + '</td></tr>') }
        [void]$sb.AppendLine('<tr><th style="width:170px">Monitor mode</th><td class="mono"><span class="' + $monCls + '">' + (HtmlEnc $ad.MonitorMode) + '</span> — ' + (HtmlEnc $ad.MonitorBasis) + '</td></tr>')
    }
    [void]$sb.AppendLine('</table>')

    # ---------- المنافذ ----------
    [void]$sb.AppendLine('<h2>المنافذ على الراوتر</h2>')
    [void]$sb.AppendLine('<table><tr><th>المنفذ</th><th>الخدمة</th><th>الحالة</th></tr>')
    foreach ($p in $Rep.ports) {
        $st = 'مقفول'; $cls = '';
        if ($p.State -eq 'open') { $st = 'مفتوح'; $cls = ' class="no"' }
        elseif ($p.State -eq 'filtered') { $st = 'مش بيرد (filtered)' }
        [void]$sb.AppendLine('<tr><td class="mono">' + $p.Port + '</td><td>' + (HtmlEnc $p.Service) + '</td><td' + $cls + '>' + $st + '</td></tr>')
    }
    [void]$sb.AppendLine('</table>')

    # ---------- UPnP ----------
    [void]$sb.AppendLine('<h2>أجهزة UPnP/SSDP</h2>')
    if (@($Rep.upnp.devices).Count -eq 0) {
        [void]$sb.AppendLine('<div class="card">مفيش أجهزة ردّت على استعلام SSDP.</div>')
    } else {
        [void]$sb.AppendLine('<table><tr><th>IP</th><th>الاسم</th><th>الموديل</th><th>IGD</th></tr>')
        foreach ($dv in $Rep.upnp.devices) {
            [void]$sb.AppendLine('<tr><td class="mono">' + (HtmlEnc $dv.Ip) + '</td><td>' + (HtmlEnc $dv.FriendlyName) + '</td><td>' + (HtmlEnc $dv.Model) + '</td><td>' + $(if ($dv.IsIgd) { 'نعم' } else { 'لا' }) + '</td></tr>')
        }
        [void]$sb.AppendLine('</table>')
    }

    # ---------- DNS ----------
    [void]$sb.AppendLine('<h2>تفاصيل DNS</h2>')
    $dns = $Rep.dns
    [void]$sb.AppendLine('<table>')
    if ($dns) {
        $dn = @(
            @('one.one.one.one عبر DNS النظام', $(if ($dns.CanarySystem.Ok) { ($dns.CanarySystem.Ips -join ', ') } else { 'فشل: ' + $dns.CanarySystem.Error })),
            @('one.one.one.one عبر 1.1.1.1', $(if ($dns.CanaryPublic.Ok) { ($dns.CanaryPublic.Ips -join ', ') } else { 'فشل: ' + $dns.CanaryPublic.Error })),
            @('دومين غير موجود عبر النظام', $(if ($dns.NxSystem.Ok) { ($dns.NxSystem.Ips -join ', ') } else { 'مفيش نتيجة (صح)' })),
            @('captive portal', $dns.CaptiveDetail)
        )
        foreach ($r in $dn) { [void]$sb.AppendLine('<tr><th style="width:230px">' + (HtmlEnc $r[0]) + '</th><td class="mono">' + (HtmlEnc ([string]$r[1])) + '</td></tr>') }
    }
    [void]$sb.AppendLine('</table>')

    # ---------- محاولات الدخول ----------
    if (@($Rep.credentialAttempts).Count -gt 0) {
        [void]$sb.AppendLine('<h2>محاولات الدخول الافتراضية</h2>')
        [void]$sb.AppendLine('<table><tr><th>المستخدم</th><th>النتيجة</th></tr>')
        foreach ($c in $Rep.credentialAttempts) {
            [void]$sb.AppendLine('<tr><td class="mono">' + (HtmlEnc $c.User) + '</td><td>' + (HtmlEnc $c.Result) + '</td></tr>')
        }
        [void]$sb.AppendLine('</table>')
    }

    # ---------- الخام ----------
    [void]$sb.AppendLine('<h2>البيانات الخام</h2>')
    if ($Rep.wireless -and $Rep.wireless.Raw) {
        [void]$sb.AppendLine('<details><summary>netsh wlan show interfaces</summary><pre>' + (HtmlEnc $Rep.wireless.Raw) + '</pre></details>')
    }
    if ($Rep.adapter -and $Rep.adapter.Raw) {
        [void]$sb.AppendLine('<details><summary>netsh wlan show drivers</summary><pre>' + (HtmlEnc $Rep.adapter.Raw) + '</pre></details>')
    }
    if (@($Rep.httpProbes).Count -gt 0) {
        $hp = ($Rep.httpProbes | ForEach-Object { $_.Url + '  ->  ' + $_.Status + '  | ' + $_.Title + '  | server: ' + $_.Server + '  | login: ' + $_.Login }) -join "`n"
        [void]$sb.AppendLine('<details><summary>صفحات الراوتر اللي اتفحصت</summary><pre>' + (HtmlEnc $hp) + '</pre></details>')
    }
    if (@($Rep.notes).Count -gt 0) {
        [void]$sb.AppendLine('<details><summary>ملاحظات أثناء التشغيل</summary><pre>' + (HtmlEnc (($Rep.notes) -join "`n")) + '</pre></details>')
    }

    # ---------- الحدود ----------
    [void]$sb.AppendLine('<h2>حدود الأداة</h2><ul>')
    foreach ($l in $Rep.limits) { [void]$sb.AppendLine('<li>' + (HtmlEnc $l) + '</li>') }
    [void]$sb.AppendLine('</ul>')

    [void]$sb.AppendLine('</main>')
    [void]$sb.AppendLine('<footer>WiFiGuard Probe ' + (HtmlEnc $script:ToolVersion) + ' — التقرير ده محلي على جهازك. الفحص اتعمل على شبكة بإذن صاحبها.<br>الملف ده مش بيتحمّل على أي سيرفر من الأداة.</footer>')
    [void]$sb.AppendLine('</body></html>')
    [System.IO.File]::WriteAllText($Path, $sb.ToString(), (New-Object System.Text.UTF8Encoding($false)))
}

# ============================================================
#  الخلاصة على الشاشة
# ============================================================
function Write-ConsoleSummary([string]$HtmlPath, [string]$JsonPath, $Rep) {
    Write-Head 'الخلاصة'
    foreach ($k in @('Critical', 'High', 'Medium', 'Low')) {
        $n = $Rep.summary.counts[$k]
        if ($n -gt 0) {
            $line = '  ' + $script:SevAr[$k] + ': ' + $n
            Write-Host $line -ForegroundColor $script:SevColor[$k]
        }
    }
    Write-Host ''
    Write-Host ('  مستوى الخطر العام: ' + $Rep.summary.overallRisk) -ForegroundColor Cyan
    Write-Host ('  ' + $Rep.summary.verdict)
    Write-Host ''
    $imp = @($Rep.findings | Where-Object { $_.Severity -eq 'Critical' -or $_.Severity -eq 'High' -or $_.Severity -eq 'Medium' })
    if ($imp.Count -gt 0) {
        Write-Host '  اللي محتاج تصليح:' -ForegroundColor Yellow
        $i = 0
        foreach ($f in $imp) { $i++; Write-Host ('   ' + $i + '. ' + $f.Title + '  (' + $f.SeverityAr + ')') }
    }
    Write-Host ''
    Write-Host '  التقرير الكامل:' -ForegroundColor Green
    Write-Host ('   HTML: ' + $HtmlPath)
    Write-Host ('   JSON: ' + $JsonPath)
}

# ============================================================
#  البانر والتأكيد
# ============================================================
function Show-Banner {
    Write-Host ''
    Write-Host '  ┌──────────────────────────────────────────────┐' -ForegroundColor Green
    Write-Host '  │   WiFiGuard Probe 1.0  ·  فحص شبكة الواي فاي  │' -ForegroundColor Green
    Write-Host '  └──────────────────────────────────────────────┘' -ForegroundColor Green
    Write-Host ''
    Write-Host '  الأداة دي بتقرا وتختبر بس. مش بتغيّر أي إعداد في الراوتر.' -ForegroundColor Gray
    Write-Host '  كل المخرجات بتتحفظ على الجهاز ده لوحده.' -ForegroundColor Gray
}

function Confirm-Consent {
    Write-Host ''
    Write-Host '  ⚠ قبل ما نبدأ' -ForegroundColor Yellow
    Write-Host '  الأداة دي للشبكة اللي إنت مالكها أو مأذون لك فيها بس.' -ForegroundColor Yellow
    Write-Host '  اللي هيتعمل على الشبكة الحالية:' -ForegroundColor Gray
    Write-Host '   1. قراءة بيانات الشبكة من النظام (IP، gateway، SSID، التشفير).' -ForegroundColor Gray
    Write-Host '   2. فتح صفحة إدارة الراوتر وتحديد نوعها (قراءة صفحة بس).' -ForegroundColor Gray
    Write-Host '   3. فحص 9 منافذ TCP على الراوتر (اتصال وقطع، من غير أي بيانات).' -ForegroundColor Gray
    Write-Host '   4. استعلام SSDP/UPnP لمعرفة الأجهزة اللي بتعلن نفسها.' -ForegroundColor Gray
    Write-Host '   5. مقارنة نتائج DNS + اختبار captive portal.' -ForegroundColor Gray
    if (-not $NoCredTest) {
        Write-Host '   6. تجربة 6 كلمات سر افتراضية على صفحة الراوتر (محاولة واحدة لكل واحدة).' -ForegroundColor Yellow
        Write-Host '      ملاحظة: بعض الراوترات بتقفل الدخول بعد محاولات فاشلة كتير، والقفل بيتحل' -ForegroundColor DarkYellow
        Write-Host '      بإعادة تشغيل الراوتر. لو مش عايز المخاطرة دي، شغّل بـ -NoCredTest' -ForegroundColor DarkYellow
    }
    Write-Host ''
    $ans = Read-Host '  لو موافق اكتب AGREE وبعدين Enter (أي حاجة تانية = إلغاء)'
    if ($ans -match '(?i)^\s*(agree|أوافق|موافق)\s*$') { return $true }
    return $false
}

# ============================================================
#  التشغيل
# ============================================================
function Invoke-Main {
    Show-Banner
    if (-not $SkipConfirm) {
        if (-not (Confirm-Consent)) {
            Write-Host ''
            Write-Warn2 'اتلغى. مفيش أي حاجة اتعملت على الشبكة.'
            return
        }
        $script:Consent = 'أكّد بنفسه الساعة ' + (Get-Date).ToString('HH:mm:ss')
    } else {
        $script:Consent = 'SkipConfirm — مفيش تأكيد تفاعلي'
    }

    Write-Head '1/7  بيانات الشبكة'
    try { $script:Net = Get-LocalNetwork } catch { Write-Fail ('قراءة الشبكة: ' + $_.Exception.Message) }
    if ($script:Net) {
        Write-Ok ('IP: ' + $script:Net.IPv4 + '/' + $script:Net.Prefix)
        Write-Ok ('Gateway: ' + $script:Net.Gateway)
        Write-Ok ('كارت الشبكة: ' + $script:Net.Adapter)
        if (-not $script:Net.Gateway) { Write-Warn2 'مفيش Gateway — باقي الفحوص هتتخطى اللي محتاج راوتر.' }
    }

    Write-Head '2/7  الواي فاي وقدرات الكارت'
    try { $script:Wifi = Get-WifiInfo } catch { Write-Fail ('بيانات الواي فاي: ' + $_.Exception.Message) }
    if ($script:Wifi -and $script:Wifi.Ssid) {
        Write-Ok ('SSID: ' + $script:Wifi.Ssid)
        if ($script:Wifi.Auth) { Write-Ok ('التشفير: ' + $script:Wifi.Auth + ' ' + $script:Wifi.Cipher) }
        if ($script:Wifi.Signal) { Write-Ok ('الإشارة: ' + $script:Wifi.Signal + '%') }
    } else { Write-Info2 'مش متوصل بواي فاي.' }
    try { $script:Drivers = Get-WifiDrivers } catch { Write-Fail ('قدرات الكارت: ' + $_.Exception.Message) }
    if ($script:Drivers -and $script:Drivers.DriverName) {
        Write-Ok ('الكارت: ' + $script:Drivers.DriverName)
        Write-Ok ('أنواع الراديو: ' + $script:Drivers.RadioTypes)
        Write-Host ''
        if ($script:Drivers.MonitorMode -eq 'Yes') {
            Write-Ok 'Monitor mode: Yes  — الكارت بيقدر يشتغل في وضع المراقبة.'
        } else {
            Write-Bad 'Monitor mode: No  — التقاط الهاند شيك مش ممكن بالكارت ده.'
            Write-Warn2 'محتاج كارت USB بيدعم monitor mode (زي Alfa AWUS036 أو TP-Link Archer T4U) أو تشتغل من لينكس، عشان تجرب كسر WPA2 فعليًا.'
        }
        Write-Info2 ('Hosted network: ' + $script:Drivers.HostedNetwork + '  ·  WPA3: ' + $(if ($script:Drivers.Wpa3) { $script:Drivers.Wpa3 } else { 'مش مذكور' }))
    }

    $gw = ''
    if ($script:Net) { $gw = $script:Net.Gateway }

    Write-Head '3/7  فحص المنافذ على الراوتر'
    if ($gw) {
        try { Invoke-PortScan -Ip $gw -TimeoutMs $PortTimeoutMs } catch { Write-Fail ('فحص المنافذ: ' + $_.Exception.Message) }
    } else { Write-Info2 'اتخطى: مفيش Gateway.' }

    Write-Head '4/7  أجهزة UPnP/SSDP'
    try { Get-SsdpDevices -WaitMs $SsdpWaitMs } catch { Write-Fail ('SSDP: ' + $_.Exception.Message) }
    if ($script:SsdpDevices.Count -gt 0) {
        foreach ($d in $script:SsdpDevices) {
            Write-Ok ($d.Ip + '  ' + $d.FriendlyName + '  ' + $d.Model + $(if ($d.IsIgd) { '  [IGD]' } else { '' }))
        }
    } else { Write-Info2 'مفيش رد من أي جهاز على SSDP.' }

    Write-Head '5/7  صفحة إدارة الراوتر'
    if ($gw) {
        $mac = ''
        try { $mac = Get-GatewayMac $gw } catch { }
        try { $script:Router = Invoke-RouterChecks -Gw $gw -GatewayMac $mac } catch { Write-Fail ('فحص الراوتر: ' + $_.Exception.Message) }
    } else { Write-Info2 'اتخطى: مفيش Gateway.' }

    if ($script:Router -and $script:Router.LoginPage -and -not $NoCredTest) {
        Write-Head '6/7  تجربة كلمات السر الافتراضية'
        $mode = 'form'
        if ($script:Router.FormMode -eq 'form') { $mode = 'form' }
        $base = Invoke-Http -Url $script:Router.PrimaryUrl -TimeoutSec $HttpTimeoutSec
        if ($base.AuthHeader -match '(?i)basic') { $mode = 'basic' }
        Write-Info2 ('طريقة الدخول: ' + $mode + '  ·  محاولة واحدة لكل زوج، وبطء بين المحاولات')
        try { [void](Invoke-CredChecks -Url $script:Router.PrimaryUrl -Mode $mode -Html $base.Body) }
        catch { Write-Fail ('تجربة البيانات الافتراضية: ' + $_.Exception.Message) }
    } else {
        Write-Head '6/7  تجربة كلمات السر الافتراضية'
        if ($NoCredTest) { Write-Info2 'اتخطى (NoCredTest).' }
        else { Write-Info2 'اتخطى: مفيش صفحة دخول واضحة.' }
    }

    Write-Head '7/7  DNS و captive portal'
    try { $script:Dns = Invoke-DnsChecks } catch { Write-Fail ('DNS: ' + $_.Exception.Message) }

    # ---------- تحويل البيانات لنتائج ----------
    try { [void](Add-WirelessFindings) } catch { Write-Fail ('تحليل الواي فاي: ' + $_.Exception.Message) }
    try { [void](Add-AdapterFindings) } catch { Write-Fail ('تحليل الكارت: ' + $_.Exception.Message) }
    if ($script:Ports.Count -gt 0) { try { [void](Add-PortFindings) } catch { Write-Fail ('تحليل المنافذ: ' + $_.Exception.Message) } }
    try { [void](Add-UpnpFindings) } catch { Write-Fail ('تحليل UPnP: ' + $_.Exception.Message) }

    # ---------- التقرير ----------
    $rep = Build-Report
    $dir = $OutDir
    if (-not $dir) { if ($PSScriptRoot) { $dir = $PSScriptRoot } else { $dir = (Get-Location).Path } }
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    $stamp = (Get-Date).ToString('yyyyMMdd-HHmm')
    $html = Join-Path $dir ('WiFiGuard-Report-' + $stamp + '.html')
    $json = Join-Path $dir ('WiFiGuard-Report-' + $stamp + '.json')
    Write-HtmlReport -Path $html -Rep $rep
    Write-JsonReport -Path $json -Rep $rep
    Write-ConsoleSummary -HtmlPath $html -JsonPath $json -Rep $rep
    try { Start-Process $html } catch { }
}

# ============================================================
#  اختبار داخلي (مش بيتصل بالشبكة)
# ============================================================
function Invoke-SelfTest {
    $script:stOk = 0; $script:stBad = 0
    function Check([bool]$Cond, [string]$Name) {
        if ($Cond) { $script:stOk++; Write-Host ('  [PASS] ' + $Name) -ForegroundColor Green }
        else { $script:stBad++; Write-Host ('  [FAIL] ' + $Name) -ForegroundColor Red }
    }
    Write-Head 'SelfTest — اختبار داخلي'

    # 1) فورم دخول مع حقول مخفية
    $html = @'
<html><head><title>Router Login</title></head><body>
<form action="/cgi-bin/login.cgi" method="post">
  <input type="hidden" name="csrf_token" value="abc123">
  <input type="text" name="username">
  <input type="password" name="password">
  <input type="submit" value="Login">
</form></body></html>
'@
    $f = Get-LoginForm -Html $html -BaseUrl 'http://192.168.1.1/'
    Check ($f.Found) 'فورم الدخول اتقرأ'
    Check ($f.PassField -eq 'password') 'حقل كلمة السر اتحدد'
    Check ($f.UserField -eq 'username') 'حقل المستخدم اتحدد'
    Check ($f.Fields.ContainsKey('csrf_token')) 'الحقل المخفي اتقرا'
    Check ($f.Action -eq 'http://192.168.1.1/cgi-bin/login.cgi') 'رابط الفورم اتحول لعنوان كامل'
    Check (Test-HasPasswordField $html) 'كشف وجود حقل كلمة سر'

    # 2) فورم من غير <form> (JavaScript)
    $js = '<html><body><div><input type="text" id="u"><input type="password" id="p"></div></body></html>'
    $f2 = Get-LoginForm -Html $js -BaseUrl 'http://192.168.1.1/'
    Check ($f2.JsOnly -and -not $f2.Found) 'فورم JavaScript اتعرف عليه'

    # 3) قراءة netsh بأسماء عربية (التحليل بالقيمة مش بالاسم)
    $arNetsh = @"
اسم الواجهة: Wi-Fi
الحالة: متصل
SSID: MyHomeNet
BSSID: 50:c7:bf:11:22:33
نوع الراديو: 802.11n
نوع المصادقة: WPA2-Personal
التشفير: CCMP
الإشارة: 87%
"@
    $lines = $arNetsh -split "`n"
    $auth = ''; $sig = ''; $ssid = ''
    foreach ($ln in $lines) {
        if ($ln -notmatch ':') { continue }
        $i = $ln.IndexOf(':')
        $k = $ln.Substring(0, $i).Trim(); $v = $ln.Substring($i + 1).Trim()
        if ($k -match '^(?i)ssid$') { $ssid = $v }
        if ($v -match '(?i)^(wpa3|wpa2|wpa|wep|open|802\.1x)') { if (-not $auth) { $auth = $v } }
        if ($v -match '^(\d{1,3})\s*%$') { $sig = $Matches[1] }
    }
    Check ($ssid -eq 'MyHomeNet') 'SSID اتقرا مع أسماء عربية'
    Check ($auth -eq 'WPA2-Personal') 'نوع التشفير اتقرا مع أسماء عربية'
    Check ($sig -eq '87') 'قوة الإشارة اتقرات'

    # 4) تقرير كامل ببيانات وهمية
    $script:Net = [ordered]@{
        Computer = 'TEST-PC'; User = 'test'; OS = 'Windows 10 Pro'
        IPv4 = '192.168.1.20'; SubnetMask = '255.255.255.0'; Prefix = 24; Gateway = '192.168.1.1'
        DnsServers = @('192.168.1.1'); DhcpEnabled = $true; Adapter = 'Intel(R) Wi-Fi 6 AX201'
        MacAddress = 'AA-BB-CC-DD-EE-FF'; IsWifiAdapter = $true; PublicIp = ''; PcName = 'TEST-PC'
    }
    $script:Wifi = [ordered]@{ Ssid = 'MyHomeNet'; Bssid = '50:C7:BF:11:22:33'; Auth = 'WPA2-Personal'; Cipher = 'CCMP'; Signal = '87'; RadioType = '802.11n'; Profile = ''; Raw = 'sample'; Connected = $true; Source = 'netsh' }
    $script:Drivers = [ordered]@{ DriverName = 'Intel(R) Wi-Fi 6 AX201'; Vendor = 'Intel'; Version = '22.1'; DriverDate = ''; RadioTypes = '802.11a 802.11n 802.11ac'; HostedNetwork = 'Yes'; FipsMode = 'No'; MgmtFrameProtection = 'Yes'; MonitorMode = 'No'; MonitorBasis = 'مفيش أي ذكر'; NativeWifi = $true; Raw = 'sample'; Wpa3 = 'غالبًا مدعوم' }
    $script:Router = [ordered]@{ Gateway = '192.168.1.1'; Mac = 'AA-BB-CC-DD-EE-FF'; Candidates = @(); PrimaryUrl = 'http://192.168.1.1'; LoginPage = $true; Captive = $false; HttpsAvailable = $false; HttpAvailable = $true; Server = 'mini_httpd'; Title = 'Router'; VendorHint = 'TP-Link'; FormMode = 'form' }
    $script:Ports = New-Object System.Collections.ArrayList
    [void]$script:Ports.Add([pscustomobject]@{ Port = 80; Service = 'HTTP'; State = 'open' })
    [void]$script:Ports.Add([pscustomobject]@{ Port = 23; Service = 'Telnet'; State = 'open' })
    $script:SsdpDevices = New-Object System.Collections.ArrayList
    [void]$script:SsdpDevices.Add([pscustomobject]@{ Ip = '192.168.1.1'; Location = 'http://192.168.1.1/rootDesc.xml'; Server = 'Linux/3.14'; St = 'upnp:rootdevice'; Usn = 'uuid:x'; FriendlyName = 'Router'; Manufacturer = 'TP-Link'; Model = 'Archer C6'; IsIgd = $true })
    $script:Dns = [ordered]@{ Servers = @('192.168.1.1'); CanarySystem = [pscustomobject]@{ Name = 'one.one.one.one'; Via = 'نظام'; Ok = $true; Ips = @('1.1.1.1', '1.0.0.1'); Error = '' }; CanaryPublic = [pscustomobject]@{ Name = 'one.one.one.one'; Via = '1.1.1.1'; Ok = $true; Ips = @('1.1.1.1', '1.0.0.1'); Error = '' }; NxSystem = [pscustomobject]@{ Name = 'x.example.com'; Via = 'نظام'; Ok = $false; Ips = @(); Error = 'no such host' }; NxPublic = $null; CompareOk = $true; CaptiveStatus = 204; CaptiveOk = $true; CaptiveDetail = '204 زي المتوقع' }
    $script:HttpProbes = New-Object System.Collections.ArrayList
    [void]$script:HttpProbes.Add([pscustomobject]@{ Url = 'http://192.168.1.1'; Status = 200; Ok = $true; Title = 'Router'; Server = 'mini_httpd'; Login = $true; Length = 1200; Error = ''; FinalUrl = 'http://192.168.1.1'; Redirected = $false })
    $script:CredTries = New-Object System.Collections.ArrayList
    [void]$script:CredTries.Add([pscustomobject]@{ User = 'admin'; Result = 'لسه صفحة الدخول (HTTP 200)' })
    $script:Notes = New-Object System.Collections.ArrayList
    [void]$script:Notes.Add('ملاحظة تجريبية')
    $script:Findings = New-Object System.Collections.ArrayList

    Add-WirelessFindings
    Add-AdapterFindings
    Add-PortFindings
    Add-UpnpFindings
    Check ($script:Findings.Count -ge 4) ('النتائج اتولدت من البيانات (' + $script:Findings.Count + ' نتيجة)')

    $rep = Build-Report
    Check ($rep.summary.counts['High'] -ge 1) 'فيه نتيجة خطيرة (Telnet)'
    Check ($rep.summary.counts['Critical'] -eq 0) 'مفيش نتيجة خطيرة جدًا'

    $tmp = [System.IO.Path]::GetTempPath()
    $htmlPath = Join-Path $tmp 'WiFiGuard-SelfTest.html'
    $jsonPath = Join-Path $tmp 'WiFiGuard-SelfTest.json'
    Write-HtmlReport -Path $htmlPath -Rep $rep
    Write-JsonReport -Path $jsonPath -Rep $rep
    Check (Test-Path $htmlPath) 'ملف HTML اتكتب'
    Check (Test-Path $jsonPath) 'ملف JSON اتكتب'
    $h = [System.IO.File]::ReadAllText($htmlPath)
    Check ($h -match '<html lang="ar" dir="rtl">') 'HTML بالعربي واتجاه RTL'
    Check ($h.Contains('WiFiGuard Probe') -and $h.Contains('تقرير فحص الشبكة')) 'عنوان التقرير موجود'
    $j = [System.IO.File]::ReadAllText($jsonPath)
    $jOk = $false
    try { $null = $j | ConvertFrom-Json; $jOk = $true } catch { }
    Check $jOk 'JSON صالح للقراءة'
    Check ($j.Contains('WPA2-Personal')) 'العربي/القيم موجودة في JSON من غير ترميز غريب'
    Write-Host ''
    Write-Host ('  النتيجة: ' + $script:stOk + ' ناجح، ' + $script:stBad + ' فاشل') -ForegroundColor Cyan
    Write-Host ('  ملفات الاختبار: ' + $htmlPath) -ForegroundColor Gray
    return $script:stBad
}

# ============================================================
#  نقطة البداية
# ============================================================
if ($SelfTest) {
    [void](Invoke-SelfTest)
    if ($script:stBad -gt 0) { exit 1 }
    exit 0
}
Invoke-Main
