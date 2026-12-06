<#
    find-admin-panel.ps1 - WHERE IS THE IDECO ADMIN CONSOLE?

    Checks the usual Ideco management ports on the known addresses and prints
    HTTP status + certificate for each response. Read-only: no logins, no
    password attempts, no real port scan beyond a short fixed list.

    Usage:
        powershell -ExecutionPolicy Bypass -File .\find-admin-panel.ps1
        powershell -ExecutionPolicy Bypass -File .\find-admin-panel.ps1 -Targets <ip1>,<ip2>

    Run it twice: once with VPN OFF (local Wi-Fi segment) and once with VPN ON
    (inside the office LAN). The panel is often allowed only from the LAN zone.
#>

param(
    [string[]]$Targets = @(),
    [int[]]$Ports = @(8443, 443, 80, 8080, 4443, 9090, 8006),
    [int]$TimeoutMs = 1500
)

$ErrorActionPreference = "Continue"
# ASCII output on purpose: no codepage garbling.

function Line { param($t = "") Write-Host $t }

# If no targets passed - use the real gateway and internal DNS servers.
if (-not $Targets -or $Targets.Count -eq 0) {
    $found = New-Object System.Collections.ArrayList
    try {
        Get-NetIPConfiguration -ErrorAction Stop | ForEach-Object {
            foreach ($g in @($_.IPv4DefaultGateway.NextHop)) {
                if ($g -and $g -notmatch "^(0\.0\.0\.0|127\.)" -and -not $found.Contains($g)) { [void]$found.Add($g) }
            }
            if ($_.DNSServer) {
                foreach ($d in @($_.DNSServer | Where-Object { $_.AddressFamily -eq 2 } | Select-Object -ExpandProperty ServerAddresses)) {
                    if ($d -and $d -notmatch "^(127\.|8\.8\.8\.8|1\.1\.1\.1|9\.9\.9\.9|77\.88\.8\.)" -and -not $found.Contains($d)) { [void]$found.Add($d) }
                }
            }
        }
    } catch {}
    if ($found.Count -eq 0) {
        Line "No gateway found. Check that Wi-Fi/cable is connected, or pass -Targets <ip>."
        return
    }
    $Targets = @($found)
}

function Test-Port {
    param([string]$T, [int]$P)
    $c = New-Object System.Net.Sockets.TcpClient
    try {
        $iar = $c.BeginConnect($T, $P, $null, $null)
        if ($iar.AsyncWaitHandle.WaitOne($TimeoutMs, $false)) { $c.EndConnect($iar); return $true }
        return $false
    } catch { return $false } finally { try { $c.Close() } catch {} }
}

function Get-Cert {
    param([string]$T, [int]$P)
    $c = New-Object System.Net.Sockets.TcpClient
    try {
        $iar = $c.BeginConnect($T, $P, $null, $null)
        if (-not $iar.AsyncWaitHandle.WaitOne(3000, $false)) { return $null }
        $c.EndConnect($iar)
        $cb = [System.Net.Security.RemoteCertificateValidationCallback]{ param($s, $x, $ch, $e) return $true }
        $ssl = New-Object System.Net.Security.SslStream($c.GetStream(), $false, $cb)
        $ssl.AuthenticateAsClient($T)
        $x = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($ssl.RemoteCertificate)
        $o = [pscustomobject]@{ Subject = $x.Subject; Issuer = $x.Issuer }
        $ssl.Close()
        return $o
    } catch { return $null } finally { try { $c.Close() } catch {} }
}

function Get-HttpStatus {
    param([string]$T, [int]$P)
    $scheme = if ($P -in @(80, 8080, 8006, 9090)) { "http" } else { "https" }
    $url = "{0}://{1}:{2}/" -f $scheme, $T, $P
    [System.Net.ServicePointManager]::ServerCertificateValidationCallback = { $true }
    try { [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.SecurityProtocolType]::Tls12 } catch {}
    $req = $null
    try {
        $req = [System.Net.HttpWebRequest]::Create($url)
        $req.Method = "GET"
        $req.Timeout = 5000
        $req.AllowAutoRedirect = $false
        $req.UserAgent = "Mozilla/5.0 (diagnostics)"
        $resp = $req.GetResponse()
        $code = [int]$resp.StatusCode
        $server = $resp.Headers["Server"]
        $resp.Close()
        return "$code | Server: $server"
    } catch [System.Net.WebException] {
        if ($_.Exception.Response) {
            $r = $_.Exception.Response
            return ("{0} | Server: {1}" -f [int]$r.StatusCode, $r.Headers["Server"])
        }
        return "no HTTP (" + $_.Exception.Status + ")"
    } catch {
        return "error"
    } finally {
        if ($req) { try { $req.Abort() } catch {} }
    }
}

Line "=================================================================="
Line " IDECO ADMIN CONSOLE - WHERE IS IT?"
Line " Time: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
Line " Adapters up:"
Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq "Up" } |
    ForEach-Object { Line ("   {0} - {1}" -f $_.Name, $_.InterfaceDescription) }
Line "=================================================================="
Line

foreach ($t in $Targets) {
    Line ("=== TARGET {0} ===" -f $t)
    $openPorts = @()
    foreach ($p in $Ports) {
        if (Test-Port -T $t -P $p) {
            Line ("  port {0,-5} OPEN" -f $p)
            $openPorts += $p
        } else {
            Line ("  port {0,-5} -" -f $p)
        }
    }
    Line ""

    foreach ($p in $openPorts) {
        if ($p -in @(443, 8443, 4443, 8006, 9090)) {
            $cert = Get-Cert -T $t -P $p
            if ($cert) {
                Line ("  {0}:{1} certificate" -f $t, $p)
                Line ("      Subject : {0}" -f $cert.Subject)
                Line ("      Issuer  : {0}" -f $cert.Issuer)
            }
        }
        $st = Get-HttpStatus -T $t -P $p
        Line ("  {0}:{1} HTTP -> {2}" -f $t, $p, $st)
        Line ""
    }
    Line ""
}

Line "--- HOW TO READ THIS ----------------------------------------------"
Line "* 8443 OPEN and page says Ideco      -> you found the console."
Line "* 8443 CLOSED everywhere             -> console is restricted by subnet."
Line "                                        Re-run this script with VPN ON,"
Line "                                        then from a PC in the office LAN."
Line "* 443 returns 404 'error accessing site' -> that is Ideco's proxy page,"
Line "                                        not the console. Normal."
Line "* SocketException immediately         -> host/route unreachable from this"
Line "                                        segment (try with VPN ON)."
Line "=================================================================="
