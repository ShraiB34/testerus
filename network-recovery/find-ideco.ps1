<#
    find-ideco.ps1 - FIND THE IDECO UTM SERVER ON THE LOCAL NETWORK

    Checks local adapters, gateways and DNS servers, tests the ports Ideco
    usually listens on (8443 = web console, 443, 80, 8080, 3128) and reads
    the TLS certificate from open TLS ports. If the certificate issuer says
    "Ideco", the address found IS the Ideco server.

    Read-only. Changes nothing. No passwords, no brute force, no port sweep.

    Usage:
        powershell -ExecutionPolicy Bypass -File .\find-ideco.ps1
#>

param(
    [int[]]$Ports = @(8443, 443, 80, 8080, 3128)
)

$ErrorActionPreference = "Continue"
# ASCII-only output on purpose: avoids console codepage garbling on RU Windows.

function Line { param($t = "") Write-Host $t }

function Test-Port {
    param([string]$Target, [int]$Port, [int]$TimeoutMs = 1500)
    $c = New-Object System.Net.Sockets.TcpClient
    try {
        $iar = $c.BeginConnect($Target, $Port, $null, $null)
        if ($iar.AsyncWaitHandle.WaitOne($TimeoutMs, $false)) {
            $c.EndConnect($iar)
            return $true
        }
        return $false
    } catch {
        return $false
    } finally {
        try { $c.Close() } catch {}
    }
}

function Get-CertInfo {
    param([string]$Target, [int]$Port = 443, [int]$TimeoutMs = 3000)
    $c = New-Object System.Net.Sockets.TcpClient
    try {
        $iar = $c.BeginConnect($Target, $Port, $null, $null)
        if (-not $iar.AsyncWaitHandle.WaitOne($TimeoutMs, $false)) { return $null }
        $c.EndConnect($iar)
        $cb = [System.Net.Security.RemoteCertificateValidationCallback]{
            param($s, $cert, $chain, $errors) return $true
        }
        $ssl = New-Object System.Net.Security.SslStream($c.GetStream(), $false, $cb)
        $ssl.AuthenticateAsClient("diagnostics.local")
        $x = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($ssl.RemoteCertificate)
        $o = [pscustomobject]@{ Subject = $x.Subject; Issuer = $x.Issuer }
        $ssl.Close()
        return $o
    } catch {
        return $null
    } finally {
        try { $c.Close() } catch {}
    }
}

Line "=================================================================="
Line " FIND IDECO UTM SERVER"
Line " Host: $env:COMPUTERNAME   User: $env:USERNAME"
Line " Time: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
Line "=================================================================="
Line

# --- 1. Adapters, gateways, DNS ---------------------------------------------
Line "--- 1. ADAPTERS / GATEWAYS / DNS -----------------------------------"
$candidates = New-Object System.Collections.ArrayList

try {
    Get-NetIPConfiguration -ErrorAction Stop | ForEach-Object {
        $alias = $_.InterfaceAlias
        $desc  = $_.InterfaceDescription
        $ip    = ($_.IPv4Address.IPAddress -join ", ")
        $gw    = ($_.IPv4DefaultGateway.NextHop -join ", ")
        $dnsAddrs = $_.DNSServer | Where-Object { $_.AddressFamily -eq 2 } | Select-Object -ExpandProperty ServerAddresses
        $dns   = ($dnsAddrs -join ", ")

        Line ("Adapter : {0}" -f $alias)
        Line ("  Desc  : {0}" -f $desc)
        Line ("  IPv4  : {0}" -f $ip)
        Line ("  Gw    : {0}" -f $gw)
        Line ("  DNS   : {0}" -f $dns)

        foreach ($g in @($gw) -split ",\s*") {
            if ($g -and $g -notmatch "^(0\.0\.0\.0|127\.)" -and -not $candidates.Contains($g)) {
                [void]$candidates.Add($g)
            }
        }
        foreach ($d in @($dns) -split ",\s*") {
            if ($d -and $d -notmatch "^(0\.0\.0\.0|127\.|1\.1\.1\.1|8\.8\.8\.8|9\.9\.9\.9|77\.88\.8\.8)") {
                if (-not $candidates.Contains($d)) { [void]$candidates.Add($d) }
            }
        }
        Line ""
    }
} catch {
    Line "  Get-NetIPConfiguration failed, using ipconfig"
    ipconfig
}
Line

# NOTE: 1.1.1.1 / 8.8.8.8 / public resolvers are skipped on purpose -
# they are the VPN's DNS, never the office gateway.

if ($candidates.Count -eq 0) {
    Line "No local gateway/DNS candidates found."
    Line "Run 'ipconfig /all' and check the Default Gateway of your physical adapter."
    return
}

Line "--- 2. CANDIDATES ------------------------------------------------"
Line ($candidates -join ", ")
Line

# --- 3. Ports ---------------------------------------------------------------
Line "--- 3. PORT CHECK -------------------------------------------------"
Line ("{0,-16} {1}" -f "Host", ("Ports: " + ($Ports -join " ")))
$open = @()
foreach ($h in $candidates) {
    $line = "{0,-16} " -f $h
    $anyOpen = $false
    foreach ($p in $Ports) {
        if (Test-Port -Target $h -Port $p) {
            $line += ("{0}=OPEN  " -f $p)
            $anyOpen = $true
            $open += [pscustomobject]@{ Host = $h; Port = $p }
        } else {
            $line += ("{0}=-     " -f $p)
        }
    }
    Line $line
}
Line

# --- 4. Certificates --------------------------------------------------------
Line "--- 4. TLS CERTIFICATES (who answers) -----------------------------"
$idecoFound = @()
if ($open.Count -eq 0) {
    Line "  No open ports on candidates."
} else {
    foreach ($o in $open) {
        if ($o.Port -notin @(443, 8443)) { continue }
        $ci = Get-CertInfo -Target $o.Host -Port $o.Port
        if ($null -eq $ci) {
            Line ("  {0}:{1} - TLS handshake failed" -f $o.Host, $o.Port)
            continue
        }
        Line ("  {0}:{1}" -f $o.Host, $o.Port)
        Line ("      Subject : {0}" -f $ci.Subject)
        Line ("      Issuer  : {0}" -f $ci.Issuer)
        if ($ci.Subject -match "Ideco" -or $ci.Issuer -match "Ideco") {
            Line "      >>> THIS IS IDECO <<<"
            $idecoFound += "$($o.Host):$($o.Port)"
        }
        Line ""
    }
}

# --- 5. Verdict -------------------------------------------------------------
Line "--- 5. RESULT -----------------------------------------------------"
if ($idecoFound.Count -gt 0) {
    Line ("Ideco found at: " + ($idecoFound -join ", "))
    Line "Open this in a browser (accept the certificate warning):"
    foreach ($a in $idecoFound) { Line ("   https://" + $a + "/") }
    Line ""
    Line "If the login page appears, you found the device that holds the block lists."
    Line "Next: admin password. See ideco-utm.md -> password recovery."
} else {
    Line "Ideco was not confirmed on the local gateways."
    Line "Possible reasons:"
    Line "  - Ideco sits deeper in the network (behind another router)"
    Line "  - You are on VPN and the physical adapter has no office gateway"
    Line "  - Ideco runs as a virtual machine on a hypervisor"
    Line ""
    Line "Try next:"
    Line "  ipconfig /all      -> look at the PHYSICAL adapter gateway"
    Line "  arp -a             -> list of devices the PC has seen"
    Line "  tracert 8.8.8.8    -> first hops show the real gateway path"
}
Line "=================================================================="
