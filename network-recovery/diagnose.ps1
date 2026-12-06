<#
    diagnose.ps1 — ДИАГНОСТИКА БЛОКИРОВКИ САЙТОВ
    Только чтение: смотрит настройки, делает DNS-запросы, проверяет TCP и HTTP.
    НИЧЕГО не меняет, пароли не трогает.

    Запуск (PowerShell, ВАЖНО — из папки, где лежит файл):
        powershell -ExecutionPolicy Bypass -File .\diagnose.ps1
        powershell -ExecutionPolicy Bypass -File .\diagnose.ps1 -Domains www.avito.ru,vk.com

    Совместимо с Windows PowerShell 5.1 (Windows 10/11 по умолчанию).
#>

param(
    [string[]]$Domains = @("www.avito.ru", "vk.com")
)

$ErrorActionPreference = "Continue"
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch {}

function Line { param($t = "") Write-Host $t }

# --- DNS-запрос к конкретному серверу через nslookup -------------------------
# nslookup есть везде и всегда работает, в отличие от Resolve-DnsName
# в старых сборках Windows PowerShell.
function Resolve-Via {
    param([string]$Name, [string]$Server)
    try {
        if ($Server) {
            $raw = & nslookup -type=A $Name $Server 2>&1 | Out-String
        } else {
            $raw = & nslookup -type=A $Name 2>&1 | Out-String
        }
    } catch {
        return "ОШИБКА ЗАПУСКА nslookup"
    }

    if ($raw -match "Non-existent|не удалось найти|NXDOMAIN") { return "NXDOMAIN (домен не найден)" }
    if ($raw -match "timed out|истекло|Истекло|timeout|no response|нет ответа") { return "ТАЙМАУТ (сервер не ответил)" }
    if ($raw -match "refused|отказано") { return "ОТКАЗ (refused)" }

    $ips = [regex]::Matches($raw, "\b(?:\d{1,3}\.){3}\d{1,3}\b") |
           ForEach-Object { $_.Value } |
           Where-Object { $_ -ne $Server } |
           Select-Object -Unique
    if (-not $ips) { return "НЕТ A-ЗАПИСИ" }
    return ($ips -join ", ")
}

function Is-Bad {
    param([string]$s)
    return ([string]::IsNullOrWhiteSpace($s) -or
            $s -match "0\.0\.0\.0|127\.0\.0\.1|НЕТ A|ОШИБКА|ТАЙМАУТ|ОТКАЗ|NXDOMAIN")
}

# --- Чтение сертификата: кто на самом деле отвечает на HTTPS -----------------
# Если issuer — не публичный УЦ (Let's Encrypt, DigiCert и т.п.), значит трафик
# перехватывают: корпоративный фильтр с SSL-инспекцией, прокси или VPN.
function Get-TlsCert {
    param([string]$Name, [int]$Port = 443, [int]$TimeoutMs = 8000)
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $iar = $client.BeginConnect($Name, $Port, $null, $null)
        if (-not $iar.AsyncWaitHandle.WaitOne($TimeoutMs, $false)) { return $null }
        $client.EndConnect($iar)

        $callback = [System.Net.Security.RemoteCertificateValidationCallback]{
            param($s, $c, $ch, $e) return $true
        }
        $ssl = New-Object System.Net.Security.SslStream($client.GetStream(), $false, $callback)
        $ssl.AuthenticateAsClient($Name)
        $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($ssl.RemoteCertificate)
        $info = [pscustomobject]@{
            Subject = $cert.Subject
            Issuer  = $cert.Issuer
            NotAfter = $cert.NotAfter
        }
        $ssl.Close()
        return $info
    } catch {
        return $null
    } finally {
        try { $client.Close() } catch {}
    }
}

# --- TCP-проверка: показывает, режется ли трафик файрволом/DPI ---------------
function Test-Tcp {
    param([string]$Name, [int]$Port = 443, [int]$TimeoutMs = 5000)
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $iar = $client.BeginConnect($Name, $Port, $null, $null)
        if ($iar.AsyncWaitHandle.WaitOne($TimeoutMs, $false)) {
            $client.EndConnect($iar)
            return "OK (соединение установлено)"
        } else {
            return "ТАЙМАУТ (пакеты не проходят)"
        }
    } catch {
        return ("СБРОС/ОШИБКА: " + $_.Exception.Message)
    } finally {
        try { $client.Close() } catch {}
    }
}

# --- HTTP-заголовки: ловит страницу блокировки и прокси ----------------------
function Get-HttpInfo {
    param([string]$Domain)
    $req = $null
    try {
        $req = [System.Net.HttpWebRequest]::Create("https://$Domain/")
        $req.Method = "HEAD"
        $req.Timeout = 8000
        $req.AllowAutoRedirect = $false
        $req.UserAgent = "Mozilla/5.0 (diagnostics)"
        $resp = $req.GetResponse()
        $out = "HTTP {0}   Server: {1}   Location: {2}" -f `
               [int]$resp.StatusCode, $resp.Headers["Server"], $resp.Headers["Location"]
        $resp.Close()
        return $out.Trim()
    } catch [System.Net.WebException] {
        if ($_.Exception.Response) {
            $r = $_.Exception.Response
            return ("HTTP {0}   Server: {1}   Location: {2}" -f `
                    [int]$r.StatusCode, $r.Headers["Server"], $r.Headers["Location"]).Trim()
        }
        return "ОШИБКА СЕТИ: $($_.Exception.Status) — $($_.Exception.Message)"
    } catch {
        return "ОШИБКА HTTP: $($_.Exception.Message)"
    } finally {
        if ($req) { try { $req.Abort() } catch {} }
    }
}

Line "=================================================================="
Line " ДИАГНОСТИКА БЛОКИРОВКИ САЙТОВ"
Line " Компьютер: $env:COMPUTERNAME   Пользователь: $env:USERNAME"
Line " Время: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
Line " PowerShell: $($PSVersionTable.PSVersion)"
Line "=================================================================="
Line

# --- 1. Сетевые настройки ----------------------------------------------------
Line "--- 1. СЕТЕВЫЕ НАСТРОЙКИ (DNS, шлюз) -------------------------------"
$gotCfg = $false
try {
    Get-NetIPConfiguration -ErrorAction Stop | Where-Object { $_.IPv4DefaultGateway -or $_.DNSServer } | ForEach-Object {
        $gotCfg = $true
        Line ("Интерфейс : {0}" -f $_.InterfaceAlias)
        $ips = ($_.IPv4Address.IPAddress -join ", ")
        Line ("  IPv4     : {0}" -f $ips)
        if ($_.IPv4DefaultGateway) { Line ("  Шлюз     : {0}" -f ($_.IPv4DefaultGateway.NextHop -join ", ")) }
        $dns = ($_.DNSServer | Where-Object { $_.AddressFamily -eq 2 } | Select-Object -ExpandProperty ServerAddresses) -join ", "
        Line ("  DNS      : {0}" -f $dns)
        Line ""
    }
} catch { }
if (-not $gotCfg) {
    Line "  (Get-NetIPConfiguration недоступен — вывод ipconfig /all)"
    ipconfig /all
}
Line

# --- 2. DNS-запросы ----------------------------------------------------------
Line "--- 2. DNS-ЗАПРОСЫ (системный / Google / Cloudflare) ----------------"
foreach ($d in $Domains) {
    $sys = Resolve-Via -Name $d
    $g   = Resolve-Via -Name $d -Server "8.8.8.8"
    $c   = Resolve-Via -Name $d -Server "1.1.1.1"
    Line ("  {0}" -f $d)
    Line ("      системный DNS : {0}" -f $sys)
    Line ("      8.8.8.8       : {0}" -f $g)
    Line ("      1.1.1.1       : {0}" -f $c)
    Line ""
}
Line

# --- 2b. VPN / туннели -------------------------------------------------------
Line "--- 2b. VPN И ТУННЕЛИ (всё, что перехватывает трафик) ---------------"
$vpnFound = $false
try {
    Get-NetAdapter -ErrorAction Stop | Where-Object { $_.Status -eq "Up" } | ForEach-Object {
        $desc = $_.InterfaceDescription
        $ifDesc = $_.Name
        if ($desc -match "TAP|TUN|VPN|WireGuard|OpenVPN|WAN Miniport|Happ|Wireguard|Tailscale|ZeroTier|Nord|Proton|ExpressVPN" -or
            $ifDesc -match "TAP|TUN|VPN|happ") {
            $vpnFound = $true
            Line ("  [VPN] {0} — {1}  (status: {2})" -f $ifDesc, $desc, $_.Status)
        }
    }
} catch { }
try {
    Get-NetIPConfiguration -ErrorAction Stop | ForEach-Object {
        $addr = ($_.IPv4Address.IPAddress -join ", ")
        if ($addr -match "^(127\.|169\.254\.)") { return }
        if ($_.InterfaceAlias -match "TAP|TUN|VPN|happ|WireGuard|utun") {
            $vpnFound = $true
            Line ("  [маршрут] {0}  IPv4: {1}  Шлюз: {2}" -f $_.InterfaceAlias, $addr, ($_.IPv4DefaultGateway.NextHop -join ", "))
        }
    }
} catch { }
if (-not $vpnFound) { Line "  Активных VPN-интерфейсов не обнаружено." }
Line

# --- 2c. Сертификат HTTPS (кто отвечает на самом деле) ----------------------
Line "--- 2c. СЕРТИФИКАТ САЙТА (признак SSL-инспекции) ------------------"
foreach ($d in $Domains) {
    $cert = Get-TlsCert -Name $d
    if ($null -eq $cert) {
        Line ("  {0,-24} не удалось прочитать сертификат (соединение не установлено)" -f $d)
    } else {
        Line ("  {0}" -f $d)
        Line ("      Subject : {0}" -f $cert.Subject)
        Line ("      Issuer  : {0}" -f $cert.Issuer)
        Line ("      Действителен до: {0}" -f $cert.NotAfter)
    }
}
Line

# --- 3. TCP 443 --------------------------------------------------------------
Line "--- 3. СОЕДИНЕНИЕ НА ПОРТ 443 (файрвол / DPI) ----------------------"
foreach ($d in $Domains) {
    Line ("  {0,-24} {1}" -f $d, (Test-Tcp -Name $d -Port 443))
}
Line

# --- 4. HTTP-ответ -----------------------------------------------------------
Line "--- 4. ОТВЕТ HTTP (страница блокировки / прокси / DPI) -------------"
foreach ($d in $Domains) {
    Line ("  {0,-24} {1}" -f $d, (Get-HttpInfo -Domain $d))
}
Line

# --- 5. Вердикт --------------------------------------------------------------
Line "--- 5. ВЕРДИКТ -----------------------------------------------------"
foreach ($d in $Domains) {
    $sys  = Resolve-Via -Name $d
    $ext  = Resolve-Via -Name $d -Server "8.8.8.8"
    $tcp  = Test-Tcp -Name $d -Port 443
    $sysBad = Is-Bad $sys
    $extBad = Is-Bad $ext

    Line ("Домен: {0}" -f $d)
    if ($extBad) {
        Line "  -> Внешний DNS не отвечает на этот домен. Либо домена не существует,"
        Line "     либо режется весь исходящий DNS. Проверьте имя (без https://)."
    }
    elseif ($sysBad -and (-not $extBad)) {
        Line "  -> БЛОКИРОВКА НА DNS. Системный DNS отдаёт ложный/пустой ответ,"
        Line "     публичный (8.8.8.8) — правильный адрес."
        Line "     Обход на этом ПК: DNS -> 8.8.8.8 / 1.1.1.1, затем ipconfig /flushdns."
        Line "     Снятие для всей сети: нужен доступ к DNS-серверу."
    }
    elseif ($tcp -match "ТАЙМАУТ|СБРОС|ОШИБКА") {
        Line "  -> БЛОКИРОВКА НЕ В DNS. DNS отдаёт верный адрес, но TCP-соединение"
        Line "     на 443 не устанавливается: файрвол/DPI режет по IP или по имени (SNI)."
        Line "     Смена DNS НЕ поможет. Нужно правило в файрволе — доступ к шлюзу."
    }
    else {
        Line "  -> DNS и TCP в порядке. Если браузер не открывает — смотрите раздел 4:"
        Line "     код ответа и заголовок Server укажут на прокси или заглушку фильтра."
    }
    Line ""
}

Line "--- 6. ЧТО ПРИСЛАТЬ ------------------------------------------------"
Line "  Весь вывод этого скрипта + ответ: какие ещё сайты не открываются."
Line "  Скрипт ничего не меняет и пароли не подбирает — только диагностика."
Line "=================================================================="
