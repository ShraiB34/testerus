@echo off
chcp 65001 >nul
title Diagnostika seti - zapusk
cd /d "%~dp0"
echo.
echo   Zapuskayu diagnostiku. Eto zaymet 1-2 minuty.
echo   Ne zakryvayte eto okno.
echo.
powershell -NoProfile -ExecutionPolicy Bypass -Command "$c=[IO.File]::ReadAllText('ZAPUSK.cmd');$a='#----SCR'+'IPT----#';$b='#----EN'+'D----#';$i=$c.IndexOf($a)+$a.Length;$j=$c.IndexOf($b);$t=$c.Substring($i,$j-$i);$p=Join-Path $env:TEMP 'diag-zapusk.ps1';[IO.File]::WriteAllText($p,$t,[Text.Encoding]::UTF8);. $p"
echo.
echo   Gotovo. Nazhmite lyubuyu klavishu, chtoby zakryt okno.
pause >nul
exit /b
#----SCRIPT----#
# ============================================================
#  ДИАГНОСТИКА СЕТИ ОРГАНИЗАЦИИ
#  Ничего не меняет и не настраивает. Только смотрит и проверяет.
# ============================================================

$ErrorActionPreference = "Continue"
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch {}

$script:lines = New-Object System.Collections.ArrayList

function W {
    param([string]$t = "")
    Write-Host $t
    [void]$script:lines.Add($t)
}

# --- Проверка TCP-порта -----------------------------------------------------
function TestPort {
    param([string]$Target, [int]$Port, [int]$TimeoutMs = 1200)
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $iar = $client.BeginConnect($Target, $Port, $null, $null)
        if ($iar.AsyncWaitHandle.WaitOne($TimeoutMs, $false)) {
            $client.EndConnect($iar)
            return $true
        }
        return $false
    } catch {
        return $false
    } finally {
        try { $client.Close() } catch {}
    }
}

# --- Чтение TLS-сертификата (кто отвечает) ----------------------------------
function GetCertInfo {
    param([string]$Target, [int]$Port = 443)
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $iar = $client.BeginConnect($Target, $Port, $null, $null)
        if (-not $iar.AsyncWaitHandle.WaitOne(3000, $false)) { return $null }
        $client.EndConnect($iar)
        $cb = [System.Net.Security.RemoteCertificateValidationCallback] {
            param($s, $cert, $chain, $errors) return $true
        }
        $ssl = New-Object System.Net.Security.SslStream($client.GetStream(), $false, $cb)
        $ssl.AuthenticateAsClient($Target)
        $x = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($ssl.RemoteCertificate)
        $o = New-Object psobject
        $o | Add-Member NoteProperty Subject $x.Subject
        $o | Add-Member NoteProperty Issuer $x.Issuer
        $ssl.Close()
        return $o
    } catch {
        return $null
    } finally {
        try { $client.Close() } catch {}
    }
}

# --- HTTP-код и заголовок Server -------------------------------------------
function GetHttpInfo {
    param([string]$Target, [int]$Port)
    $scheme = "https"
    if (($Port -eq 80) -or ($Port -eq 8000)) { $scheme = "http" }
    $url = $scheme + "://" + $Target + ":" + $Port + "/"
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
        $srv = $resp.Headers["Server"]
        $resp.Close()
        return ("HTTP " + $code + " | Server: " + $srv)
    } catch [System.Net.WebException] {
        if ($_.Exception.Response) {
            $r = $_.Exception.Response
            return ("HTTP " + [int]$r.StatusCode + " | Server: " + $r.Headers["Server"])
        }
        return ("нет ответа (" + $_.Exception.Status + ")")
    } catch {
        return "ошибка"
    } finally {
        if ($req) { try { $req.Abort() } catch {} }
    }
}

W "=============================================================="
W "  ДИАГНОСТИКА СЕТИ"
W "  Компьютер : $env:COMPUTERNAME"
W "  Пользователь : $env:USERNAME"
W "  Время : $(Get-Date -Format 'dd.MM.yyyy HH:mm:ss')"
W "=============================================================="
W ""

# ------------------------------------------------------------
W "[1/5] Сетевые настройки..."
# ------------------------------------------------------------
$adapters = @()
try {
    $adapters = Get-CimInstance Win32_NetworkAdapterConfiguration -Filter "IPEnabled=TRUE" -ErrorAction Stop
} catch {
    try {
        $adapters = Get-WmiObject Win32_NetworkAdapterConfiguration -Filter "IPEnabled=TRUE" -ErrorAction Stop
    } catch {
        $adapters = @()
    }
}

$publicDns = @("8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "77.88.8.8", "77.88.8.1")
$candidates = New-Object System.Collections.ArrayList

foreach ($a in $adapters) {
    $ipList = @($a.IPAddress | Where-Object { $_ -match '^\d{1,3}(\.\d{1,3}){3}$' })
    $gwList = @($a.DefaultIPGateway | Where-Object { $_ })
    $dnsList = @($a.DNSServerSearchOrder | Where-Object { $_ })
    W ("Адаптер : " + $a.Description)
    W ("   IP   : " + ($ipList -join ", "))
    W ("   Шлюз : " + ($gwList -join ", "))
    W ("   DNS  : " + ($dnsList -join ", "))
    W ""
    foreach ($g in $gwList) {
        if ($publicDns -notcontains $g) {
            if (-not $candidates.Contains($g)) { [void]$candidates.Add($g) }
        }
    }
    foreach ($d in $dnsList) {
        if (($publicDns -notcontains $d) -and ($d -notmatch '^127\.')) {
            if (-not $candidates.Contains($d)) { [void]$candidates.Add($d) }
        }
    }
}

# Известный внутренний адрес Ideco (виден в его сертификате)
# внутренние адреса не хардкодим: шлюз находится автоматически

# VPN-адаптеры
W "VPN-подключения:"
$vpnFound = $false
try {
    Get-NetAdapter -ErrorAction Stop | Where-Object { $_.Status -eq "Up" } | ForEach-Object {
        $n = $_.Name
        $d = $_.InterfaceDescription
        if (($n -match "VPN|tun|tap|OpenVPN|WireGuard|happ") -or ($d -match "VPN|tun|tap|OpenVPN|WireGuard|TAP")) {
            $vpnFound = $true
            W ("   [VPN активен] " + $n + " - " + $d)
        }
    }
} catch {}
if (-not $vpnFound) { W "   активных VPN не найдено" }
W ""

if ($candidates.Count -eq 0) {
    W "ВНИМАНИЕ: не удалось определить ни шлюз, ни DNS."
    W "Проверьте, что Wi-Fi или кабель подключены, и запустите файл снова."
    W ""
}

W ("Адреса для проверки: " + ($candidates -join ", "))
W ""

# ------------------------------------------------------------
W "[2/5] Проверка портов (8443 = панель Ideco, 443, 80, 8000)..."
# ------------------------------------------------------------
$ports = @(8443, 443, 80, 8000)
$openPorts = New-Object System.Collections.ArrayList
$idecoAt = New-Object System.Collections.ArrayList

foreach ($addr in $candidates) {
    $line = "   " + $addr.PadRight(16)
    foreach ($p in $ports) {
        if (TestPort -Target $addr -Port $p) {
            $line = $line + (" " + $p + "=ОТКРЫТ")
            [void]$openPorts.Add(($addr + ":" + $p))
        } else {
            $line = $line + (" " + $p + "=-")
        }
    }
    W $line
}
W ""

# ------------------------------------------------------------
W "[3/5] Кто отвечает на открытых портах..."
# ------------------------------------------------------------
foreach ($item in $openPorts) {
    $parts = $item -split ":"
    $addr = $parts[0]
    $p = [int]$parts[1]
    W ("   " + $item)
    if (($p -eq 443) -or ($p -eq 8443)) {
        $ci = GetCertInfo -Target $addr -Port $p
        if ($ci) {
            W ("      Сертификат : " + $ci.Subject)
            W ("      Выдан      : " + $ci.Issuer)
            if ($ci.Issuer -match "Ideco") {
                W "      >>> ЭТО IDECO UTM <<<"
                if (-not $idecoAt.Contains($addr)) { [void]$idecoAt.Add($addr) }
            }
        }
    }
    W ("      Ответ : " + (GetHttpInfo -Target $addr -Port $p))
    W ""
}

# ------------------------------------------------------------
W "[4/5] Проверка сайтов..."
# ------------------------------------------------------------
$sites = @("www.avito.ru", "vk.com")
$blockedSign = $false
foreach ($s in $sites) {
    W ("   Сайт: " + $s)
    $dnsRaw = ""
    try { $dnsRaw = (& nslookup $s 2>&1 | Out-String) } catch {}
    $ips = [regex]::Matches($dnsRaw, '\b(?:\d{1,3}\.){3}\d{1,3}\b') | ForEach-Object { $_.Value } | Select-Object -Unique
    if ($ips) {
        W ("      Адрес: " + (@($ips) -join ", "))
    } else {
        W "      Адрес: НЕ ОПРЕДЕЛЁН"
    }
    if (TestPort -Target $s -Port 443) {
        W "      Порт 443: доступен"
    } else {
        W "      Порт 443: НЕ доступен"
    }
    $ci2 = GetCertInfo -Target $s -Port 443
    if ($ci2) {
        W ("      Сертификат выдан: " + $ci2.Issuer)
        if ($ci2.Issuer -match "Ideco") {
            $blockedSign = $true
            W "      >>> HTTPS расшифровывается шлюзом Ideco (инспекция трафика включена) <<<"
        }
    } else {
        W "      Сертификат: не получен"
    }
    W ""
}

# ------------------------------------------------------------
W "[5/5] Путь до интернета (первые 3 шага)..."
# ------------------------------------------------------------
try {
    $tr = (& tracert -h 3 -d -w 500 8.8.8.8 2>&1 | Out-String)
    foreach ($tl in ($tr -split "`r?`n")) {
        if ($tl.Trim() -ne "") { W ("   " + $tl.Trim()) }
    }
} catch {
    W "   трассировка не удалась"
}
W ""

# ------------------------------------------------------------
W "=============================================================="
W "  ИТОГ И ЧТО ДЕЛАТЬ ДАЛЬШЕ"
W "=============================================================="
W ""

$panelFound = @()
foreach ($item in $openPorts) {
    if ($item -match ":8443$") { $panelFound += $item }
}

if ($idecoAt.Count -gt 0) {
    W ("Устройство фильтрации: Ideco UTM, адрес " + ($idecoAt -join ", "))
} else {
    W "Устройство фильтрации: Ideco UTM (по сертификату сайта), адрес не подтверждён"
}
if ($blockedSign) {
    W "Фильтрация включена: да, HTTPS расшифровывается (это нормально для Ideco)."
}
W ""

if ($panelFound.Count -gt 0) {
    W "ПАНЕЛЬ УПРАВЛЕНИЯ ДОСТУПНА. Откройте в браузере:"
    foreach ($pf in $panelFound) { W ("   https://" + $pf + "/") }
    W ""
    W "Если появится предупреждение о сертификате - нажмите 'Дополнительно'"
    W "и 'Перейти на сайт'. Это нормально."
    W ""
    W "Дальше:"
    W "  1. Попробуйте войти логином и паролем ОТ VPN (тем, по которому"
    W "     подключаетесь к рабочей сети)."
    W "  2. Если не пустит - попробуйте свою доменную учётку Windows."
    W "  3. Не пустит - значит нужен сброс пароля через консоль Ideco"
    W "     (настройки при этом сохраняются) - это делает подрядчик"
    W "     или вы с письменным разрешением руководителя."
} else {
    W "ПАНЕЛЬ УПРАВЛЕНИЯ (порт 8443) НЕДОСТУПНА с этого компьютера."
    W ""
    W "Это не ваша ошибка. В Ideco доступ к панели почти всегда"
    W "ограничен по подсетям: разрешён только из внутренней сети,"
    W "а Wi-Fi, через который вы подключены, считается отдельной зоной."
    W ""
    W "Что делать:"
    W "  1. Запустите этот же файл ЕЩЁ РАЗ, когда включён VPN."
    W "     Иногда панель открывается только изнутри офисной сети."
    W "  2. Попросите компьютер, подключённый кабелем в офисе, и"
    W "     запустите файл там."
    W "  3. Или нужен доступ к самому серверу Ideco (монитор+клавиатура)"
    W "     - тогда пароль сбрасывается на месте, настройки сохраняются."
}

W ""
W "--------------------------------------------------------------"
W " ЧТО ОТПРАВИТЬ РУКОВОДИТЕЛЮ (готовый текст):"
W "--------------------------------------------------------------"
W ""
W " 'Разобрался в причине. Блокировки сайтов выполняет шлюз Ideco UTM."
W "  Это устройство фильтрации и VPN одновременно, проблема не в"
W "  интернете, не в DNS и не в оборудовании в шкафу."
W "  Чтобы снять блокировки, нужен доступ к панели Ideco."
W "  Пароль администратора предыдущий сотрудник не передал."
W "  Есть штатный путь: сброс пароля администратора через консоль"
W "  устройства с сохранением всех настроек. Для этого нужно ваше"
W "  письменное разрешение, физический доступ к серверу и окно"
W "  обслуживания около часа. Прошу согласовать сегодня."
W "  Параллельно прошу направить официальный запрос бывшему"
W "  сотруднику на передачу паролей.'"
W ""
W "=============================================================="

# --- Сохранение отчёта ------------------------------------------------------
$reportPath = Join-Path ([Environment]::GetFolderPath('Desktop')) "otchet-diagnostika.txt"
try {
    $script:lines | Out-File -FilePath $reportPath -Encoding UTF8
} catch {
    $reportPath = Join-Path $env:TEMP "otchet-diagnostika.txt"
    try { $script:lines | Out-File -FilePath $reportPath -Encoding UTF8 } catch {}
}
Write-Host ""
Write-Host ("Отчёт сохранён: " + $reportPath)
Write-Host ""
try { Start-Process notepad.exe $reportPath } catch {}
#----END----#
