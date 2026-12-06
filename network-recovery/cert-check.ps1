<#
    cert-check.ps1 — КТО НА САМОМ ДЕЛЕ ОТВЕЧАЕТ НА HTTPS

    Показывает, какой удостоверяющий центр (Issuer) подписал сертификат сайта.
    Это отвечает на вопрос: трафик перехватывают (SSL-инспекция / прокси / VPN)
    или проблема в отсутствующем корневом сертификате.

    Запуск:
        powershell -ExecutionPolicy Bypass -File .\cert-check.ps1
        powershell -ExecutionPolicy Bypass -File .\cert-check.ps1 -Domains www.avito.ru,vk.com

    Только чтение. Ничего не меняет, сертификаты не устанавливает.
#>

param(
    [string[]]$Domains = @("www.avito.ru", "vk.com")
)

$ErrorActionPreference = "Continue"
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch {}

function Line { param($t = "") Write-Host $t }

# Доверенные публичные УЦ: если Issuer из этого списка — сертификат настоящий.
$publicCAs = @(
    "Let's Encrypt", "ISRG", "DigiCert", "GlobalSign", "Sectigo", "Comodo",
    "GeoTrust", "Thawte", "RapidSSL", "Entrust", "Amazon", "Google Trust Services",
    "Microsoft", "ZeroSSL", "Buypass", "Certum", "Actalis", "HARICA", "GoDaddy",
    "Starfield", "Baltimore", "USERTrust", "AAA Certificate", "QuoVadis"
)

# Признаки российского национального УЦ (НУЦ Минцифры) — это НЕ перехват.
$ruCA = @("Russian Trusted", "Минцифры", "НУЦ", "The Ministry of Digital Development")

Line "=================================================================="
Line " ПРОВЕРКА СЕРТИФИКАТОВ (кто отвечает на HTTPS)"
Line " Компьютер: $env:COMPUTERNAME   Время: $(Get-Date -Format 'HH:mm:ss')"
Line "=================================================================="
Line

# Разрешаем соединение даже с недоверенным сертификатом — иначе не прочитать.
[System.Net.ServicePointManager]::ServerCertificateValidationCallback = { $true }
try {
    [System.Net.ServicePointManager]::SecurityProtocol = `
        [System.Net.SecurityProtocolType]::Tls12 -bor [System.Net.SecurityProtocolType]::Tls11
} catch {}

foreach ($d in $Domains) {
    Line ("Домен: {0}" -f $d)
    $req = $null
    try {
        $req = [System.Net.HttpWebRequest]::Create("https://$d/")
        $req.Method = "HEAD"
        $req.Timeout = 10000
        $req.AllowAutoRedirect = $false
        $req.UserAgent = "Mozilla/5.0 (diagnostics)"

        $resp = $req.GetResponse()
        $rawCert = $req.ServicePoint.Certificate

        if ($null -eq $rawCert) {
            Line "  Сертификат не получен (соединение не установлено)."
        } else {
            $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($rawCert)
            Line ("  Subject : {0}" -f $cert.Subject)
            Line ("  Issuer  : {0}" -f $cert.Issuer)
            Line ("  Годен до: {0}" -f $cert.NotAfter)

            $issuerText = $cert.Issuer
            $isPublic = $false
            foreach ($ca in $publicCAs) {
                if ($issuerText -match [regex]::Escape($ca)) { $isPublic = $true; break }
            }
            $isRu = $false
            foreach ($ca in $ruCA) {
                if ($issuerText -match [regex]::Escape($ca)) { $isRu = $true; break }
            }

            if ($isPublic) {
                Line "  -> Сертификат настоящий, выдан публичным УЦ. Перехвата нет."
            } elseif ($isRu) {
                Line "  -> Сертификат российского НУЦ (Минцифры). Это НЕ перехват и НЕ блокировка:"
                Line "     на компьютере просто не установлен корневой сертификат этого УЦ."
                Line "     Microsoft не распространяет его через обновления Windows."
            } else {
                Line "  -> НЕ ПУБЛИЧНЫЙ УЦ. Это признак перехвата HTTPS:"
                Line "     корпоративный фильтр с SSL-инспекцией, прокси или VPN."
                Line "     Название в Issuer обычно и есть виновник."
            }
        }
        $resp.Close()
    } catch [System.Net.WebException] {
        if ($_.Exception.Response) {
            Line ("  HTTP {0} — сертификат прочитать не удалось" -f [int]$_.Exception.Response.StatusCode)
        } else {
            Line ("  ОШИБКА СЕТИ: {0}" -f $_.Exception.Message)
        }
    } catch {
        Line ("  ОШИБКА: {0}" -f $_.Exception.Message)
    } finally {
        if ($req) { try { $req.Abort() } catch {} }
    }
    Line ""
}

Line "--- ЧТО ДАЛЬШЕ ------------------------------------------------------"
Line "  1) Issuer = публичный УЦ        -> с сертификатом всё в порядке."
Line "  2) Issuer = Минцифры / НУЦ      -> установить корневой сертификат НУЦ"
Line "                                    (сайт gosuslugi.ru -> инструкция),"
Line "                                    это не блокировка."
Line "  3) Issuer = незнакомое имя      -> SSL-инспекция на шлюзе/VPN."
Line "                                    Пришлите название из Issuer."
Line "=================================================================="
