# Regle l'IP du Pi (et si besoin le Wi-Fi) dans le firmware ESP32, puis rappelle comment flasher.
# A lancer SUR LE PC (PowerShell), PAS sur le Pi.
#
#   .\set_firmware_target.ps1 -PiIp 10.224.145.51
#   .\set_firmware_target.ps1 -PiIp 10.224.145.51 -WifiSsid "Android" -WifiPass "11111111"
#
param(
  [Parameter(Mandatory=$true)][string]$PiIp,
  [string]$WifiSsid,
  [string]$WifiPass
)
$ErrorActionPreference = "Stop"
$fw = Join-Path $PSScriptRoot "..\Nader\HW3\esp32_smartlock\main\smartlock.c"
$fw = (Resolve-Path $fw).Path
Write-Host "Firmware : $fw"

$txt = Get-Content -Raw -Encoding UTF8 $fw

# IP du Pi
$txt = [regex]::Replace($txt, '(#define\s+PI_IP\s+)"[^"]*"', ('${1}"' + $PiIp + '"'))
Write-Host "PI_IP     -> $PiIp"

# Wi-Fi (optionnel)
if ($WifiSsid) {
  $txt = [regex]::Replace($txt, '(#define\s+WIFI_SSID\s+)"[^"]*"', ('${1}"' + $WifiSsid + '"'))
  Write-Host "WIFI_SSID -> $WifiSsid"
}
if ($WifiPass) {
  $txt = [regex]::Replace($txt, '(#define\s+WIFI_PASS\s+)"[^"]*"', ('${1}"' + $WifiPass + '"'))
  Write-Host "WIFI_PASS -> (modifie)"
}

[System.IO.File]::WriteAllText($fw, $txt, (New-Object System.Text.UTF8Encoding($false)))
Write-Host ""
Write-Host "OK. Valeurs ecrites dans le firmware. Verification :"
Select-String -Path $fw -Pattern 'define PI_IP|define WIFI_SSID|define WIFI_PASS' | ForEach-Object { "   " + $_.Line.Trim() }
Write-Host ""
Write-Host "Maintenant, dans le terminal ESP-IDF :"
Write-Host "   cd `"$(Split-Path (Split-Path $fw))`""
Write-Host "   idf.py fullclean"
Write-Host "   idf.py build"
Write-Host "   idf.py -p COM5 flash monitor      # remplace COM5 par ton port"
