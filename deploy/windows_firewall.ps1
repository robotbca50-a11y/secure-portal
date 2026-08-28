# Windows Firewall hardening untuk mesin PORTAL SMBS.
#
# Prinsip DEFAULT-DENY: semua koneksi MASUK ditolak, kecuali port yang
# di-allowlist eksplisit. Jalankan sebagai Administrator.
#
# Cara pakai:
#   powershell -ExecutionPolicy Bypass -File .\windows_firewall.ps1 -Ports "443,80"
#
# Opsional:
#   -RdpPort 3389      : izinkan RDP admin untuk IP yang diberikan via -AdminIPs
#   -AdminIPs 1.2.3.4  : batasi RDP/SSH hanya ke IP kantor (dipisah koma)
#
# PERINGATAN: ini mengganti profil Private/Public/Domain ke default-deny.
# Jika salah memblokir, SSH/RDP Anda putus. Uji dari sesi yang aman dulu.

param(
    [string]$Ports = "443,80",
    [int]$RdpPort = 3389,
    [string]$AdminIPs = ""
)

$ErrorActionPreference = "Stop"
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $admin.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Jalankan PowerShell sebagai Administrator."
}

Write-Host "Mengaktifkan dan menolak semua inbound baru..." -ForegroundColor Yellow
Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True -DefaultInboundAction Block -DefaultOutboundAction Allow
Set-NetFirewallProfile -Profile Domain,Private,Public -LogFileName "$env:WINDIR\System32\LogFiles\Firewall\pfirewall.log" -LogBlocked True -LogMaxSize 16384

# Hapus rule legacy supaya tidak dobel.
Get-NetFirewallRule -PolicyStore ActiveStore -ErrorAction SilentlyContinue |
    Where-Object { $_.DisplayName -like "*PORTAL SMBS*" } |
    Remove-NetFirewallRule -ErrorAction SilentlyContinue

# Buka port web utama.
New-NetFirewallRule -DisplayName "PORTAL SMBS - Web" -Direction Inbound -Protocol TCP -LocalPort $Ports -Action Allow | Out-Null

if ($AdminIPs) {
    $ipList = (($AdminIPs -replace '\s','').Split(',') | Where-Object { $_ })
    New-NetFirewallRule -DisplayName "PORTAL SMBS - RDP (IP kantor)" -Direction Inbound -Protocol TCP -LocalPort $RdpPort -RemoteAddress $ipList -Action Allow | Out-Null
    New-NetFirewallRule -DisplayName "PORTAL SMBS - SSH (IP kantor)" -Direction Inbound -Protocol TCP -LocalPort 22 -RemoteAddress $ipList -Action Allow | Out-Null
}

Write-Host "Selesai. Port yang dibuka: $Ports (semua lainnya: Blocked)." -ForegroundColor Green
Write-Host "Cek cepat:" -ForegroundColor Cyan
Get-NetFirewallRule | Where-Object { $_.DisplayName -like "*PORTAL SMBS*" } | Format-Table DisplayName,Enabled,Action -AutoSize
Write-Host "Log firewall: $env:WINDIR\System32\LogFiles\Firewall\pfirewall.log"