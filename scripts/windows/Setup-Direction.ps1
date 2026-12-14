#Requires -RunAsAdministrator
param(
  [string]$Path  = "C:\Direction",
  [string]$Group = "Direction",
  [string]$User  = "dg",
  [string]$Dns   = "192.168.56.10"
)
$ErrorActionPreference = "Stop"
$admins = (New-Object Security.Principal.SecurityIdentifier "S-1-5-32-544").Translate([Security.Principal.NTAccount]).Value

Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force
Set-SmbServerConfiguration -RequireSecuritySignature $true -Force

if (-not (Get-LocalGroup -Name $Group -ErrorAction SilentlyContinue)) {
  New-LocalGroup -Name $Group -Description "Direction SMARTTECH" | Out-Null
}
if (-not (Get-LocalUser -Name $User -ErrorAction SilentlyContinue)) {
  $pw = Read-Host "Mot de passe pour $User" -AsSecureString
  New-LocalUser -Name $User -Password $pw -PasswordNeverExpires | Out-Null
}
if (-not (Get-LocalGroupMember -Group $Group -Member $User -ErrorAction SilentlyContinue)) {
  Add-LocalGroupMember -Group $Group -Member $User
}

New-Item -ItemType Directory -Path $Path -Force | Out-Null
icacls $Path /inheritance:r /grant "*S-1-5-32-544:(OI)(CI)F" "${Group}:(OI)(CI)M" | Out-Null

if (Get-SmbShare -Name "Direction" -ErrorAction SilentlyContinue) { Remove-SmbShare -Name "Direction" -Force }
New-SmbShare -Name "Direction" -Path $Path -FullAccess $admins -ChangeAccess $Group `
  -FolderEnumerationMode AccessBased -EncryptData $true | Out-Null

Get-NetFirewallRule -Group "@FirewallAPI.dll,-28502" | Enable-NetFirewallRule

if (-not (Get-DnsClientNrptRule | Where-Object { $_.Namespace -contains ".glsi.lan" })) {
  Add-DnsClientNrptRule -Namespace ".glsi.lan" -NameServers $Dns -Comment "SMARTTECH"
}
Write-Host "OK : partage Direction configuré."
Get-SmbShareAccess -Name "Direction"