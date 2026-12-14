#Requires -RunAsAdministrator
param(
  [string]$Path  = "C:\Direction",
  [string]$Group = "Direction",
  [string]$User  = "dg"
)
if (Get-SmbShare -Name "Direction" -ErrorAction SilentlyContinue) { Remove-SmbShare -Name "Direction" -Force }
if (Get-LocalUser -Name $User -ErrorAction SilentlyContinue)  { Remove-LocalUser -Name $User }
if (Get-LocalGroup -Name $Group -ErrorAction SilentlyContinue) { Remove-LocalGroup -Name $Group }
if (Test-Path $Path) { Remove-Item -Path $Path -Recurse -Force }
Get-DnsClientNrptRule | Where-Object { $_.Namespace -contains ".glsi.lan" } | Remove-DnsClientNrptRule -Force
Set-SmbServerConfiguration -RequireSecuritySignature $false -Force
Clear-DnsClientCache
Write-Host "PC-WIN remis en état."