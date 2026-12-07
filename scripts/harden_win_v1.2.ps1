<#  harden_win.ps1 — Aplicación de controles CIS (matriz PRIO-CIS v1.2) por bloque de dominio
    Uso (PowerShell como administrador):  .\harden_win.ps1 -Bloque D5
    Requiere HardeningKitty en C:\PROYECTO\HardeningKitty-master y las listas prio_Dx_*.csv en C:\PROYECTO\listas
    Registra hora de inicio/fin (esfuerzo E1) en C:\PROYECTO\resultados\bitacora_hardening_win.csv            #>
param([Parameter(Mandatory)][ValidateSet('D1','D2','D3','D4','D5','D6')][string]$Bloque)
$ErrorActionPreference = 'Continue'
$R = 'C:\PROYECTO\resultados'; New-Item -ItemType Directory -Force $R | Out-Null
$B = "$R\bitacora_hardening_win.csv"
if (-not (Test-Path $B)) { 'bloque,accion,inicio,fin,segundos' | Out-File $B -Encoding utf8 }
Set-ExecutionPolicy -Scope Process Bypass -Force
Import-Module C:\PROYECTO\HardeningKitty-master\HardeningKitty.psm1 -Force
$t0 = Get-Date

# --- acciones previas compatibles con el rol (documentadas en la matriz) ---
if ($Bloque -eq 'D4') {
  # 9.3.4/9.3.5: en el perfil Público (red no identificada, sin gateway) se ignoran las reglas LOCALES.
  # Incidencia 06/12/2026: la categoría de una red no identificada no se puede cambiar a Privada.
  # Ajuste: reglas del rol en el almacén de DIRECTIVA local (no afectadas por AllowLocalPolicyMerge), limitadas a LAB-SEC.
  Get-NetFirewallRule -PolicyStore localhost -DisplayName 'PRIO-CIS*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
  New-NetFirewallRule -PolicyStore localhost -DisplayName 'PRIO-CIS SMB 445 LAB-SEC' -Direction Inbound -Protocol TCP -LocalPort 445 -RemoteAddress 192.168.56.0/24 -Action Allow -Profile Any | Out-Null
  New-NetFirewallRule -PolicyStore localhost -DisplayName 'PRIO-CIS RDP 3389 LAB-SEC' -Direction Inbound -Protocol TCP -LocalPort 3389 -RemoteAddress 192.168.56.0/24 -Action Allow -Profile Any | Out-Null
}
if ($Bloque -eq 'D1') {
  # 2.3.1.3 / 2.3.1.4: renombrar cuentas integradas (HardeningKitty no lo hace en modo HailMary)
  $adm = Get-LocalUser | Where-Object { $_.SID -like '*-500' }
  $gst = Get-LocalUser | Where-Object { $_.SID -like '*-501' }
  if ($adm.Name -ne 'ws_gestion') { Rename-LocalUser -SID $adm.SID -NewName 'ws_gestion' }
  if ($gst.Name -ne 'ws_invitado') { Rename-LocalUser -SID $gst.SID -NewName 'ws_invitado' }
  # 2.3.7.4 / 2.3.7.5: aviso legal de inicio de sesión
  $k = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
  Set-ItemProperty $k -Name LegalNoticeCaption -Value 'Sistema de uso autorizado'
  Set-ItemProperty $k -Name LegalNoticeText -Value 'Acceso restringido a personal autorizado. Las actividades pueden ser registradas y auditadas.'
}

# --- aplicación con HardeningKitty (modo HailMary) ---
foreach ($tipo in 'machine','user') {
  $L = "C:\PROYECTO\listas\prio_${Bloque}_$tipo.csv"
  if (Test-Path $L) {
    Invoke-HardeningKitty -Mode HailMary -FileFindingList $L -SkipRestorePoint -AllowCustomList -SkipLanguageWarning `
      -Log -LogFile "$R\hm_${Bloque}_$tipo.log" -Report -ReportFile "$R\hm_${Bloque}_$tipo.csv"
  }
}
# --- derechos de usuario y opciones que HailMary no aplicó (auditoría POST 06/12/2026; matriz v1.2) ---
$fx = @{
  'D1' = "[System Access]`r`nAllowAdministratorLockout = 1`r`nForceLogoffWhenHourExpire = 1`r`n[Privilege Rights]`r`nSeInteractiveLogonRight = *S-1-5-32-544`r`nSeBackupPrivilege = *S-1-5-32-544`r`nSeRestorePrivilege = *S-1-5-32-544`r`nSeShutdownPrivilege = *S-1-5-32-544`r`nSeDenyBatchLogonRight = *S-1-5-32-546`r`nSeDenyServiceLogonRight = *S-1-5-32-546`r`nSeDenyInteractiveLogonRight = *S-1-5-32-546"
  # 2.2.22 = X3 (v1.2): solo Guests; "Local account and member of Administrators group" rompe F-04 (0xC000015B)
  'D2' = "[Privilege Rights]`r`nSeNetworkLogonRight = *S-1-5-32-544,*S-1-5-11`r`nSeDenyNetworkLogonRight = *S-1-5-32-546"
}
if ($fx.ContainsKey($Bloque)) {
  $inf = "$env:TEMP\prio_fix_$Bloque.inf"
  "[Unicode]`r`nUnicode=yes`r`n$($fx[$Bloque])`r`n[Version]`r`nsignature=`"`$CHICAGO`$`"`r`nRevision=1" | Out-File $inf -Encoding unicode
  secedit /configure /db "$env:TEMP\prio_fix_$Bloque.sdb" /cfg $inf /areas SECURITYPOLICY USER_RIGHTS | Out-Null
}
gpupdate /force | Out-Null
$t1 = Get-Date
"$Bloque,aplicacion,$($t0.ToString('s')),$($t1.ToString('s')),$([int]($t1-$t0).TotalSeconds)" | Out-File $B -Append -Encoding utf8
Write-Host "`nBloque $Bloque aplicado en $([int]($t1-$t0).TotalSeconds) s. Reinicie y ejecute las pruebas funcionales." -ForegroundColor Green
