# PRIO-CIS: Evaluación comparativa del hardening CIS en Windows Server 2022 y Ubuntu Server 26.04 LTS

Estudio experimental para la priorización de recursos de ciberseguridad en PYMES colombianas.

**Autora:** Yessica Tatiana Gualteros Ayala — Programa de Ingeniería de Sistemas, Universidad de Pamplona (2026)
**Docente:** Marco Javier Otero Contreras — Seguridad Informática

---

## Resumen

Este repositorio contiene el material reproducible de un estudio cuasi-experimental *pre-post* que compara la efectividad del endurecimiento (*hardening*) basado en los **CIS Benchmarks** (perfil Nivel 1) en **Windows Server 2022** y **Ubuntu Server 26.04 LTS**, configurados con un rol equivalente (servidor de archivos con administración remota) en un laboratorio virtual aislado.

Se aplicó una matriz de **313 controles aplicables en Windows** y **246 en Ubuntu**, organizados en seis dominios comunes, y se midieron seis indicadores más el esfuerzo de implementación, con escaneos repetidos diez veces desde Kali Linux.

## Resultados principales

| Indicador | Windows LB → POST | Ubuntu LB → POST |
|---|---|---|
| Cumplimiento CIS | 39,0 % → **99,7 %** | 54,1 % → **100 %** |
| Puertos accesibles | 7 → **2** | 3 → **2** |
| Servicios con versión | 1 → **0** | 3 → **2** |
| Protocolos/cifrados débiles | 5 → **2** | 3 → **0** |
| Resistencia a fuerza bruta | sin bloqueo → **bloqueo 5/15 min** | sin bloqueo → **bloqueo 5/15 min** |
| Índice Lynis | — | 61 → **74** |

- **Índice de Mejora de Seguridad (IMS):** Windows **0,862** · Ubuntu **0,733** (pesos iguales; conclusión robusta en el análisis de sensibilidad).
- **McNemar (cumplimiento por control):** Windows 190 controles corregidos, 0 degradados (p < 0,001); Ubuntu 113 corregidos, 0 degradados (p < 0,001).

## Hallazgos prácticos

1. **Aplicar no es auditar.** Una herramienta automatizada reportó como aplicados controles de Windows que no quedaron efectivos; solo la auditoría posterior lo reveló.
2. **Acceso remoto.** El control que niega el acceso por red a las cuentas administradoras locales (2.2.22) puede inhabilitar RDP en un servidor sin dominio; se adoptó la alternativa compatible.
3. **Actualizaciones.** Un control de bloqueo de la cuenta de administrador no existía en la compilación usada por falta de actualizaciones acumulativas.
4. **TLS en RDP.** El perfil Nivel 1 de Windows no configura Schannel; RDP siguió aceptando TLS 1.0/1.1 y 3DES tras el hardening.

## Estructura del repositorio

```
matriz/        Matriz de controles PRIO-CIS v1.2 (xlsx + csv + sumas SHA-256)
scripts/       Auditoría y hardening (Ubuntu: bash; Windows: PowerShell) y análisis (Python)
resultados/    Datos medidos: cumplimiento, exposición y bitácoras de esfuerzo
entregables/   Artículo (IEEE), guía para PYMES y plantilla de cálculo
```

### scripts/

| Archivo | Propósito |
|---|---|
| `audit_ubu.sh` | Auditor de solo lectura de los 246 controles CIS en Ubuntu |
| `harden_ubu.sh` | Aplicación del hardening en Ubuntu (dominios P, D1–D6) |
| `harden_win_v1.2.ps1` | Aplicación del hardening en Windows (HardeningKitty + secedit) |
| `prio_D*_machine.csv`, `prio_D6_user.csv` | Listas de controles por dominio para HardeningKitty |
| `hk_score.py` | Calcula el cumplimiento (I1) a partir de la salida de HardeningKitty |
| `expo_score.py` | Calcula I2, I3 e I4 a partir de los XML de Nmap |
| `pf.sh` | Pruebas funcionales (F-01…F-06) desde Kali |
| `expo.sh` | Escaneo de exposición ×10 desde Kali |

## Cómo reproducir

1. Monte un laboratorio aislado en VirtualBox: Windows Server 2022, Ubuntu Server 26.04 LTS y Kali Linux en una red Host-Only sin salida a Internet.
2. Mida la línea base: `audit_ubu.sh` (Ubuntu), HardeningKitty en modo auditoría (Windows) y `expo.sh` desde Kali.
3. Aplique el hardening: `harden_ubu.sh` y `harden_win_v1.2.ps1`.
4. **Audite de nuevo** y vuelva a ejecutar `expo.sh`. Compare con `hk_score.py` y `expo_score.py`.
5. Verifique el funcionamiento con `pf.sh`.

## Entorno

VirtualBox 7.2 · Windows Server 2022 Standard · Ubuntu Server 26.04.1 LTS · Kali Linux 2026.2 · CIS Windows Server 2022 Benchmark v4.0.0 (L1) · CIS Ubuntu Linux 26.04 LTS Benchmark v1.0.0 (L1) · HardeningKitty · Lynis · Nmap.

## Aviso ético

Todas las pruebas se realizaron sobre máquinas virtuales propias en una red aislada, sin datos reales ni sistemas de terceros, conforme a la Ley 1273 de 2009 (Colombia).

## Licencia

MIT. Ver [LICENSE](LICENSE).
