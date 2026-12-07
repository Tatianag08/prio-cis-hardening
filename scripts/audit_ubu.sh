#!/usr/bin/env bash
# =============================================================================
# audit_ubu.sh — Auditoría de cumplimiento CIS Ubuntu Linux 26.04 LTS v1.0.0
#                Perfil Level 1 - Server — Matriz de controles PRIO-CIS v1.1 — instrumento v1.5
# Proyecto: Framework PRIO-CIS (Y. T. Gualteros Ayala, Universidad de Pamplona)
#
# * SOLO LECTURA: no modifica la configuración del sistema.
# * Evalúa los 246 controles con estado «Aplica» en matriz_v1.1_UBU2604.csv.
# * Cada comprobación sigue el procedimiento «Audit» del benchmark; cuando el
#   benchmark pide revisión manual se aplica el criterio documentado en la línea
#   del control (marcado [criterio]).
# v1.5: 2.3.3.2 solo binario chronyd; 5.4.2.5 corrige IFS; 5.4.3.3 posesivo. v1.4: 4.1.5 segun la nota del benchmark (disabled routed + DEFAULT_FORWARD_POLICY). v1.3: 5.2.3 admite Metodo A (sudo-rs registra en syslog). v1.2: precedencia de sysctl segun systemd-sysctl --cat-config (+UFW); 3.2.7 excluye */netfilter/*.
# Uso:   sudo bash audit_ubu.sh <FASE> [archivo_salida.csv]
# Salida: CSV  id,resultado(PASS|FAIL),detalle
# =============================================================================
[ "$(id -u)" -eq 0 ] || { echo "Ejecutar con sudo"; exit 1; }
FASE="${1:-LB}"
OUT="${2:-/home/adminlab/resultados/aud_ubu_${FASE}.csv}"
mkdir -p "$(dirname "$OUT")"
echo "id,resultado,detalle" > "$OUT"
export LC_ALL=C

r(){ local d="${3//\"/\'}"; d="${d//$'\n'/ | }"; echo "$1,$2,\"${d:0:250}\"" >> "$OUT"; }
t(){ # t ID "detalle" comando...   -> PASS si el comando devuelve 0
  local id="$1" det="$2"; shift 2
  if "$@" >/dev/null 2>&1; then r "$id" PASS "$det"; else r "$id" FAIL "$det"; fi; }

KREL="$(uname -r)"
SSHD="$(sshd -T 2>/dev/null)"
sv(){ awk -v k="$1" '$1==k{ $1=""; sub(/^ /,""); print; exit}' <<<"$SSHD"; }
MODCFG="$(modprobe --showconfig 2>/dev/null)"

# ---------- funciones auxiliares ----------
pkg_in(){ dpkg-query -W -f='${db:Status-Status}' "$1" 2>/dev/null | grep -qx installed; }
mod_na(){ # módulo no disponible: no cargado y (sin archivo .ko o install /bin/false|true + blacklist)
  local m="$1" u="${1//-/_}"
  lsmod | awk '{print $1}' | grep -qx "$u" && return 1
  find "/lib/modules/$KREL" -type f -name "${m}.ko*" 2>/dev/null | grep -q . || \
  find "/lib/modules/$KREL" -type f -name "${u}.ko*" 2>/dev/null | grep -q . || return 0
  grep -Pq "^\h*install\h+${u}\h+(/usr)?/bin/(false|true)\b" <<<"$MODCFG" && \
  grep -Pq "^\h*blacklist\h+${u}\b" <<<"$MODCFG"; }
mnt_tmp(){ findmnt -kn "$1" >/dev/null; }
mnt_opt(){ findmnt -kno OPTIONS "$1" 2>/dev/null | tr ',' '\n' | grep -qx "$2"; }
SYSCTL_CAT="$( (readlink -e /usr/lib/systemd/systemd-sysctl || readlink -e /lib/systemd/systemd-sysctl) 2>/dev/null)"
UFW_SC=""; if systemctl is-active ufw.service >/dev/null 2>&1 && [ -f /etc/default/ufw ]; then UFW_SC="$(awk -F= '/^\s*IPT_SYSCTL=/{print $2}' /etc/default/ufw | tr -d '"')"; fi
sysc(){ # sysc clave regex_valor  -> valor en ejecucion Y valor persistente efectivo (precedencia systemd-sysctl; UFW la sobrescribe si esta activo)
  local k="$1" v="$2" cur kg last u
  cur="$(sysctl -n "$k" 2>/dev/null | xargs)"
  [[ "$cur" =~ ^($v)$ ]] || return 1
  kg="${k//./[./]}"
  last="$("$SYSCTL_CAT" --cat-config 2>/dev/null | grep -Pi "^\h*-?${kg}\h*=" | tail -n1 | cut -d= -f2 | xargs)"
  if [ -n "$UFW_SC" ] && [ -f "$UFW_SC" ]; then u="$(grep -Pi "^\h*${kg}\h*=" "$UFW_SC" | tail -n1 | cut -d= -f2 | xargs)"; [ -n "$u" ] && last="$u"; fi
  [[ "$last" =~ ^($v)$ ]]; }
perm(){ # perm ruta modo_max usuario grupo_regex
  local p="$1" max="$2" u="$3" g="$4" s m o gr
  [ -e "$p" ] || return 1
  s="$(stat -Lc '%a %U %G' "$p")"; read -r m o gr <<<"$s"
  (( (8#$m & ~8#$max & 8#7777) == 0 )) && [ "$o" = "$u" ] && [[ "$gr" =~ ^($g)$ ]]; }
perm_opt(){ [ -e "$1" ] || return 0; perm "$@"; }
perms_in(){ # todos los archivos de un dir cumplen
  local d="$1" max="$2" u="$3" g="$4" f
  [ -d "$d" ] || return 0
  while IFS= read -r -d '' f; do perm "$f" "$max" "$u" "$g" || return 1; done < <(find "$d" -maxdepth 1 -type f -print0)
  return 0; }
svc_off(){ # svc_off paquete unidades...  (pasa si paquete ausente o unidades ni habilitadas ni activas)
  local p="$1"; shift
  [ -n "$p" ] && ! pkg_in "$p" && return 0
  local u; for u in "$@"; do
    systemctl is-enabled "$u" 2>/dev/null | grep -q '^enabled' && return 1
    systemctl is-active "$u" 2>/dev/null | grep -q '^active' && return 1
  done; return 0; }
svc_on(){ systemctl is-enabled "$1" 2>/dev/null | grep -q '^enabled' && systemctl is-active "$1" 2>/dev/null | grep -q '^active'; }
cfgval(){ # último valor de Opción en bloque de systemd-analyze cat-config
  systemd-analyze cat-config "$1" 2>/dev/null | awk -v b="[$2]" -v o="$3" 'BEGIN{IGNORECASE=1}
   $0==b{a=1;next} /^\[/{a=0} a && $0 ~ "^[ \t]*"o"[ \t]*=" {sub(/^[^=]*=[ \t]*/,""); v=$0} END{print v}'; }
osid="$(grep '^ID=' /etc/os-release | cut -d= -f2 | tr -d '"')"
leak(){ [ -e "$1" ] || return 0; ! grep -Psi -- "(\\\\v|\\\\r|\\\\m|\\\\s|\\b${osid}\\b)" "$1"; }
pwq(){ grep -Phs -- "^\h*$1\h*=" /etc/security/pwquality.conf /etc/security/pwquality.conf.d/*.conf | tail -n1 | cut -d= -f2 | xargs; }
pamarg(){ grep -Pqs -- "^\h*password\h+[^#\n\r]+\h+$1\.so\h+([^#\n\r]+\h+)?$2" /etc/pam.d/common-password; }
unused_mods(){ # módulos de un subárbol del kernel sin uso y sin deshabilitar
  local sub="$1" m out=() mounted; mounted="$(findmnt -kno FSTYPE | sort -u)"
  while IFS= read -r m; do
    m="${m%%.ko*}"; local u="${m//-/_}"
    grep -qx "$u" <<<"$mounted" && continue
    lsmod | awk '{print $1}' | grep -qx "$u" && continue
    grep -Pq "^\h*install\h+${u}\h+(/usr)?/bin/(false|true)\b" <<<"$MODCFG" || out+=("$u")
  done < <(find "/lib/modules/$KREL/kernel/$sub" -type f -name '*.ko*' ! -path '*/netfilter/*' -printf '%f\n' 2>/dev/null | sort -u)
  echo "${#out[@]}"; }

# =============================== SECCIÓN 1 ===================================
t 1.1.1.1 "cramfs" mod_na cramfs
t 1.1.1.2 "freevxfs" mod_na freevxfs
t 1.1.1.3 "hfs" mod_na hfs
t 1.1.1.4 "hfsplus" mod_na hfsplus
t 1.1.1.5 "jffs2" mod_na jffs2
t 1.1.1.9 "firewire-core" mod_na firewire-core
t 1.1.1.10 "usb-storage" mod_na usb-storage
n=$(unused_mods fs); [ "$n" -eq 0 ] && r 1.1.1.11 PASS "[criterio] 0 modulos fs sin uso habilitados" || r 1.1.1.11 FAIL "[criterio] $n modulos fs sin uso sin deshabilitar"
t 1.1.2.1.1 "/tmp tmpfs o particion" mnt_tmp /tmp
t 1.1.2.1.2 "/tmp nodev" mnt_opt /tmp nodev
t 1.1.2.1.3 "/tmp nosuid" mnt_opt /tmp nosuid
t 1.1.2.1.4 "/tmp noexec" mnt_opt /tmp noexec
t 1.1.2.2.1 "/dev/shm" mnt_tmp /dev/shm
t 1.1.2.2.2 "/dev/shm nodev" mnt_opt /dev/shm nodev
t 1.1.2.2.3 "/dev/shm nosuid" mnt_opt /dev/shm nosuid
t 1.1.2.2.4 "/dev/shm noexec" mnt_opt /dev/shm noexec
c1211(){ ! grep -PRhs -- '^\h*(deb(-src)?)\h+(\[(?![^\]]*\bsigned-by\b)[^\]]*\]|[^\[])' /etc/apt/sources.list /etc/apt/sources.list.d/*.list | grep -q . || return 1
  local f; for f in /etc/apt/sources.list.d/*.sources; do [ -e "$f" ] || continue
    awk 'BEGIN{RS="";IGNORECASE=1} /URIs:/ && !/Signed-By:/{bad=1} END{exit bad}' "$f" || return 1; done; }
t 1.2.1.1 "Signed-By en fuentes APT" c1211
c1213(){ local f; for f in /usr/share/keyrings/* /etc/apt/trusted.gpg.d/* /etc/apt/keyrings/*; do [ -f "$f" ] || continue; perm "$f" 644 root root || return 1; done; }
t 1.2.1.3 "claves gpg <=0644 root" c1213
t 1.2.1.4 "/etc/apt/trusted.gpg.d" perm /etc/apt/trusted.gpg.d 755 root root
t 1.2.1.5 "/etc/apt/auth.conf.d" perm_opt /etc/apt/auth.conf.d 755 root root
t 1.2.1.6 "archivos auth.conf.d <=0640" perms_in /etc/apt/auth.conf.d 640 root root
t 1.2.1.7 "/usr/share/keyrings" perm /usr/share/keyrings 755 root root
t 1.2.1.8 "/etc/apt/sources.list.d" perm /etc/apt/sources.list.d 755 root root
t 1.2.1.9 "archivos sources.list.d <=0644" perms_in /etc/apt/sources.list.d 644 root root
c12110(){ ! grep -Pqs '^\h*deb(-src)?\h+(\[[^\]]*\]\h+)?http://' /etc/apt/sources.list; }
t 1.2.1.10 "https en sources.list" c12110
c12111(){ ! grep -Pqs '^\h*deb(-src)?\h+(\[[^\]]*\]\h+)?http://' /etc/apt/sources.list.d/*.list && ! grep -Pqsi '^\h*URIs:.*\bhttp://' /etc/apt/sources.list.d/*.sources; }
t 1.2.1.11 "https en sources.list.d" c12111
AC="$(apt-config dump 2>/dev/null)"
aptv(){ grep -Piq "^$1\h+\"?($2)\"?;" <<<"$AC"; }
t 1.2.1.12 "AllowInsecureRepositories=0" aptv 'APT::Get::AllowInsecureRepositories' '0|false'
t 1.2.1.13 "AllowWeakRepositories=0" aptv 'APT::Get::AllowWeakRepositories' '0|false'
t 1.2.1.14 "AllowDowngradeToInsecureRepositories=0" aptv 'APT::Get::AllowDowngradeToInsecureRepositories' '0|false'
t 1.2.1.15 "Acquire::Check-Date explicito true" aptv 'Acquire::Check-Date' '1|true'
c1311(){ pkg_in apparmor && pkg_in apparmor-utils; }
t 1.3.1.1 "apparmor y apparmor-utils" c1311
c1312(){ ! grep '^\s*linux' /boot/grub/grub.cfg 2>/dev/null | grep -q 'apparmor=0' && svc_on apparmor.service && aa-enabled 2>/dev/null | grep -qi yes; }
t 1.3.1.2 "AppArmor habilitado" c1312
t 1.3.1.4 "apparmor_restrict_unprivileged_unconfined=1" sysc kernel.apparmor_restrict_unprivileged_unconfined 1
c141(){ grep -q '^set superusers' /boot/grub/grub.cfg 2>/dev/null && grep -Pq '^\h*password_pbkdf2\h' /boot/grub/grub.cfg 2>/dev/null; }
t 1.4.1 "contrasena de GRUB" c141
t 1.4.2 "grub.cfg <=0600 root" perm /boot/grub/grub.cfg 600 root root
t 1.5.1 "fs.protected_hardlinks=1" sysc fs.protected_hardlinks 1
t 1.5.3 "ptrace_scope 1-3" sysc kernel.yama.ptrace_scope '1|2|3'
t 1.5.4 "fs.suid_dumpable=0" sysc fs.suid_dumpable 0
t 1.5.5 "kernel.dmesg_restrict=1" sysc kernel.dmesg_restrict 1
c156(){ ! pkg_in prelink; }; t 1.5.6 "prelink ausente" c156
c157(){ if pkg_in apport; then ! grep -Psiq '^\h*enabled\h*=\h*[^0]\b' /etc/default/apport && ! systemctl is-active apport.service 2>/dev/null | grep -q '^active'; fi; }
t 1.5.7 "apport deshabilitado" c157
t 1.5.8 "kernel.kptr_restrict 1|2" sysc kernel.kptr_restrict '1|2'
t 1.5.9 "randomize_va_space=2" sysc kernel.randomize_va_space 2
c1510(){ grep -Phs '^\h*\*\h+hard\h+core\h+0\b' /etc/security/limits.conf /etc/security/limits.d/*.conf | grep -q . && ! grep -Phs '^\h*\*\h+hard\h+core\h+[1-9]' /etc/security/limits.conf /etc/security/limits.d/*.conf | grep -q .; }
t 1.5.10 "core hard 0" c1510
c1511(){ [ "$(cfgval systemd/coredump.conf Coredump ProcessSizeMax)" = "0" ]; }; t 1.5.11 "coredump ProcessSizeMax=0" c1511
c1512(){ [ "$(cfgval systemd/coredump.conf Coredump Storage | tr A-Z a-z)" = "none" ]; }; t 1.5.12 "coredump Storage=none" c1512
c161(){ local f; for f in /etc/motd /etc/motd.d/*; do leak "$f" || return 1; done; }
t 1.6.1 "motd sin info del SO" c161
t 1.6.2 "/etc/issue sin info del SO" leak /etc/issue
t 1.6.3 "/etc/issue.net sin info del SO" leak /etc/issue.net
c164(){ grep -Ph '^\h*session\h+(required|optional)\h+pam_motd\.so\b' /etc/pam.d/* 2>/dev/null | grep -q . || return 0
  ! grep -Ph '^\h*session\h+(required|optional)\h+pam_motd\.so\b' /etc/pam.d/* | grep -vq 'motd=' || return 1
  local f; for f in $(grep -hPo 'motd=\K\S+' /etc/pam.d/* 2>/dev/null | sort -u); do leak "$f" || return 1; done; }
t 1.6.4 "pam_motd con motd= explicito" c164
BAN="$(sv banner)"
c165(){ [ -n "$BAN" ] && [ "$BAN" != none ] && [ -e "$BAN" ] && leak "$BAN"; }; t 1.6.5 "banner sshd" c165
t 1.6.6 "/etc/motd <=0644" perm_opt /etc/motd 644 root root
t 1.6.7 "/etc/issue <=0644" perm /etc/issue 644 root root
t 1.6.8 "/etc/issue.net <=0644" perm /etc/issue.net 644 root root
c169(){ local f; for f in $(grep -hPo 'motd=\K\S+' /etc/pam.d/* 2>/dev/null | sort -u); do perm_opt "$f" 644 root root || return 1; done; }
t 1.6.9 "archivos pam_motd <=0644" c169
c1610(){ [ -n "$BAN" ] && [ "$BAN" != none ] && perm "$BAN" 644 root root; }; t 1.6.10 "permisos banner sshd" c1610
t 1.6.11 "update-notifier-motd.service" svc_off "" update-notifier-motd.service
t 1.6.12 "update-notifier-motd.timer" svc_off "" update-notifier-motd.timer

# =============================== SECCIÓN 2 ===================================
t 2.1.1 "autofs" svc_off autofs autofs.service
t 2.1.2 "avahi" svc_off avahi-daemon avahi-daemon.socket avahi-daemon.service
c213(){ svc_off isc-dhcp-server isc-dhcp-server.service isc-dhcp-server6.service && svc_off kea kea-dhcp4-server.service kea-dhcp6-server.service; }; t 2.1.3 "servidor DHCP" c213
c214(){ svc_off bind9 named.service; }; t 2.1.4 "servidor DNS" c214
t 2.1.5 "dnsmasq" svc_off dnsmasq dnsmasq.service
c216(){ svc_off vsftpd vsftpd.service && svc_off proftpd-core proftpd.service; }; t 2.1.6 "servidor FTP" c216
t 2.1.7 "LDAP slapd" svc_off slapd slapd.service
c218(){ svc_off dovecot-imapd dovecot.socket dovecot.service && svc_off dovecot-pop3d dovecot.socket dovecot.service; }; t 2.1.8 "IMAP/POP3" c218
t 2.1.9 "NFS" svc_off nfs-kernel-server nfs-server.service
t 2.1.10 "NIS ypserv" svc_off ypserv ypserv.service
t 2.1.11 "CUPS" svc_off cups cups.socket cups.service
t 2.1.12 "rpcbind" svc_off rpcbind rpcbind.socket rpcbind.service
t 2.1.13 "rsync" svc_off rsync rsync.service
t 2.1.15 "SNMP" svc_off snmpd snmpd.service
c2116(){ ! pkg_in telnetd && ! pkg_in inetutils-telnetd && ! pkg_in telnetd-ssl; }; t 2.1.16 "servidor telnet" c2116
t 2.1.17 "TFTP" svc_off tftpd-hpa tftpd-hpa.service
t 2.1.18 "proxy squid" svc_off squid squid.service
c2119(){ svc_off apache2 apache2.socket apache2.service && svc_off nginx nginx.service; }; t 2.1.19 "servidor web" c2119
t 2.1.20 "xinetd" svc_off xinetd xinetd.service
c2122(){ ! ss -plntu 2>/dev/null | awk 'NR>1{print $5}' | grep -Pv '^(127\.0\.0\.1|\[::1\]):' | grep -Pq ':(25|465|587)$'; }
t 2.1.22 "MTA solo local" c2122
LIS="$(ss -plntuH 2>/dev/null | awk '{print $1, $5, $7}' | grep -Pv ' (127\.[0-9.]+|\[::1\]|\[::ffff:127\.[0-9.]+\]):')"
c2123(){ ! awk '{print $3}' <<<"$LIS" | grep -o 'users:(("[^"]*"' | cut -d'"' -f2 | sort -u | grep -Pvx '(sshd|smbd)' | grep -q .; }
r 2.1.23 "$(c2123 && echo PASS || echo FAIL)" "[criterio] servicios aprobados: sshd, smbd. Escuchando: $(awk '{print $3}' <<<"$LIS" | grep -o 'users:(("[^"]*"' | cut -d'"' -f2 | sort -u | xargs)"
c22(){ ! pkg_in "$1" && { [ -z "$2" ] || ! pkg_in "$2"; }; }
t 2.2.1 "cliente NIS" c22 nis
t 2.2.2 "cliente rsh" c22 rsh-client
t 2.2.3 "cliente talk" c22 talk
t 2.2.4 "cliente telnet" c22 telnet inetutils-telnet
t 2.2.5 "cliente LDAP" c22 ldap-utils
t 2.2.6 "cliente FTP" c22 ftp tnftp
c2311(){ local a=0; svc_on systemd-timesyncd.service && a=$((a+1)); systemctl is-active chrony.service 2>/dev/null | grep -q '^active' && a=$((a+1)); [ "$a" -eq 1 ]; }
t 2.3.1.1 "un solo demonio de tiempo" c2311
c2331(){ local f files=(/etc/chrony/chrony.conf) d; for d in $(awk '$1~/^\s*(confdir|sourcedir)$/{print $2}' /etc/chrony/chrony.conf 2>/dev/null); do for f in $d/*; do [ -f "$f" ] && files+=("$f"); done; done
  grep -Psiq '^\h*(server|pool)(\h+|\h*:\h*).+\b' "${files[@]}" 2>/dev/null; }
t 2.3.3.1 "chrony con servidor/pool configurado" c2331
c2332(){ ps -eo user=,comm= | awk '$2=="chronyd"' | grep -q . || return 1; ! ps -eo user=,comm= | awk '($2=="chronyd" && $1!="_chrony")' | grep -q .; }; t 2.3.3.2 "chronyd como _chrony" c2332
t 2.3.3.3 "chrony habilitado y activo" svc_on chrony.service
c2411(){ svc_on cron.service; }; t 2.4.1.1 "cron habilitado y activo" c2411
t 2.4.1.2 "/etc/crontab <=0600" perm /etc/crontab 600 root root
t 2.4.1.3 "/etc/cron.hourly <=0700" perm /etc/cron.hourly 700 root root
t 2.4.1.4 "/etc/cron.daily <=0700" perm /etc/cron.daily 700 root root
t 2.4.1.5 "/etc/cron.weekly <=0700" perm /etc/cron.weekly 700 root root
t 2.4.1.6 "/etc/cron.monthly <=0700" perm /etc/cron.monthly 700 root root
t 2.4.1.7 "/etc/cron.yearly <=0700" perm /etc/cron.yearly 700 root root
t 2.4.1.8 "/etc/cron.d <=0700" perm /etc/cron.d 700 root root
c2419(){ perm /etc/cron.allow 640 root 'root|crontab' && perm_opt /etc/cron.deny 640 root 'root|crontab'; }; t 2.4.1.9 "cron.allow/deny" c2419
c2421(){ pkg_in at || return 0; perm /etc/at.allow 640 root 'root|daemon' && perm_opt /etc/at.deny 640 root 'root|daemon'; }; t 2.4.2.1 "at.allow/deny" c2421

# =============================== SECCIÓN 3 ===================================
v6="$( [ "$(sysctl -n net.ipv6.conf.all.disable_ipv6 2>/dev/null)" = 1 ] && echo deshabilitado || echo habilitado)"
r 3.1.1 PASS "[criterio] estado IPv6 identificado: $v6"
c312(){ ! ls -d /sys/class/net/*/wireless >/dev/null 2>&1; }; t 3.1.2 "sin interfaces inalambricas" c312
t 3.1.3 "bluetooth" svc_off bluez bluetooth.service
t 3.2.1 "atm" mod_na atm
t 3.2.2 "can" mod_na can
t 3.2.3 "dccp" mod_na dccp
t 3.2.4 "rds" mod_na rds
t 3.2.5 "sctp" mod_na sctp
t 3.2.6 "tipc" mod_na tipc
n=$(unused_mods net); [ "$n" -eq 0 ] && r 3.2.7 PASS "[criterio] 0 modulos de protocolo de red sin uso habilitados (excl. netfilter)" || r 3.2.7 FAIL "[criterio] $n modulos de protocolo de red sin uso sin deshabilitar (excl. netfilter)"
t 3.3.1.1 "ip_forward=0" sysc net.ipv4.ip_forward 0
t 3.3.1.2 "all.forwarding=0" sysc net.ipv4.conf.all.forwarding 0
t 3.3.1.3 "default.forwarding=0" sysc net.ipv4.conf.default.forwarding 0
t 3.3.1.4 "all.send_redirects=0" sysc net.ipv4.conf.all.send_redirects 0
t 3.3.1.5 "default.send_redirects=0" sysc net.ipv4.conf.default.send_redirects 0
t 3.3.1.6 "icmp_ignore_bogus_error_responses=1" sysc net.ipv4.icmp_ignore_bogus_error_responses 1
t 3.3.1.7 "icmp_echo_ignore_broadcasts=1" sysc net.ipv4.icmp_echo_ignore_broadcasts 1
t 3.3.1.8 "all.accept_redirects=0" sysc net.ipv4.conf.all.accept_redirects 0
t 3.3.1.9 "default.accept_redirects=0" sysc net.ipv4.conf.default.accept_redirects 0
t 3.3.1.10 "all.secure_redirects=0" sysc net.ipv4.conf.all.secure_redirects 0
t 3.3.1.11 "default.secure_redirects=0" sysc net.ipv4.conf.default.secure_redirects 0
t 3.3.1.12 "all.rp_filter=1" sysc net.ipv4.conf.all.rp_filter 1
t 3.3.1.13 "default.rp_filter=1" sysc net.ipv4.conf.default.rp_filter 1
t 3.3.1.14 "all.accept_source_route=0" sysc net.ipv4.conf.all.accept_source_route 0
t 3.3.1.15 "default.accept_source_route=0" sysc net.ipv4.conf.default.accept_source_route 0
t 3.3.1.16 "all.log_martians=1" sysc net.ipv4.conf.all.log_martians 1
t 3.3.1.17 "default.log_martians=1" sysc net.ipv4.conf.default.log_martians 1
t 3.3.1.18 "tcp_syncookies=1" sysc net.ipv4.tcp_syncookies 1
t 3.3.1.19 "all.route_localnet=0" sysc net.ipv4.conf.all.route_localnet 0
t 3.3.2.1 "ipv6 all.forwarding=0" sysc net.ipv6.conf.all.forwarding 0
t 3.3.2.2 "ipv6 default.forwarding=0" sysc net.ipv6.conf.default.forwarding 0
t 3.3.2.3 "ipv6 all.accept_redirects=0" sysc net.ipv6.conf.all.accept_redirects 0
t 3.3.2.4 "ipv6 default.accept_redirects=0" sysc net.ipv6.conf.default.accept_redirects 0
t 3.3.2.5 "ipv6 all.accept_source_route=0" sysc net.ipv6.conf.all.accept_source_route 0
t 3.3.2.6 "ipv6 default.accept_source_route=0" sysc net.ipv6.conf.default.accept_source_route 0
t 3.3.2.7 "ipv6 all.accept_ra=0" sysc net.ipv6.conf.all.accept_ra 0
t 3.3.2.8 "ipv6 default.accept_ra=0" sysc net.ipv6.conf.default.accept_ra 0

# =============================== SECCIÓN 4 ===================================
UFW="$(ufw status verbose 2>/dev/null)"
c411(){ pkg_in ufw; }; t 4.1.1 "ufw instalado" c411
c412(){ svc_on ufw.service && grep -q '^Status: active' <<<"$UFW"; }; t 4.1.2 "ufw habilitado y activo" c412
c413(){ grep -Pq '^Default:.*\b(deny|reject) \(incoming\)' <<<"$UFW"; }; t 4.1.3 "entrante deny" c413
c415(){ grep -Pq '^Default:.*\b(deny|reject) \(routed\)' <<<"$UFW" && return 0
  # Nota del benchmark: con ip_forward=0 UFW muestra 'disabled (routed)'; se verifica la politica en /etc/default/ufw
  grep -Pq '^Default:.*\bdisabled \(routed\)' <<<"$UFW" && grep -Piq '^\h*DEFAULT_FORWARD_POLICY\h*=\h*"?(DROP|REJECT)"?' /etc/default/ufw; }; t 4.1.5 "enrutado deny" c415

# =============================== SECCIÓN 5 ===================================
t 5.1.1 "sshd_config <=0600" perm /etc/ssh/sshd_config 600 root root
t 5.1.2 "sshd_config.d root" perm /etc/ssh/sshd_config.d 755 root root
c513(){ local f; for f in /etc/ssh/ssh_host_*_key; do [ -e "$f" ] || continue; perm "$f" 600 root root || perm "$f" 640 root ssh_keys || return 1; done; }
t 5.1.3 "claves privadas host <=0600" c513
c514(){ local f; for f in /etc/ssh/ssh_host_*_key.pub; do [ -e "$f" ] || continue; perm "$f" 644 root root || return 1; done; }
t 5.1.4 "claves publicas host <=0644" c514
c515(){ grep -Piq '^\h*(allow|deny)(users|groups)\h+\H+' <<<"$SSHD"; }; t 5.1.5 "AllowUsers/Groups" c515
c516(){ [ -n "$BAN" ] && [ "$BAN" != none ]; }; t 5.1.6 "Banner sshd" c516
c517(){ ! grep -Piq '^ciphers\h+"?([^#\n\r]+,)?((3des|blowfish|cast128|aes(128|192|256))-cbc|arcfour(128|256)?|rijndael-cbc@lysator\.liu\.se)\b' <<<"$SSHD"; }
t 5.1.7 "cifrados sshd" c517
c518(){ [ "$(sv clientaliveinterval)" -gt 0 ] && [ "$(sv clientalivecountmax)" -gt 0 ]; }; t 5.1.8 "ClientAlive $(sv clientaliveinterval)/$(sv clientalivecountmax)" c518
c519(){ [ "$(sv disableforwarding)" = yes ]; }; t 5.1.9 "DisableForwarding" c519
c5110(){ [ "$(sv gssapiauthentication)" = no ]; }; t 5.1.10 "GSSAPIAuthentication" c5110
c5111(){ [ "$(sv hostbasedauthentication)" = no ]; }; t 5.1.11 "HostbasedAuthentication" c5111
c5112(){ [ "$(sv ignorerhosts)" = yes ]; }; t 5.1.12 "IgnoreRhosts" c5112
c5113(){ ! grep -Piq 'kexalgorithms\h+([^#\n\r]+,)?(diffie-hellman-group1-sha1|diffie-hellman-group14-sha1|diffie-hellman-group-exchange-sha1)\b' <<<"$SSHD"; }
t 5.1.13 "KexAlgorithms" c5113
c5114(){ local k; k="$(sv kexalgorithms)"; [[ "$k" == *sntrup761x25519-sha512* ]] || return 1
  local v; v="$(sshd -V 2>&1 | grep -Psio 'openssh_\d+\.\d+' | cut -d_ -f2)"
  awk -v v="$v" 'BEGIN{exit !(v>=9.9)}' && { [[ "$k" == *mlkem768x25519-sha256* ]] || return 1; }; return 0; }
t 5.1.14 "[criterio] kex post-cuantico disponible" c5114
c5115(){ local g; g="$(sv logingracetime)"; [ "$g" -ge 1 ] && [ "$g" -le 60 ]; }; t 5.1.15 "LoginGraceTime $(sv logingracetime)" c5115
c5116(){ [[ "$(sv loglevel)" =~ ^(VERBOSE|INFO)$ ]]; }; t 5.1.16 "LogLevel" c5116
c5117(){ ! grep -Piq 'macs\h+([^#\n\r]+,)?(hmac-md5|hmac-md5-96|hmac-ripemd160|hmac-sha1-96|umac-64@openssh\.com|hmac-md5-etm@openssh\.com|hmac-md5-96-etm@openssh\.com|hmac-ripemd160-etm@openssh\.com|hmac-sha1-96-etm@openssh\.com|umac-64-etm@openssh\.com|umac-128-etm@openssh\.com)\b' <<<"$SSHD"; }
t 5.1.17 "MACs" c5117
c5118(){ [ "$(sv maxauthtries)" -le 4 ]; }; t 5.1.18 "MaxAuthTries $(sv maxauthtries)" c5118
c5119(){ [ "$(sv maxsessions)" -le 10 ]; }; t 5.1.19 "MaxSessions $(sv maxsessions)" c5119
c5120(){ local a b c; IFS=: read -r a b c <<<"$(sv maxstartups)"; [ "${a:-99}" -le 10 ] && [ "${b:-99}" -le 30 ] && [ "${c:-99}" -le 60 ]; }
t 5.1.20 "MaxStartups $(sv maxstartups)" c5120
c5121(){ [ "$(sv permitemptypasswords)" = no ]; }; t 5.1.21 "PermitEmptyPasswords" c5121
c5122(){ [ "$(sv permitrootlogin)" = no ]; }; t 5.1.22 "PermitRootLogin $(sv permitrootlogin)" c5122
c5123(){ [ "$(sv permituserenvironment)" = no ]; }; t 5.1.23 "PermitUserEnvironment" c5123
c5124(){ [ "$(sv usepam)" = yes ]; }; t 5.1.24 "UsePAM" c5124
c521(){ pkg_in sudo || pkg_in sudo-rs; }; t 5.2.1 "sudo instalado" c521
SUD="/etc/sudoers /etc/sudoers.d"
c522(){ ! grep -rPqs -- '^\h*Defaults\h+([^#\n\r]+,\h*)?!use_pty\b' $SUD && grep -rPqs -- '^\h*Defaults\h+([^#\n\r]+,\h*)?use_pty\b' $SUD; }; t 5.2.2 "sudo use_pty" c522
c523(){ # Metodo A (cualquier sistema): eventos de sudo en journald o rsyslog; Metodo B (sudo clasico): Defaults logfile
  journalctl -t sudo -t sudo-rs --since=-10min --no-pager 2>/dev/null | grep -q . && return 0
  grep -Eqs '\b(sudo|sudo-rs)\[[0-9]+\]:' /var/log/auth.log && return 0
  ! pkg_in sudo-rs && grep -rPqs -- '^\h*Defaults\h+([^#\n\r]+,\h*)?logfile\h*=' $SUD; }
t 5.2.3 "registro de eventos de sudo (Metodo A journald/rsyslog o B logfile)" c523
c525(){ ! grep -rPqs -- '^\s*[^#].*!authenticate\b' $SUD; }; t 5.2.5 "sin !authenticate" c525
c526(){ local v; v="$(grep -rPhos -- '^\h*Defaults\h+([^#\n\r]+,\h*)?timestamp_timeout\h*=\h*\K-?\d+' $SUD | sort -n | tail -1)"; [ -n "$v" ] && [ "$v" -ge 0 ] && [ "$v" -le 15 ] && ! grep -rPqs 'timestamp_timeout\h*=\h*-' $SUD; }
t 5.2.6 "sudo timestamp_timeout <=15" c526
c527(){ local l g; l="$(grep -Pi '^\s*auth\s+(required|requisite)\s+pam_wheel\.so(?=.*\buse_uid\b)(?=.*\bgroup=\S+)' /etc/pam.d/su)" || return 1
  g="$(grep -Po 'group=\K\S+' <<<"$l")"; [ -z "$(getent group "$g" | cut -d: -f4)" ]; }; t 5.2.7 "su restringido (pam_wheel)" c527
c5311(){ pkg_in libpam-runtime; }; c5312(){ pkg_in libpam-modules; }; c5313(){ pkg_in libpam-pwquality; }; c5314(){ pkg_in cracklib-runtime; }
t 5.3.2.1 "pam_unix habilitado" grep -Pq '\bpam_unix\.so\b' /etc/pam.d/common-auth
c5322(){ grep -Pq '\bpam_faillock\.so\b' /etc/pam.d/common-auth && grep -Pq '\bpam_faillock\.so\b' /etc/pam.d/common-account; }; t 5.3.2.2 "pam_faillock habilitado" c5322
t 5.3.2.3 "pam_pwquality habilitado" grep -Pq '\bpam_pwquality\.so\b' /etc/pam.d/common-password
t 5.3.2.4 "pam_pwhistory habilitado" grep -Pq '\bpam_pwhistory\.so\b' /etc/pam.d/common-password
c53311(){ grep -Piq '^\h*deny\h*=\h*[1-5]\b' /etc/security/faillock.conf && ! grep -Piq 'pam_faillock\.so\h+([^#\n\r]+\h+)?deny\h*=\h*(0|[6-9]|[1-9][0-9]+)\b' /etc/pam.d/common-auth; }
t 5.3.3.1.1 "faillock deny <=5" c53311
c53312(){ grep -Piq '^\h*unlock_time\h*=\h*(0|9[0-9][0-9]|[1-9][0-9]{3,})\b' /etc/security/faillock.conf && ! grep -Piq 'pam_faillock\.so\h+([^#\n\r]+\h+)?unlock_time\h*=\h*([1-9]|[1-9][0-9]|[1-8][0-9][0-9])\b' /etc/pam.d/common-auth; }
t 5.3.3.1.2 "faillock unlock_time" c53312
gev(){ local v; v="$(pwq "$1")"; [ -n "$v" ] && awk -v v="$v" -v a="$2" -v b="$3" 'BEGIN{exit !(v>=a && v<=b)}'; }
c53321(){ gev difok 2 999 && ! pamarg pam_pwquality 'difok\h*=\h*[01]\b'; }; t 5.3.3.2.1 "difok >=2" c53321
c53322(){ gev minlen 14 999 && ! pamarg pam_pwquality 'minlen\h*=\h*([0-9]|1[0-3])\b'; }; t 5.3.3.2.2 "minlen >=14" c53322
c53323(){ local mc; mc="$(pwq minclass)"; local okc=0; [ -n "$mc" ] && [ "$mc" -ge 3 ] && okc=1
  for k in dcredit ucredit lcredit ocredit; do v="$(pwq $k)"; [ -n "$v" ] && [ "$v" -gt 0 ] && return 1; [ -n "$v" ] && [ "$v" -lt 0 ] && okc=1; done; [ "$okc" -eq 1 ]; }
t 5.3.3.2.3 "[criterio] complejidad (minclass>=3 o creditos negativos)" c53323
c53324(){ gev maxrepeat 1 3 && ! pamarg pam_pwquality 'maxrepeat\h*=\h*(0|[4-9]|[1-9][0-9]+)\b'; }; t 5.3.3.2.4 "maxrepeat 1-3" c53324
c53325(){ gev maxsequence 1 3 && ! pamarg pam_pwquality 'maxsequence\h*=\h*(0|[4-9]|[1-9][0-9]+)\b'; }; t 5.3.3.2.5 "maxsequence 1-3" c53325
c53326(){ [ "$(pwq dictcheck)" != 0 ] && ! pamarg pam_pwquality 'dictcheck\h*=\h*0\b'; }; t 5.3.3.2.6 "dictcheck" c53326
c53327(){ [ "$(pwq enforcing)" != 0 ] && ! pamarg pam_pwquality 'enforcing=0\b'; }; t 5.3.3.2.7 "pwquality enforcing" c53327
c53328(){ grep -Psq '^\h*enforce_for_root\b' /etc/security/pwquality.conf /etc/security/pwquality.conf.d/*.conf 2>/dev/null; }; t 5.3.3.2.8 "pwquality enforce_for_root" c53328
c53331(){ local v; v="$(grep -Pho '^\h*remember\h*=\h*\K\d+' /etc/security/pwhistory.conf 2>/dev/null | tail -1)"; [ -z "$v" ] && v="$(grep -Po 'pam_pwhistory\.so.*\bremember=\K\d+' /etc/pam.d/common-password)"; [ -n "$v" ] && [ "$v" -ge 24 ]; }
t 5.3.3.3.1 "pwhistory remember >=24" c53331
c53332(){ grep -Piq '^\h*enforce_for_root\b' /etc/security/pwhistory.conf 2>/dev/null || pamarg pam_pwhistory 'enforce_for_root\b'; }; t 5.3.3.3.2 "pwhistory enforce_for_root" c53332
c53333(){ grep -Piq '^\h*use_authtok\b' /etc/security/pwhistory.conf 2>/dev/null || pamarg pam_pwhistory 'use_authtok\b'; }; t 5.3.3.3.3 "pwhistory use_authtok" c53333
c53341(){ ! grep -PHqs -- '^\h*[^#\n\r]+\h+pam_unix\.so\h+([^#\n\r]+\h+)?nullok\b' /etc/pam.d/common-{password,auth,account,session,session-noninteractive}; }; t 5.3.3.4.1 "pam_unix sin nullok" c53341
c53342(){ ! grep -PHqs -- '^\h*[^#\n\r]+\h+pam_unix\.so\h+([^#\n\r]+\h+)?remember=\d+\b' /etc/pam.d/common-{password,auth,account,session,session-noninteractive}; }; t 5.3.3.4.2 "pam_unix sin remember" c53342
c53343(){ grep -Pq '^\h*password\h+[^#\n\r]+\h+pam_unix\.so\h+([^#\n\r]+\h+)?(sha512|yescrypt)\b' /etc/pam.d/common-password; }; t 5.3.3.4.3 "pam_unix hash fuerte" c53343
c53344(){ grep -Pq '^\h*password\h+([^#\n\r]+)\h+pam_unix\.so\h+([^#\n\r]+\h+)?use_authtok\b' /etc/pam.d/common-password; }; t 5.3.3.4.4 "pam_unix use_authtok" c53344
ld(){ grep -Pi "^\h*$1\h+" /etc/login.defs | awk '{print $2}' | tail -1; }
c5411(){ local v; v="$(ld PASS_MAX_DAYS)"; [ -n "$v" ] && [ "$v" -ge 1 ] && [ "$v" -le 365 ] && ! awk -F: '($2~/^\$.+\$/) {if($5 > 365 || $5 < 1) f=1} END{exit !f}' /etc/shadow; }
t 5.4.1.1 "PASS_MAX_DAYS 1-365 ($(ld PASS_MAX_DAYS))" c5411
c5413(){ local v; v="$(ld PASS_WARN_AGE)"; [ -n "$v" ] && [ "$v" -ge 7 ] && ! awk -F: '($2~/^\$.+\$/) {if($6 < 7) f=1} END{exit !f}' /etc/shadow; }
t 5.4.1.3 "PASS_WARN_AGE >=7" c5413
t 5.4.1.4 "ENCRYPT_METHOD sha512/yescrypt" grep -Piq '^\h*ENCRYPT_METHOD\h+(SHA512|YESCRYPT)\b' /etc/login.defs
c5415(){ local v; v="$(useradd -D | awk -F= '/INACTIVE/{print $2}')"; [ "$v" -ge 0 ] 2>/dev/null && [ "$v" -le 45 ] && ! awk -F: '($2~/^\$.+\$/) {if($7=="" || $7 > 45 || $7 < 0) f=1} END{exit !f}' /etc/shadow; }
t 5.4.1.5 "INACTIVE <=45" c5415
c5416(){ local u now; now=$(date -u +%s); while IFS= read -r u; do d=$(chage --list "$u" | grep '^Last password change' | cut -d: -f2 | xargs); [ "$d" = never ] && continue; s=$(date -u -d "$d" +%s 2>/dev/null) || continue; [ "$s" -gt "$now" ] && return 1; done < <(awk -F: '$2~/^\$.+\$/{print $1}' /etc/shadow); return 0; }
t 5.4.1.6 "ultimo cambio de contrasena en el pasado" c5416
c5421(){ [ "$(awk -F: '($3==0){print $1}' /etc/passwd | xargs)" = root ]; }; t 5.4.2.1 "solo root UID 0" c5421
c5422(){ [ -z "$(awk -F: '($1 !~ /^(sync|shutdown|halt|operator|root)$/ && $4=="0"){print $1}' /etc/passwd)" ]; }; t 5.4.2.2 "solo root GID 0" c5422
c5423(){ [ "$(awk -F: '$3=="0"{print $1}' /etc/group | xargs)" = root ]; }; t 5.4.2.3 "solo grupo root GID 0" c5423
c5424(){ passwd -S root | awk '$2 ~ /^(P|L)/{f=1} END{exit !f}'; }; t 5.4.2.4 "acceso root controlado" c5424
c5425(){ local p rp; rp="$(sudo -Hiu root env | grep '^PATH=' | cut -d= -f2)"; [ -n "$rp" ] || return 1; for p in ${rp//:/ }; do [ -z "$p" ] || [ "$p" = . ] && return 1; [ -d "$p" ] || continue; perm "$p" 755 root '.*' || return 1; done; return 0; }
t 5.4.2.5 "integridad PATH de root" c5425
c5426(){ ! grep -Psi -- '^\h*umask\h+((\d{1,2}(\d[^7]|[^2-7]\d)\b)|(u=[rwx]{1,3},)?(((g=[rx]?[rx]?w[rx]?[rx]?\b)(,o=[rwx]{1,3})?)|((g=[wrx]{1,3},)?o=[wrx]{1,3}\b)))' /root/.profile /root/.bashrc 2>/dev/null | grep -q .; }
t 5.4.2.6 "umask de root" c5426
VSH="^($(awk -F/ '$NF != "nologin" {print}' /etc/shells | sed -rn '/^\//{s,/,\\\\/,g;p}' | paste -s -d '|'))$"
c5427(){ [ -z "$(awk -v pat="$VSH" -F: '($1!~/^(root|halt|sync|shutdown|nfsnobody)$/ && ($3<'"$(awk '/^\s*UID_MIN/{print $2}' /etc/login.defs)"' || $3==65534) && $NF~pat){print $1}' /etc/passwd)" ]; }
t 5.4.2.7 "cuentas de sistema sin shell valida" c5427
c5428(){ local u; while IFS= read -r u; do passwd -S "$u" | awk '$2!~/^L/{f=1} END{exit !f}' && return 1; done < <(awk -v pat="$VSH" -F: '($1 != "root" && $NF !~ pat){print $1}' /etc/passwd); return 0; }
t 5.4.2.8 "cuentas sin shell bloqueadas" c5428
c5432(){ local f ok=0; for f in /etc/profile /etc/profile.d/*.sh /etc/bash.bashrc; do [ -f "$f" ] || continue
  grep -Pq '^\h*([^#\n\r]+\h+)?TMOUT=(9[0-9][0-9]|[1-8][0-9]{0,2}|[1-9])\b' "$f" && grep -Pq '\breadonly\h+TMOUT\b|typeset\h+-xr\h+TMOUT' "$f" && grep -Pq '\bexport\b.*\bTMOUT\b|typeset\h+-xr' "$f" && ok=1; done; [ "$ok" -eq 1 ]; }
t 5.4.3.2 "TMOUT <=900 readonly export" c5432
c5433(){ ! grep -PHsi -- '^\h*umask\h++(?!0?[02367]7\b)' /etc/profile /etc/profile.d/*.sh /etc/bash.bashrc | grep -q . && ! grep -PHsi -- '^\h*UMASK\h++(?!0?[02367]7\b)' /etc/login.defs | grep -q . && grep -PHsiq -- '^\h*(umask|UMASK)\h+0?[02367]7\b' /etc/profile /etc/profile.d/*.sh /etc/bash.bashrc /etc/login.defs; }
t 5.4.3.3 "umask por defecto 027" c5433

# =============================== SECCIÓN 6 ===================================
c61111(){ systemctl is-active systemd-journald.service | grep -q '^active'; }; t 6.1.1.1.1 "journald activo" c61111
c61112(){ svc_off "" systemd-journal-remote.socket systemd-journal-remote.service; }; t 6.1.1.1.2 "journal-remote sin uso" c61112
c61113(){ systemd-analyze cat-config systemd/journald.conf 2>/dev/null | grep -Piq '^\h*ForwardToSyslog\h*=\h*yes\b'; }; t 6.1.1.1.3 "[criterio] ForwardToSyslog=yes" c61113
c61114(){ ! find /var/log/journal /run/log/journal -type f -perm /0137 2>/dev/null | grep -q .; }; t 6.1.1.1.4 "[criterio] archivos journal <=0640" c61114
c61115(){ systemd-analyze cat-config systemd/journald.conf 2>/dev/null | grep -Piq '^\h*(SystemMaxUse|SystemKeepFree|RuntimeMaxUse|RuntimeKeepFree|MaxFileSec)\h*=\h*\S'; }; t 6.1.1.1.5 "[criterio] rotacion journald" c61115
c61116(){ [ "$(cfgval systemd/journald.conf Journal Storage | tr A-Z a-z)" = persistent ]; }; t 6.1.1.1.6 "journald Storage=persistent" c61116
c61117(){ [ "$(cfgval systemd/journald.conf Journal Compress | tr A-Z a-z)" = yes ]; }; t 6.1.1.1.7 "journald Compress=yes" c61117
c6121(){ pkg_in rsyslog; }; t 6.1.2.1 "rsyslog instalado" c6121
t 6.1.2.2 "rsyslog habilitado y activo" svc_on rsyslog.service
c6123(){ local v; v="$(grep -Phos -- '^\h*\$FileCreateMode\h+\K0[0-7]{3}\b' /etc/rsyslog.conf /etc/rsyslog.d/*.conf | tail -1)"; [ -n "$v" ] && (( (8#$v & 8#0137) == 0 )); }
t 6.1.2.3 "rsyslog FileCreateMode <=0640" c6123
c6124(){ grep -Phs '^\h*(auth|authpriv|auth,authpriv)\.\*' /etc/rsyslog.conf /etc/rsyslog.d/*.conf | grep -q .; }; t 6.1.2.4 "[criterio] reglas auth en rsyslog" c6124
c6126(){ ! grep -Psiq -- '^\h*(module\(load="?im(tcp|udp)"?\)|input\(type="?im(tcp|udp)"?\b|\$ModLoad\h+im(tcp|udp)|\$(InputTCPServerRun|UDPServerRun)\b)' /etc/rsyslog.conf /etc/rsyslog.d/*.conf; }
t 6.1.2.6 "rsyslog no recibe remoto" c6126
c6127(){ [ -f /etc/logrotate.conf ] && systemctl is-enabled logrotate.timer 2>/dev/null | grep -q enabled; }; t 6.1.2.7 "[criterio] logrotate configurado" c6127
c6131(){ local f m o g; while IFS= read -r -d '' f; do read -r m o g <<<"$(stat -Lc '%a %U %G' "$f")"
  case "$(basename "$f")" in lastlog|lastlog.*|wtmp|wtmp.*|wtmp-*|btmp|btmp.*|btmp-*|README) (( (8#$m & 8#0113) == 0 )) || return 1;;
  *.journal|*.journal~) (( (8#$m & 8#0137) == 0 )) || return 1;;
  *) (( (8#$m & 8#0137) == 0 )) || return 1;; esac
  [[ "$o" =~ ^(root|syslog|systemd-journal)$ ]] || return 1; done < <(find -L /var/log -type f -print0 2>/dev/null); return 0; }
c6131d(){ find -L /var/log -type f \( -perm /0137 -o \( ! -user root ! -user syslog \) \) ! -name 'wtmp*' ! -name 'btmp*' ! -name 'lastlog*' -printf '%m %u %p; ' 2>/dev/null | head -c 200; }
t 6.1.3.1 "permisos de /var/log $(c6131 || c6131d)" c6131
c631(){ pkg_in aide && pkg_in aide-common; }; t 6.3.1 "AIDE instalado" c631
c632(){ systemctl is-enabled dailyaidecheck.timer 2>/dev/null | grep -q enabled && systemctl is-active dailyaidecheck.timer 2>/dev/null | grep -q '^active'; }; t 6.3.2 "AIDE periodico" c632

# =============================== SECCIÓN 7 ===================================
t 7.1.1 "/etc/passwd <=0644" perm /etc/passwd 644 root root
t 7.1.2 "/etc/passwd- <=0644" perm /etc/passwd- 644 root root
t 7.1.3 "/etc/group <=0644" perm /etc/group 644 root root
t 7.1.4 "/etc/group- <=0644" perm /etc/group- 644 root root
t 7.1.5 "/etc/shadow <=0640" perm /etc/shadow 640 root 'root|shadow'
t 7.1.6 "/etc/shadow- <=0640" perm /etc/shadow- 640 root 'root|shadow'
t 7.1.7 "/etc/gshadow <=0640" perm /etc/gshadow 640 root 'root|shadow'
t 7.1.8 "/etc/gshadow- <=0640" perm /etc/gshadow- 640 root 'root|shadow'
t 7.1.9 "/etc/shells <=0644" perm /etc/shells 644 root root
c7110(){ perm_opt /etc/security/opasswd 600 root root && perm_opt /etc/security/opasswd.old 600 root root; }; t 7.1.10 "opasswd <=0600" c7110
EXC='^/(proc|sys|run|dev|snap)(/|$)'
c7111(){ local f; while IFS= read -r f; do [[ "$f" =~ $EXC ]] && continue; return 1; done < <(find / -xdev -type f -perm -0002 2>/dev/null)
  while IFS= read -r f; do [[ "$f" =~ $EXC ]] && continue; return 1; done < <(find / -xdev -type d -perm -0002 ! -perm -1000 2>/dev/null); return 0; }
t 7.1.11 "sin archivos/dirs world-writable" c7111
c7112(){ ! find / -xdev \( -nouser -o -nogroup \) 2>/dev/null | grep -Pv "$EXC" | grep -q .; }; t 7.1.12 "sin archivos sin dueno" c7112
c7113(){ local f; while IFS= read -r f; do dpkg -S "$f" >/dev/null 2>&1 || return 1; done < <(find / -xdev -type f \( -perm -4000 -o -perm -2000 \) 2>/dev/null); return 0; }
t 7.1.13 "[criterio] SUID/SGID solo de paquetes" c7113
t 7.2.1 "contrasenas en shadow" bash -c "! awk -F: '(\$2 != \"x\"){f=1} END{exit !f}' /etc/passwd"
t 7.2.2 "sin contrasenas vacias" bash -c "! awk -F: '(\$2 == \"\"){f=1} END{exit !f}' /etc/shadow"
c723(){ local g; for g in $(cut -d: -f4 /etc/passwd | sort -u); do getent group "$g" >/dev/null || return 1; done; }; t 7.2.3 "grupos de passwd existen" c723
c724(){ [ -z "$(awk -F: '($1=="shadow"){print $NF}' /etc/group)" ] && [ -z "$(awk -F: -v g="$(getent group shadow | cut -d: -f3)" '($4==g){print $1}' /etc/passwd)" ]; }; t 7.2.4 "grupo shadow vacio" c724
t 7.2.5 "sin UID duplicados" bash -c "[ -z \"\$(cut -d: -f3 /etc/passwd | sort | uniq -d)\" ]"
t 7.2.6 "sin GID duplicados" bash -c "[ -z \"\$(cut -d: -f3 /etc/group | sort | uniq -d)\" ]"
t 7.2.7 "sin nombres de usuario duplicados" bash -c "[ -z \"\$(cut -d: -f1 /etc/passwd | sort | uniq -d)\" ]"
t 7.2.8 "sin nombres de grupo duplicados" bash -c "[ -z \"\$(cut -d: -f1 /etc/group | sort | uniq -d)\" ]"
USERS="$(awk -v pat="$VSH" -F: '$(NF) ~ pat {print $1" "$(NF-1)}' /etc/passwd | grep -v '^root ')"
c729(){ local u h; while read -r u h; do [ -n "$u" ] || continue; [ -d "$h" ] || return 1; perm "$h" 750 "$u" '.*' || return 1; done <<<"$USERS"; }
t 7.2.9 "homes de usuarios interactivos" c729
c7210(){ local u h f; while read -r u h; do [ -d "$h" ] || continue
  for f in "$h"/.forward "$h"/.rhosts; do [ -e "$f" ] && return 1; done
  [ -e "$h/.netrc" ] && { perm "$h/.netrc" 600 "$u" '.*' || return 1; }
  [ -e "$h/.bash_history" ] && { perm "$h/.bash_history" 600 "$u" '.*' || return 1; }
  while IFS= read -r -d '' f; do perm "$f" 644 "$u" '.*' || return 1; done < <(find "$h" -maxdepth 1 -type f -name '.*' ! -name .netrc ! -name .bash_history -print0)
  done <<<"$USERS"; }
t 7.2.10 "dot files de usuarios" c7210
c7211(){ local u h d; while read -r u h; do [ -d "$h" ] || continue
  while IFS= read -r -d '' d; do perm "$d" 750 "$u" '.*' || return 1; done < <(find "$h" -mindepth 1 -maxdepth 1 -type d -name '.*' -print0); done <<<"$USERS"; }
t 7.2.11 "dot dirs de usuarios" c7211

# ------------------------------ resumen --------------------------------------
TOT=$(($(wc -l < "$OUT")-1)); P=$(grep -c ',PASS,' "$OUT")
echo "Fase: $FASE | Controles evaluados: $TOT | PASS: $P | FAIL: $((TOT-P)) | I1 = $(awk -v p=$P -v t=$TOT 'BEGIN{printf "%.1f", 100*p/t}') %"
echo "Resultados: $OUT"
sha256sum "$OUT"
