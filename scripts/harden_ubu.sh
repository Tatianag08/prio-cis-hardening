#!/usr/bin/env bash
# =============================================================================
# harden_ubu.sh — Aplicación de controles CIS Ubuntu 26.04 v1.0.0 L1 Server
#                 Matriz PRIO-CIS v1.1 — por bloque de dominio común
# Uso:  sudo bash harden_ubu.sh <BLOQUE>
#   P  = preparación de paquetes (requiere NAT temporal; ejecutar UNA vez antes de los bloques)
#   D5 = Registro y auditoría       D6 = Sistema de archivos y permisos
#   D3 = Servicios y protocolos     D4 = Cortafuegos
#   D2 = Acceso remoto (SSH)        D1 = Cuentas y autenticación
# Registra inicio/fin (esfuerzo E1) en ~adminlab/resultados/bitacora_hardening_ubu.csv
# Excluidos por la matriz (no se tocan): 1.1.2.3-7.x (X2), 1.7.x (X1), 1.2.2.1, 5.3.1.x,
#   6.1.2.5 (X4), 2.3.2.x (X1). 2.1.14 Samba: alternativa X3 (Samba restringido, bloque D3).
# =============================================================================
set -u
umask 022   # los archivos de configuración se crean legibles (644); los sensibles se restringen explícitamente
[ "$(id -u)" -eq 0 ] || { echo "Ejecutar con sudo"; exit 1; }
B="${1:-}"; [[ "$B" =~ ^(P|D1|D2|D3|D4|D5|D6)$ ]] || { echo "Bloque invalido: P|D1..D6"; exit 1; }
RES=/home/adminlab/resultados; mkdir -p "$RES"; BIT="$RES/bitacora_hardening_ubu.csv"
[ -f "$BIT" ] || echo "bloque,inicio,fin,segundos" > "$BIT"
LOG="$RES/harden_${B}.log"; exec > >(tee -a "$LOG") 2>&1
T0=$(date +%s); echo "=== Bloque $B inicio $(date '+%F %T') ==="
say(){ echo "[+] $*"; }
pkg_in(){ dpkg-query -W -f='${db:Status-Status}' "$1" 2>/dev/null | grep -qx installed; }
setkv(){ # setkv archivo clave valor  (clave = valor; reemplaza o agrega)
  local f="$1" k="$2" v="$3"; touch "$f"
  if grep -Pq "^\h*#?\h*${k}\h*=" "$f"; then sed -ri "s|^\s*#?\s*${k}\s*=.*|${k} = ${v}|" "$f"; else echo "${k} = ${v}" >> "$f"; fi; }
disable_mod(){ local m="${1//-/_}"; printf 'install %s /bin/false\nblacklist %s\n' "$m" "$m" > "/etc/modprobe.d/cis-${m}.conf"; modprobe -r "$m" 2>/dev/null || true; }
KREL="$(uname -r)"

case "$B" in
# -----------------------------------------------------------------------------
P)  say "Paquetes requeridos por controles aplicables (NAT temporal)"
    apt-get update
    DEBIAN_FRONTEND=noninteractive apt-get install -y aide aide-common apparmor-utils libpam-pwquality
    say "Hecho. Apague la VM y retire el adaptador NAT antes de continuar." ;;
# -----------------------------------------------------------------------------
D5) say "6.1.1.1.5-7 journald: Storage, Compress, rotación"
    mkdir -p /etc/systemd/journald.conf.d
    cat > /etc/systemd/journald.conf.d/60-cis.conf <<'EOF'
[Journal]
Storage=persistent
Compress=yes
SystemMaxUse=1G
SystemKeepFree=500M
RuntimeMaxUse=200M
RuntimeKeepFree=50M
MaxFileSec=1month
EOF
    systemctl restart systemd-journald
    say "6.1.1.1.4 permisos de archivos del journal"
    find /var/log/journal /run/log/journal -type f -perm /0137 -exec chmod g-wx,o-rwx {} + 2>/dev/null
    say "6.1.2.3 rsyslog FileCreateMode 0640"
    grep -Pq '^\h*\$FileCreateMode' /etc/rsyslog.conf && sed -ri 's/^\s*\$FileCreateMode.*/$FileCreateMode 0640/' /etc/rsyslog.conf || echo '$FileCreateMode 0640' >> /etc/rsyslog.conf
    systemctl restart rsyslog
    say "5.2.3 registro de sudo: sudo-rs registra siempre por syslog (authpriv); con sudo clásico se agrega logfile"
    if ! pkg_in sudo-rs; then echo 'Defaults logfile="/var/log/sudo.log"' > /etc/sudoers.d/60-cis-logfile; chmod 440 /etc/sudoers.d/60-cis-logfile
      visudo -cq || { echo "ERROR sudoers"; rm -f /etc/sudoers.d/60-cis-logfile; }; fi
    say "6.1.3.1 permisos y propietarios en /var/log"
    find -L /var/log -type f \( -name 'wtmp*' -o -name 'btmp*' -o -name 'lastlog*' \) -exec chmod o-w,u-x,g-x {} + 2>/dev/null
    find -L /var/log -type f ! \( -name 'wtmp*' -o -name 'btmp*' -o -name 'lastlog*' \) -perm /0137 -exec chmod g-wx,o-rwx {} + 2>/dev/null
    find -L /var/log -type f ! -user root ! -user syslog -exec chown root {} + 2>/dev/null ;;
# -----------------------------------------------------------------------------
D6) say "1.1.1.x módulos de sistemas de archivos"
    for m in cramfs freevxfs hfs hfsplus jffs2 firewire-core usb-storage; do disable_mod "$m"; done
    say "1.1.1.11 módulos fs sin uso (excepto los montados o cargados)"
    MNT="$(findmnt -kno FSTYPE | sort -u)"
    while IFS= read -r f; do m="${f%%.ko*}"; m="${m//-/_}"
      grep -qx "$m" <<<"$MNT" && continue
      lsmod | awk '{print $1}' | grep -qx "$m" && continue
      printf 'install %s /bin/false\n' "$m" >> /etc/modprobe.d/cis-fs-sin-uso.conf
    done < <(find "/lib/modules/$KREL/kernel/fs" -type f -name '*.ko*' -printf '%f\n' | sort -u)
    sort -u -o /etc/modprobe.d/cis-fs-sin-uso.conf /etc/modprobe.d/cis-fs-sin-uso.conf
    say "1.1.2.1.x /tmp noexec (tmpfs) y 1.1.2.2.x /dev/shm"
    mkdir -p /etc/systemd/system/tmp.mount.d
    printf '[Mount]\nOptions=mode=1777,strictatime,nosuid,nodev,noexec,size=50%%,nr_inodes=1m\n' > /etc/systemd/system/tmp.mount.d/60-cis.conf
    grep -Pq '^\h*tmpfs\h+/dev/shm' /etc/fstab || echo 'tmpfs /dev/shm tmpfs defaults,rw,nosuid,nodev,noexec,relatime 0 0' >> /etc/fstab
    systemctl daemon-reload; mount -o remount,nosuid,nodev,noexec /tmp 2>/dev/null; mount -o remount,nosuid,nodev,noexec /dev/shm
    say "1.2.1.3-9 permisos de APT"
    chmod 755 /etc/apt/trusted.gpg.d /usr/share/keyrings /etc/apt/sources.list.d; chown root:root /etc/apt/trusted.gpg.d /usr/share/keyrings /etc/apt/sources.list.d
    find /usr/share/keyrings /etc/apt/trusted.gpg.d /etc/apt/keyrings -maxdepth 1 -type f -exec chmod 644 {} + -exec chown root:root {} + 2>/dev/null
    find /etc/apt/sources.list.d -maxdepth 1 -type f -exec chmod 644 {} + -exec chown root:root {} +
    [ -d /etc/apt/auth.conf.d ] && { chmod 755 /etc/apt/auth.conf.d; find /etc/apt/auth.conf.d -type f -exec chmod 640 {} +; }
    say "1.3.1.x AppArmor"
    pkg_in apparmor-utils || echo "AVISO: apparmor-utils no instalado (bloque P)"
    systemctl enable --now apparmor.service
    say "1.4.2 permisos de grub.cfg"
    chown root:root /boot/grub/grub.cfg; chmod 600 /boot/grub/grub.cfg
    say "1.5.x protecciones del kernel"
    cat > /etc/sysctl.d/99-cis-d6-kernel.conf <<'EOF'
fs.protected_hardlinks = 1
kernel.yama.ptrace_scope = 1
fs.suid_dumpable = 0
kernel.dmesg_restrict = 1
kernel.kptr_restrict = 1
kernel.randomize_va_space = 2
kernel.apparmor_restrict_unprivileged_unconfined = 1
EOF
    sysctl -q -p /etc/sysctl.d/99-cis-d6-kernel.conf
    pkg_in prelink && { prelink -ua 2>/dev/null; apt-get purge -y prelink; }
    if pkg_in apport; then sed -ri 's/^\s*enabled\s*=.*/enabled=0/' /etc/default/apport; systemctl disable --now apport.service 2>/dev/null; systemctl mask apport.service; fi
    echo '* hard core 0' > /etc/security/limits.d/60-cis-core.conf
    mkdir -p /etc/systemd/coredump.conf.d; printf '[Coredump]\nProcessSizeMax=0\nStorage=none\n' > /etc/systemd/coredump.conf.d/60-cis.conf
    say "2.4.x permisos de cron"
    chown root:root /etc/crontab; chmod 600 /etc/crontab
    for d in /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /etc/cron.yearly /etc/cron.d; do [ -d "$d" ] && { chown root:root "$d"; chmod 700 "$d"; }; done
    rm -f /etc/cron.deny; touch /etc/cron.allow; chown root:root /etc/cron.allow; chmod 640 /etc/cron.allow
    say "5.4.3.3 umask por defecto 027 / 5.4.2.6 umask de root"
    printf 'umask 027\n' > /etc/profile.d/60-cis-umask.sh
    sed -ri 's/^\s*UMASK\s+.*/UMASK\t\t027/' /etc/login.defs; grep -Pq '^\h*UMASK\h' /etc/login.defs || echo -e 'UMASK\t\t027' >> /etc/login.defs
    sed -ri 's/^(\s*umask\s+)0?0?22\b/\1027/' /etc/profile /etc/bash.bashrc /root/.profile /root/.bashrc 2>/dev/null
    # Incidencia F-02 (05/12/2026): con «obey pam restrictions = yes», smbd abre sesión PAM y pam_umask aplica 027
    # a los archivos del recurso compartido -> usr_ro pierde lectura. Ajuste compatible: Samba no aplica restricciones PAM.
    if [ -f /etc/samba/smb.conf ]; then sed -ri 's/^(\s*obey pam restrictions\s*=\s*)yes/\1no/I' /etc/samba/smb.conf; testparm -s >/dev/null 2>&1 && systemctl restart smbd; fi
    say "6.3.x AIDE"
    if pkg_in aide; then
      [ -f /var/lib/aide/aide.db ] || { say "Inicializando base de AIDE (puede tardar varios minutos)"; aideinit -y -f >/dev/null 2>&1 || aide --config /etc/aide/aide.conf --init; [ -f /var/lib/aide/aide.db.new ] && cp -f /var/lib/aide/aide.db.new /var/lib/aide/aide.db; }
      systemctl enable --now dailyaidecheck.timer 2>/dev/null
    else echo "AVISO: aide no instalado (bloque P)"; fi
    say "7.1.x permisos de archivos críticos"
    chmod 644 /etc/passwd /etc/passwd- /etc/group /etc/group- /etc/shells; chown root:root /etc/passwd /etc/passwd- /etc/group /etc/group- /etc/shells
    chmod 640 /etc/shadow /etc/shadow- /etc/gshadow /etc/gshadow-; chown root:shadow /etc/shadow /etc/shadow- /etc/gshadow /etc/gshadow-
    [ -e /etc/security/opasswd ] && { chmod 600 /etc/security/opasswd; chown root:root /etc/security/opasswd; }
    say "7.1.11 archivos/directorios world-writable"
    find / -xdev -type f -perm -0002 ! -path '/proc/*' ! -path '/sys/*' ! -path '/run/*' ! -path '/dev/*' ! -path '/snap/*' -print -exec chmod o-w {} + 2>/dev/null
    find / -xdev -type d -perm -0002 ! -perm -1000 ! -path '/proc/*' ! -path '/sys/*' ! -path '/run/*' ! -path '/dev/*' ! -path '/snap/*' -print -exec chmod +t {} + 2>/dev/null ;;
# -----------------------------------------------------------------------------
D3) say "1.2.1.10-15 repositorios https y opciones de APT"
    sed -ri 's#http://#https://#g' /etc/apt/sources.list.d/*.sources 2>/dev/null
    sed -ri 's#^(\s*deb(-src)?\s+(\[[^]]*\]\s+)?)http://#\1https://#' /etc/apt/sources.list 2>/dev/null
    cat > /etc/apt/apt.conf.d/60-cis <<'EOF'
APT::Get::AllowInsecureRepositories "false";
APT::Get::AllowWeakRepositories "false";
APT::Get::AllowDowngradeToInsecureRepositories "false";
Acquire::Check-Date "true";
EOF
    say "2.2.x clientes inseguros"
    for p in telnet inetutils-telnet ftp tnftp nis rsh-client talk ldap-utils; do pkg_in "$p" && DEBIAN_FRONTEND=noninteractive apt-get purge -y "$p"; done
    say "2.1.23 solo servicios aprobados: LLMNR/mDNS de systemd-resolved desactivados"
    mkdir -p /etc/systemd/resolved.conf.d; printf '[Resolve]\nLLMNR=no\nMulticastDNS=no\n' > /etc/systemd/resolved.conf.d/60-cis.conf
    systemctl restart systemd-resolved
    say "2.1.22 MTA solo local (postfix llegó como dependencia de aide/bsd-mailx)"
    if pkg_in postfix; then postconf -e 'inet_interfaces = loopback-only'; systemctl restart postfix; fi
    say "2.1.14 (X3) Samba restringido: SMB3, firma obligatoria, sin invitados, solo enp0s3, sin NetBIOS"
    cp -n /etc/samba/smb.conf /etc/samba/smb.conf.pre-cis
    sed -i '/^# CIS-PRIO-INICIO/,/^# CIS-PRIO-FIN/d' /etc/samba/smb.conf
    sed -i '0,/^\[global\]/s//[global]\n# CIS-PRIO-INICIO\n   server min protocol = SMB3\n   server signing = mandatory\n   map to guest = never\n   restrict anonymous = 2\n   interfaces = lo enp0s3\n   bind interfaces only = yes\n   disable netbios = yes\n   smb ports = 445\n# CIS-PRIO-FIN/' /etc/samba/smb.conf
    sed -ri 's/^(\s*map to guest\s*=\s*bad user)/#\1/' /etc/samba/smb.conf
    testparm -s >/dev/null 2>&1 && systemctl restart smbd || { echo "ERROR smb.conf: se restaura"; cp /etc/samba/smb.conf.pre-cis /etc/samba/smb.conf; systemctl restart smbd; }
    systemctl disable --now nmbd 2>/dev/null; systemctl mask nmbd 2>/dev/null
    say "3.2.x módulos de protocolos de red"
    for m in atm can dccp rds sctp tipc; do disable_mod "$m"; done
    while IFS= read -r f; do m="${f%%.ko*}"; m="${m//-/_}"
      lsmod | awk '{print $1}' | grep -qx "$m" && continue
      printf 'install %s /bin/false\n' "$m" >> /etc/modprobe.d/cis-net-sin-uso.conf
    done < <(find "/lib/modules/$KREL/kernel/net" -type f -name '*.ko*' ! -path '*/netfilter/*' -printf '%f\n' | sort -u)
    sort -u -o /etc/modprobe.d/cis-net-sin-uso.conf /etc/modprobe.d/cis-net-sin-uso.conf
    say "3.3.x parámetros de red"
    cat > /etc/sysctl.d/99-cis-d3-red.conf <<'EOF'
net.ipv4.ip_forward = 0
net.ipv4.conf.all.forwarding = 0
net.ipv4.conf.default.forwarding = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.icmp_ignore_bogus_error_responses = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.default.secure_redirects = 0
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv4.conf.all.log_martians = 1
net.ipv4.conf.default.log_martians = 1
net.ipv4.tcp_syncookies = 1
net.ipv4.conf.all.route_localnet = 0
net.ipv6.conf.all.forwarding = 0
net.ipv6.conf.default.forwarding = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv6.conf.default.accept_source_route = 0
net.ipv6.conf.all.accept_ra = 0
net.ipv6.conf.default.accept_ra = 0
EOF
    sysctl -q -p /etc/sysctl.d/99-cis-d3-red.conf; sysctl -q -w net.ipv4.route.flush=1 net.ipv6.route.flush=1 ;;
# -----------------------------------------------------------------------------
D4) say "4.1.x UFW (permitir solo SSH y SMB desde LAB-SEC)"
    pkg_in ufw || { echo "ERROR: ufw no instalado"; exit 1; }
    # UFW aplica /etc/ufw/sysctl.conf despues de sysctl.d: se alinea con los valores CIS
    for kv in net/ipv4/conf/all/accept_redirects=0 net/ipv4/conf/default/accept_redirects=0 net/ipv6/conf/all/accept_redirects=0 net/ipv6/conf/default/accept_redirects=0 \
              net/ipv4/icmp_echo_ignore_broadcasts=1 net/ipv4/icmp_ignore_bogus_error_responses=1 net/ipv4/conf/all/log_martians=1 net/ipv4/conf/default/log_martians=1 \
              net/ipv4/tcp_syncookies=1 net/ipv4/conf/all/accept_source_route=0 net/ipv4/conf/default/accept_source_route=0 net/ipv6/conf/all/accept_source_route=0 net/ipv6/conf/default/accept_source_route=0; do
      k="${kv%%=*}"; v="${kv#*=}"; sed -ri "s|^\s*#?\s*${k}\s*=.*|${k}=${v}|" /etc/ufw/sysctl.conf; done
    ufw --force reset >/dev/null
    ufw default deny incoming; ufw default allow outgoing; ufw default deny routed
    ufw allow in on lo; ufw deny in from 127.0.0.0/8; ufw deny in from ::1
    ufw allow from 192.168.56.0/24 to any port 22 proto tcp
    ufw allow from 192.168.56.0/24 to any port 445 proto tcp
    ufw logging on
    ufw --force enable; systemctl enable --now ufw.service; ufw status verbose ;;
# -----------------------------------------------------------------------------
D2) say "1.6.5 / 1.6.10 / 5.1.6 banner de SSH"
    printf 'Acceso restringido a personal autorizado. Las actividades pueden ser registradas y auditadas.\n' > /etc/issue.net
    chown root:root /etc/issue.net; chmod 644 /etc/issue.net
    say "5.1.x configuración de sshd (drop-in con prioridad)"
    cat > /etc/ssh/sshd_config.d/00-cis.conf <<'EOF'
# CIS Ubuntu 26.04 v1.0.0 L1 - PRIO-CIS (primer valor leído prevalece)
Banner /etc/issue.net
Ciphers aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes192-ctr,aes128-ctr
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp521,ecdh-sha2-nistp384,ecdh-sha2-nistp256,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,diffie-hellman-group-exchange-sha256
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512,hmac-sha2-256
ClientAliveInterval 15
ClientAliveCountMax 3
DisableForwarding yes
GSSAPIAuthentication no
HostbasedAuthentication no
IgnoreRhosts yes
LoginGraceTime 60
LogLevel VERBOSE
MaxAuthTries 4
MaxSessions 10
MaxStartups 10:30:60
PermitEmptyPasswords no
PermitRootLogin no
PermitUserEnvironment no
UsePAM yes
AllowUsers adminlab
EOF
    chmod 600 /etc/ssh/sshd_config.d/00-cis.conf
    chown root:root /etc/ssh/sshd_config /etc/ssh/sshd_config.d; chmod 600 /etc/ssh/sshd_config; chmod 755 /etc/ssh/sshd_config.d
    for f in /etc/ssh/ssh_host_*_key; do chown root:root "$f"; chmod 600 "$f"; done
    for f in /etc/ssh/ssh_host_*_key.pub; do chown root:root "$f"; chmod 644 "$f"; done
    if sshd -t; then systemctl reload ssh || systemctl restart ssh; sshd -T | grep -Ei '^(ciphers|kexalgorithms|macs|maxauthtries|allowusers|permitrootlogin) '
    else echo "ERROR: configuración sshd inválida, se revierte"; rm -f /etc/ssh/sshd_config.d/00-cis.conf; fi ;;
# -----------------------------------------------------------------------------
D1) say "1.6.x banners y motd sin información del sistema"
    printf 'Acceso restringido a personal autorizado. Las actividades pueden ser registradas y auditadas.\n' > /etc/issue
    chown root:root /etc/issue /etc/issue.net; chmod 644 /etc/issue /etc/issue.net
    [ -e /etc/motd ] && { chmod 644 /etc/motd; chown root:root /etc/motd; }
    for f in $(grep -l 'pam_motd' /etc/pam.d/* 2>/dev/null); do sed -ri 's/^(\s*session\s+(optional|required)\s+pam_motd\.so.*)/# CIS 1.6.4: \1/' "$f"; done
    for u in update-notifier-motd.service update-notifier-motd.timer; do systemctl disable --now "$u" 2>/dev/null; systemctl mask "$u" 2>/dev/null; done
    say "1.4.1 contraseña de GRUB (arranque normal sin restricción)"
    if ! grep -q '^set superusers' /boot/grub/grub.cfg; then
      read -rsp "Contraseña para GRUB (anótela en privado): " GP1; echo; read -rsp "Repita: " GP2; echo
      if [ -n "$GP1" ] && [ "$GP1" = "$GP2" ]; then
        H="$(printf '%s\n%s\n' "$GP1" "$GP1" | grub-mkpasswd-pbkdf2 | awk '/grub.pbkdf2/{print $NF}')"
        printf '#!/bin/sh\nexec tail -n +3 $0\nset superusers="grubadmin"\npassword_pbkdf2 grubadmin %s\n' "$H" > /etc/grub.d/40_custom_cis
        chmod 755 /etc/grub.d/40_custom_cis
        grep -q -- '--unrestricted' /etc/grub.d/10_linux || sed -ri 's/^(CLASS="--class gnu-linux --class gnu --class os)"/\1 --unrestricted"/' /etc/grub.d/10_linux
        update-grub; chmod 600 /boot/grub/grub.cfg
      else echo "AVISO: contraseñas no coinciden; 1.4.1 sin aplicar"; fi
    fi
    say "5.2.x sudo y su"
    printf 'Defaults use_pty\nDefaults timestamp_timeout=15\n' > /etc/sudoers.d/60-cis-sudo; chmod 440 /etc/sudoers.d/60-cis-sudo
    visudo -cq || { echo "ERROR sudoers"; rm -f /etc/sudoers.d/60-cis-sudo; }
    getent group sugroup >/dev/null || groupadd sugroup
    grep -Pq '^\h*auth\h+required\h+pam_wheel\.so.*group=sugroup' /etc/pam.d/su || sed -i '0,/^auth/s//auth       required   pam_wheel.so use_uid group=sugroup\nauth/' /etc/pam.d/su
    say "5.3.x PAM: faillock, pwquality, pwhistory, sin nullok"
    pkg_in libpam-pwquality || echo "AVISO: libpam-pwquality no instalado (bloque P)"
    cat > /usr/share/pam-configs/faillock <<'EOF'
Name: Enable pam_faillock to deny access
Default: yes
Priority: 0
Auth-Type: Primary
Auth:
	[default=die]	pam_faillock.so authfail
EOF
    cat > /usr/share/pam-configs/faillock_notify <<'EOF'
Name: Notify of failed login attempts and reset count upon success
Default: yes
Priority: 1024
Auth-Type: Primary
Auth:
	requisite	pam_faillock.so preauth
Account-Type: Primary
Account:
	required	pam_faillock.so
EOF
    cat > /usr/share/pam-configs/pwhistory <<'EOF'
Name: pwhistory password history checking
Default: yes
Priority: 1024
Password-Type: Primary
Password:
	requisite	pam_pwhistory.so remember=24 enforce_for_root try_first_pass use_authtok
EOF
    sed -ri 's/\s+nullok\b//' /usr/share/pam-configs/unix
    setkv /etc/security/faillock.conf deny 5
    setkv /etc/security/faillock.conf unlock_time 900
    mkdir -p /etc/security/pwquality.conf.d
    cat > /etc/security/pwquality.conf.d/50-cis.conf <<'EOF'
difok = 2
minlen = 14
minclass = 3
maxrepeat = 3
maxsequence = 3
dictcheck = 1
enforcing = 1
enforce_for_root
EOF
    printf 'remember = 24\nenforce_for_root\nuse_authtok\n' > /etc/security/pwhistory.conf
    DEBIAN_FRONTEND=noninteractive pam-auth-update --enable unix faillock faillock_notify pwquality pwhistory --force
    grep -E 'pam_(unix|faillock|pwquality|pwhistory)' /etc/pam.d/common-auth /etc/pam.d/common-account /etc/pam.d/common-password
    say "5.4.1.x caducidad e inactividad de contraseñas"
    sed -ri 's/^\s*PASS_MAX_DAYS\s+.*/PASS_MAX_DAYS\t365/; s/^\s*PASS_WARN_AGE\s+.*/PASS_WARN_AGE\t7/' /etc/login.defs
    grep -Pq '^\h*ENCRYPT_METHOD\h+(SHA512|YESCRYPT)' /etc/login.defs || echo -e 'ENCRYPT_METHOD\tYESCRYPT' >> /etc/login.defs
    useradd -D -f 45
    awk -F: '($2~/^\$.+\$/){print $1}' /etc/shadow | while read -r u; do chage --maxdays 365 --warndays 7 --inactive 45 "$u"; done
    say "5.4.3.2 TMOUT de sesión"
    printf 'TMOUT=900\nreadonly TMOUT\nexport TMOUT\n' > /etc/profile.d/60-cis-tmout.sh
    say "5.4.2.5 PATH de root (solo directorios existentes, propiedad de root, sin escritura de grupo/otros)"
    echo "PATH de root: $(sudo -Hiu root env | grep '^PATH=')"
    say "7.2.10 dot files de usuarios interactivos"
    # Solo usuarios interactivos reales: UID >= UID_MIN, shell listada en /etc/shells y home bajo /home (nunca /bin, /, etc.)
    UMIN="$(awk '/^\s*UID_MIN/{print $2}' /etc/login.defs)"; VSH="^($(awk -F/ '$NF != "nologin" {print}' /etc/shells | sed -rn '/^\//{s,/,\\\\/,g;p}' | paste -s -d '|'))$"
    awk -F: -v min="${UMIN:-1000}" -v pat="$VSH" '($3>=min && $3!=65534 && $NF~pat){print $6}' /etc/passwd | while read -r h; do
      [[ "$h" == /home/* ]] || continue; [ -L "$h" ] && continue; [ -d "$h" ] || continue
      find "$h" -maxdepth 1 -type f -name '.*' -exec chmod u-x,go-wx {} +; [ -e "$h/.bash_history" ] && chmod 600 "$h/.bash_history"; [ -e "$h/.netrc" ] && chmod 600 "$h/.netrc"
      rm -f "$h/.forward" "$h/.rhosts"; chmod 750 "$h"; done ;;
esac

T1=$(date +%s); echo "$B,$(date -d @$T0 '+%F %T'),$(date -d @$T1 '+%F %T'),$((T1-T0))" >> "$BIT"
echo "=== Bloque $B fin $(date '+%F %T') ($((T1-T0)) s) — reinicie y ejecute pf.sh ==="
