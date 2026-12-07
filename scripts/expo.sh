#!/usr/bin/env bash
# Medicion de exposicion PRIO-CIS: 10 repeticiones por servidor (Nmap)
FASE="${1:-LB}"; D=/home/kali/proyecto/expo_$FASE; mkdir -p "$D"
for i in $(seq -w 1 10); do
  for T in UBU:192.168.56.10 WIN:192.168.56.30; do
    S=${T%%:*}; IP=${T#*:}
    echo "$(date '+%F %T') inicio $S rep $i" | tee -a "$D/bitacora.txt"
    nmap -Pn -sS -sU -p T:1-65535,U:53,67,68,69,123,135,137,138,139,161,445,500,1900,3389,4500,5353,5355 \
      -sV --version-light \
      --script smb-protocols,smb2-security-mode,ssh2-enum-algos,rdp-enum-encryption,ssl-enum-ciphers \
      -oX "$D/${S}_rep$i.xml" "$IP" > /dev/null 2>&1
    echo "$(date '+%F %T') fin $S rep $i" | tee -a "$D/bitacora.txt"
  done
done
echo "$(date '+%F %T') FIN $FASE" | tee -a "$D/bitacora.txt"
