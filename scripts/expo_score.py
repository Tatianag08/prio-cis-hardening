"""expo_score.py — Indicadores de exposición PRIO-CIS a partir de los XML de Nmap.
I2 = puertos en estado 'open' (TCP + UDP confirmados; open|filtered no cuenta)
I3 = servicios abiertos que revelan versión (atributo 'version' no vacío)
I4 = número de debilidades de protocolo presentes de la lista fija W1..W8
Uso: python3 expo_score.py <carpeta_xml> <fase>"""
import sys,glob,os,re,csv,statistics as st,xml.etree.ElementTree as ET
CIS_SSH_WEAK=r'(3des|blowfish|cast128|aes(128|192|256))-cbc|arcfour|rijndael-cbc|diffie-hellman-group1-sha1|diffie-hellman-group14-sha1|diffie-hellman-group-exchange-sha1|hmac-md5|hmac-ripemd160|hmac-sha1-96|umac-64@openssh\.com|umac-64-etm@openssh\.com|umac-128-etm@openssh\.com'
W={'W1':'SMBv1 habilitado','W2':'Firma SMB no obligatoria','W3':'NetBIOS expuesto (TCP 139 / UDP 137)','W4':'TLS 1.0/1.1 aceptado',
   'W5':'Cifrados TLS débiles (3DES/RC4/NULL/EXPORT o nota C-F)','W6':'RDP acepta capa sin NLA','W7':'SSH ofrece algoritmos débiles (lista CIS)',
   'W8':'Administración sin cifrar expuesta (HTTP 5985, Telnet 23, FTP 21)'}
def score(f):
    r=ET.parse(f).getroot(); opened=[]; ver=0; flags=set(); scripts={}
    for p in r.iter('port'):
        s=p.find('state').attrib['state']; pid=int(p.attrib['portid']); pr=p.attrib['protocol']
        for sc in p.findall('script'): scripts[(pr,pid,sc.attrib['id'])]=sc.attrib['output']
        if s!='open': continue
        opened.append(f"{pr}/{pid}")
        sv=p.find('service')
        if sv is not None and sv.attrib.get('version','').strip(): ver+=1
    for hs in r.iter('hostscript'):
        for sc in hs.findall('script'): scripts[('host',0,sc.attrib['id'])]=sc.attrib['output']
    smbp=scripts.get(('host',0,'smb-protocols'),'')
    if re.search(r'NT LM 0\.12|SMBv1',smbp): flags.add('W1')
    if 'not required' in scripts.get(('host',0,'smb2-security-mode'),''): flags.add('W2')
    if 'tcp/139' in opened or 'udp/137' in opened: flags.add('W3')
    for (pr,pid,sid),out in scripts.items():
        if sid=='ssl-enum-ciphers':
            if re.search(r'TLSv1\.[01]:',out): flags.add('W4')
            if re.search(r'3DES|RC4|NULL|EXPORT| - [CDEF]\b',out): flags.add('W5')
        if sid=='rdp-enum-encryption' and re.search(r'Native RDP: SUCCESS|SSL: SUCCESS',out): flags.add('W6')
        if sid=='ssh2-enum-algos' and re.search(CIS_SSH_WEAK,out): flags.add('W7')
    if any(x in opened for x in ('tcp/5985','tcp/23','tcp/21')): flags.add('W8')
    el=float(r.find('runstats/finished').attrib.get('elapsed',0))
    return len(opened),ver,len(flags),sorted(flags),opened,el
def resumen(v):
    q=st.quantiles(v,n=4) if len(set(v))>1 else [v[0]]*3
    m=st.mean(v); return st.median(v),q[2]-q[0],(st.pstdev(v)/m*100 if m else 0)
if __name__=='__main__':
    d,fase=sys.argv[1],sys.argv[2]; rows=[]
    for f in sorted(glob.glob(os.path.join(d,'*_rep*.xml'))):
        h,rep=re.match(r'(\w+)_rep(\d+)',os.path.basename(f)).groups()
        i2,i3,i4,fl,op,el=score(f); rows.append([fase,h,int(rep),i2,i3,i4,' '.join(fl),' '.join(op),el])
    out=f'datos/expo_{fase}.csv'
    with open(out,'w',newline='') as fh:
        w=csv.writer(fh); w.writerow(['fase','host','rep','I2_puertos_abiertos','I3_servicios_con_version','I4_debilidades','debilidades','puertos_abiertos','duracion_s']); w.writerows(rows)
    for h in sorted(set(r[1] for r in rows)):
        R=[r for r in rows if r[1]==h]
        for k,i in [('I2',3),('I3',4),('I4',5),('dur',8)]:
            med,iqr,cv=resumen([r[i] for r in R]); print(f"{fase} {h} {k}: mediana={med} RIC={iqr:.2f} CV={cv:.1f}% n={len(R)}")
        print('   puertos (rep1):',R[0][7]); print('   debilidades (rep1):',R[0][6])
