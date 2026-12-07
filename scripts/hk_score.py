import re,csv,sys,json
console=sys.argv[1]; fase=sys.argv[2]
hk={}
for line in open(console,encoding='utf-8',errors='ignore'):
    for m in re.finditer(r'\[(.)\] ID ([\d\.]+), (.+?), Result=(.*?), Recommended=(.*?), Severity=(\w*)',line):
        hk[m.group(2)]={'mark':m.group(1),'name':m.group(3),'res':m.group(4),'rec':m.group(5),'sev':m.group(6)}
MAT=sys.argv[3] if len(sys.argv)>3 else 'matriz_v1.0_WS2022.csv'
rows=list(csv.reader(open(MAT,encoding='utf-8')))[1:]
# reglas de mapeo / correccion documentadas
alias={'18.10.76.2.1':['18.10.76.1.1.1','18.10.76.1.1.2'],'2.2.19':['2.2.19.1']}
lang_fail={'2.3.1.3':'Nombre por defecto en es-ES es "Administrador": no renombrada (falso positivo de idioma de HardeningKitty)',
           '2.3.1.4':'Nombre por defecto en es-ES es "Invitado": no renombrada (falso positivo de idioma de HardeningKitty)'}
out=[];
for r in rows:
    cid,estado=r[0],r[5]
    if estado!='Aplica': continue
    subs=alias.get(cid) or ([cid] if cid in hk else sorted(k for k in hk if k.startswith(cid+'.')))
    if not subs: out.append([cid,r[2],'SIN_DATO','','No auditado por HardeningKitty']); continue
    ok=all(hk[s]['sev']=='Passed' for s in subs)
    nota='; '.join(f"{s}: {hk[s]['res']} (rec. {hk[s]['rec']})" for s in subs if hk[s]['sev']!='Passed')[:300]
    if cid in lang_fail and ok and hk[subs[0]]['res'] in ('Administrador','Invitado'): ok=False; nota=lang_fail[cid]
    out.append([cid,r[2],'CUMPLE' if ok else 'NO_CUMPLE','+'.join(subs),nota])
with open(f'datos/I1_WS2022_{fase}.csv','w',newline='',encoding='utf-8') as f:
    w=csv.writer(f); w.writerow(['ID CIS','Dominio','Resultado','IDs HardeningKitty','Detalle']); w.writerows(out)
import collections
c=collections.Counter(x[2] for x in out); n=len(out)
print(fase,'aplicables',n,dict(c),'I1=%.1f%%'%(100*c['CUMPLE']/n))
d=collections.defaultdict(lambda:[0,0])
for x in out: d[x[1]][1]+=1; d[x[1]][0]+= x[2]=='CUMPLE'
for k in sorted(d): print(' ',k,d[k][0],'/',d[k][1],'%.1f%%'%(100*d[k][0]/d[k][1]))
print('sin dato',[x[0] for x in out if x[2]=='SIN_DATO'])
