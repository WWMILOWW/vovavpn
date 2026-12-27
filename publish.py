#!/usr/bin/env python3
"""Public text files + opaque encrypted sources -> signed, atomic configuration.
Uses only Python standard library and OpenSSL; never decrypts sources."""
import base64,json,os,re,struct,subprocess,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parent
MAX=1024*1024
ID=re.compile(r'[A-Za-z0-9_-]{1,40}')
CHANNEL=re.compile(r'[a-z0-9][a-z0-9_-]{0,47}')
def need(b):
    if not b: raise ValueError('invalid configuration')
def pairs(items):
    o={}
    for k,v in items:
        need(k not in o);o[k]=v
    return o
def parse(b):
    def constant(_): raise ValueError('constant')
    return json.loads(b.decode('utf-8-sig'),object_pairs_hook=pairs,parse_constant=constant)
def dump(o):
    return (json.dumps(o,ensure_ascii=False,separators=(',',':'),allow_nan=False)+'\n').encode()
def b64(b):return base64.urlsafe_b64encode(b).decode().rstrip('=')
def decode(s,n):
    need(isinstance(s,str) and re.fullmatch(r'[A-Za-z0-9_-]+',s) and len(s)<=((n+2)//3)*4)
    b=base64.urlsafe_b64decode(s+'='*(-len(s)%4))
    need(len(b)<=n and b64(b)==s);return b
def read(root,name):
    need(re.fullmatch(r'[A-Za-z0-9_.-]{1,100}',name) and name not in ('.','..'))
    p=root/name
    need(p.is_file() and not p.is_symlink() and p.stat().st_size<=MAX)
    return p.read_bytes()
def rules(root,name):
    need(name.endswith('.txt'))
    result=[]
    for line in read(root,name).decode('utf-8-sig').splitlines():
        line=line.strip()
        if not line or line.startswith('#'):continue
        rule=parse(line.encode()) if line.startswith('{') else {'content':line}
        need(isinstance(rule,dict) and isinstance(rule.get('content'),str) and set(rule)<=set('content enabled port protocol network serverId'.split()))
        result.append(rule)
    need(len(result)<=512)
    return result
def prepare(root):
    routing=parse(read(root,'routing.json'))
    sources=parse(read(root,'sources.json'))
    settings=parse(read(root,'settings.json'))
    need(set(routing)=={'channel','activeRoutingId','routingProfiles'} and CHANNEL.fullmatch(routing['channel']))
    need(set(sources)=={'activeSourceId','sources'} and isinstance(settings,dict))
    ids=set()
    need(isinstance(sources['sources'],list) and 1<=len(sources['sources'])<=64)
    for s in sources['sources']:
        need(set(s)<=set('id name enabled filter userAgent autoUpdate updateInterval'.split()) and ID.fullmatch(s['id']) and s['id'] not in ids and isinstance(s['name'],str))
        ids.add(s['id'])
    need(sources['activeSourceId'] in ids)
    profiles=[];seen=set()
    need(isinstance(routing['routingProfiles'],list) and 1<=len(routing['routingProfiles'])<=16)
    for r in routing['routingProfiles']:
        need(set(r)<=set('id name enabled sectionsOrder finalRule useFakeDns dns proxyFile directFile blockFile'.split()) and ID.fullmatch(r['id']) and r['id'] not in seen)
        seen.add(r['id']);r=dict(r)
        for kind in ('proxy','direct','block'):
            r[kind+'Rules']=rules(root,r.pop(kind+'File'))
        profiles.append(r)
    need(routing['activeRoutingId'] in seen)
    public=dump(dict(schema=1,activeSourceId=sources['activeSourceId'],activeRoutingId=routing['activeRoutingId'],sources=sources['sources'],routingProfiles=profiles,settings=settings))
    secret=read(root,'sources.encrypted.json');b=parse(secret)
    need(set(b)=={'schema','channel','nonce','ciphertext'} and type(b['schema']) is int and b['schema']==1 and b['channel']==routing['channel'] and len(decode(b['nonce'],12))==12 and len(decode(b['ciphertext'],MAX))>16)
    need(0<len(public)<=MAX and 0<len(secret)<=MAX)
    return routing['channel'],public,secret
def signed_bytes(channel,version,public,secret):
    need(type(version) is int and 0<version<2**63)
    return f'vovavpn-split-config-v2\n{channel}\n{version}\n'.encode('ascii')+struct.pack('>I',len(public))+public+struct.pack('>I',len(secret))+secret
def publish(root,key,run_number):
    channel,public,secret=prepare(root)
    output=root/'settings.vova.json'
    previous=0
    if output.exists():
        need(not output.is_symlink() and output.stat().st_size <= 2*MAX)
        old=parse(output.read_bytes())
        need(old['channel']==channel and type(old['version']) is int and 0<old['version']<2**63)
        previous=old['version']
    version=max(previous+1,run_number)
    message=signed_bytes(channel,version,public,secret)
    with tempfile.TemporaryDirectory() as d:
        pem=Path(d)/'key.pem';sig=Path(d)/'sig.bin'
        der=decode(key,512)
        subprocess.run(['openssl','pkey','-inform','DER','-out',str(pem)],input=der,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        subprocess.run(['openssl','dgst','-sha256','-sign',str(pem),'-out',str(sig)],input=message,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        signature=sig.read_bytes();need(len(signature)<=80)
    wire=dump(dict(schema=2,channel=channel,version=version,publicConfig=b64(public),secretBundle=b64(secret),signature=b64(signature)))
    need(len(wire)<=2*MAX)
    fd,name=tempfile.mkstemp(dir=root,prefix='.settings-',suffix='.tmp')
    try:
        with os.fdopen(fd,'wb') as f:f.write(wire);f.flush();os.fsync(f.fileno())
        os.replace(name,output)
    finally:
        if os.path.exists(name):os.unlink(name)
    return version
if __name__=='__main__':
    try:
        version=publish(ROOT,os.environ['VOVA_SIGNING_PKCS8_B64'],int(os.environ.get('GITHUB_RUN_NUMBER','1')))
        print(f'Подписана версия {version}')
    except Exception:
        raise SystemExit('Публикация отклонена. Предыдущая конфигурация не заменена.')
