#!/usr/bin/env python3
import sys, tempfile, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / 'server'))
import central_server as cs, qr
passed=failed=0
def check(name,cond):
    global passed,failed
    if cond: passed+=1; print('ok -',name)
    else: failed+=1; print('FAIL -',name)
rec=cs.hash_password('correct horse battery')
check('password hash verify', cs.verify_password('correct horse battery',rec))
check('password wrong rejected', not cs.verify_password('wrong',rec))
check('hash not plaintext', 'correct' not in str(rec))
check('admin perms', cs.can('admin','manage_users') and cs.can('manager','audit') and not cs.can('volunteer','write'))
state={'rooms':[{'id':'r1','owner':'行政部'},{'id':'r2','owner':'財務部'}],
 'assets':[{'id':'a1','roomId':'r1'},{'id':'a2','roomId':'r2'}],
 'vulns':[{'id':'v1','assetIds':['a1']},{'id':'v2','assetIds':['a2']}]}
scoped=cs.scope_filter(state,{'role':'volunteer','departments':['行政部'],'roomIds':[]})
check('volunteer scope filter', [a['id'] for a in scoped['assets']]==['a1'] and [v['id'] for v in scoped['vulns']]==['v1'])
check('manager sees all', len(cs.scope_filter(state,{'role':'manager'})['assets'])==2)
with tempfile.TemporaryDirectory() as d:
    store=cs.Store(d); store.audit('admin','login'); store.save_state({'assets':[]})
    check('store audit+state', store.audit_log()[0]['action']=='login' and store.state()=={'assets':[]})
    ok,info=cs.fetch_intel(store, opener=lambda req,timeout=0: (_ for _ in ()).throw(OSError('offline')), sleep=lambda *_: None)
    check('intel fetch failure degrades', ok is False and store.intel()['items']==[])
m=qr.encode('http://192.168.1.10:8765/')
check('qr size/finder/dark module', len(m)==25 and m[0][0] and m[3][3] and m[len(m)-8][8])
check('qr svg', qr.to_svg('http://10.0.0.5:8765/').startswith('<svg'))
# v1.4.0 cross-device: pairing single-use/expiry, devices, revoke, version meta
import time as _time
with tempfile.TemporaryDirectory() as d:
    store=cs.Store(d)
    code,rec=cs.issue_pairing(store,'admin',now=1000.0)
    check('pairing code 8 chars', len(code)==8)
    check('pairing stores hash only', code not in str(store.pairing()))
    ok,reason=cs.redeem_pairing(store,'WRONG999',now=1001.0)
    check('pairing wrong code', not ok and reason=='wrong_code')
    ok,reason=cs.redeem_pairing(store,code,now=1100.0)
    check('pairing redeem ok', ok)
    ok,reason=cs.redeem_pairing(store,code,now=1101.0)
    check('pairing single use', not ok and reason=='already_used')
    code2,_=cs.issue_pairing(store,'admin',now=2000.0)
    ok,reason=cs.redeem_pairing(store,code2,now=2000.0+601)
    check('pairing expired', not ok and reason=='expired')
    dev,is_new=cs.register_device(store,'admin','dev-ipad','校長 iPad','ipad',now=3000.0)
    check('device registered new', is_new and dev['type']=='ipad')
    dev2,is_new2=cs.register_device(store,'admin','dev-ipad','校長 iPad','ipad',now=3100.0)
    check('device refresh not new + lastSeen', not is_new2 and dev2['lastSeen']==3100.0)
    check('device not revoked yet', not cs.device_revoked(store,'dev-ipad'))
    hit=cs.revoke_device(store,'dev-ipad',now=3200.0)
    check('device revoked', hit['revoked'] and cs.device_revoked(store,'dev-ipad'))
    check('revoke unknown device', cs.revoke_device(store,'nope') is None)
    meta=store.state_meta()
    check('state meta default version', meta['dataVersion']==1)
    store.save_state_meta({'dataVersion':7,'updatedAt':'x','updatedBy':'admin','updatedByDevice':'dev-ipad'})
    check('state meta round-trip', store.state_meta()['dataVersion']==7)
    stripped=cs.strip_credentials({'assets':[{'id':'a','apiKey':'x','name':'PC'}],'password':'y'})
    check('strip credentials recursive', 'password' not in stripped and 'apiKey' not in stripped['assets'][0] and stripped['assets'][0]['name']=='PC')

# v1.4.0 HTTP integration: login -> pairing -> sync version/conflict -> revoke
import json as _json, threading as _th, urllib.request as _url, urllib.error as _err
from http.server import ThreadingHTTPServer as _Srv
with tempfile.TemporaryDirectory() as d:
    store=cs.Store(d)
    store.save_users({'admin':{'pw':cs.hash_password('admin-pass-123'),'role':'admin','departments':[],'roomIds':[]}})
    srv=_Srv(('127.0.0.1',0),cs.make_handler(store))
    _th.Thread(target=srv.serve_forever,daemon=True).start()
    base=f'http://127.0.0.1:{srv.server_port}'
    def req(path,body=None,token=''):
        r=_url.Request(base+path,data=_json.dumps(body).encode() if body is not None else None,
            headers={'Content-Type':'application/json',**({'Authorization':'Bearer '+token} if token else {})},
            method='POST' if body is not None else 'GET')
        try:
            with _url.urlopen(r,timeout=5) as resp: return resp.status,_json.loads(resp.read())
        except _err.HTTPError as e: return e.code,_json.loads(e.read() or b'{}')
    st,login=req('/api/login',{'username':'admin','password':'admin-pass-123','deviceId':'dev-pc','deviceName':'辦公室電腦','deviceType':'desktop'})
    check('http login + new device audit', st==200 and login.get('newDevice') is True
          and any(a['action']=='new_device_login' for a in store.audit_log()))
    tok=login['token']
    st,issue=req('/api/pairing/issue',{},tok)
    check('http pairing issue + QR', st==200 and len(issue['code'])==8 and issue['qrSvg'].startswith('<svg'))
    st,pair=req('/api/pairing/redeem',{'username':'admin','password':'admin-pass-123','code':issue['code'],
        'deviceId':'dev-ipad','deviceName':'校長 iPad','deviceType':'ipad'})
    check('http pairing redeem ipad', st==200 and pair['device']['type']=='ipad')
    st,again=req('/api/pairing/redeem',{'username':'admin','password':'admin-pass-123','code':issue['code'],
        'deviceId':'dev-x','deviceName':'x','deviceType':'phone'})
    check('http pairing code single use', st==400 and again['error']=='already_used')
    st,devs=req('/api/devices',None,tok)
    check('http device list', st==200 and len(devs['devices'])==2)
    st,saved=req('/api/state',{'state':{'assets':[{'id':'a1','apiKey':'leak'}],'rooms':[],'vulns':[]},
        'baseVersion':1,'deviceId':'dev-pc'},tok)
    check('http state save bumps version', st==200 and saved['dataVersion']==2)
    check('http state strips credentials', 'leak' not in _json.dumps(store.state()))
    st,conf=req('/api/state',{'state':{'assets':[],'rooms':[],'vulns':[]},'baseVersion':1,'deviceId':'dev-ipad'},pair['token'])
    check('http stale base -> 409 conflict', st==409 and conf['serverVersion']==2)
    st,forced=req('/api/state',{'state':{'assets':[],'rooms':[],'vulns':[]},'baseVersion':1,'force':True,'deviceId':'dev-ipad'},pair['token'])
    check('http user-chosen force save', st==200 and forced['dataVersion']==3)
    st,got=req('/api/state',None,tok)
    check('http state carries version meta', st==200 and got['dataVersion']==3 and got['updatedBy']=='admin')
    st,rev=req('/api/devices/revoke',{'deviceId':'dev-ipad'},tok)
    check('http revoke device', st==200 and rev['device']['revoked'])
    st,blocked=req('/api/login',{'username':'admin','password':'admin-pass-123','deviceId':'dev-ipad'})
    check('revoked device login rejected', st==403)
    srv.shutdown()

# v1.5.0 multi-source intel + scheduled scan jobs
import datetime as _dt, gzip as _gzip, io as _io
class _Resp:
    def __init__(self,data): self.data=data
    def read(self): return self.data
    def __enter__(self): return self
    def __exit__(self,*a): return False
with tempfile.TemporaryDirectory() as d:
    store=cs.Store(d)
    def opener(req,timeout=0):
        url=req.full_url
        if 'known_exploited' in url:
            return _Resp(_json.dumps({'vulnerabilities':[{'cveID':'CVE-2026-1'}]}).encode())
        if 'epss_scores' in url:
            csv='# c\ncve,epss,percentile,date\nCVE-2026-1,0.5,0.9,2026-12-19\nCVE-OTHER,0.1,0.2,2026-12-19\n'
            return _Resp(_gzip.compress(csv.encode()))
        if 'hkcert' in url:
            return _Resp(b'<rss><item><title>CVE-2026-1 alert</title><link>https://hkcert.example/x</link><pubDate>Fri</pubDate></item></rss>')
        raise OSError('unexpected '+url)
    sleeps=[]
    ok,info=cs.fetch_intel_sources(store,opener=opener,settings={'rate':{'sourceIntervalSec':{'kev':1,'epss':1,'hkcert':1}}},sleep=lambda x:sleeps.append(x))
    check('multi-source intel fetch', ok and info.get('kev')==1 and info.get('epss')==1 and info.get('hkcert')==1)
    check('epss filtered to kev', list(store.intel()['epss'].keys())==['CVE-2026-1'])
    check('parallel fetch sleeps are retry backoff only', all(x>=3 for x in sleeps))
    check('hkcert bulletins stored', len(store.intel()['bulletins'])==1)
    ok2,info2=cs.fetch_intel_sources(store,opener=lambda req,timeout=0:(_ for _ in ()).throw(OSError('offline')),sleep=lambda *_:None)
    check('intel partial failure keeps old', (not ok2) and len(store.intel()['items'])==1 and 'lastError' in store.intel()['sources']['kev'])
with tempfile.TemporaryDirectory() as d:
    store=cs.Store(d)
    store.save_state({'assets':[{'id':'a','type':'vm','vlanId':'10'}],'vulns':[{'id':'CVE-2026-1','kev':True}],
      'wifi':{'aps':[{}]},'cloudSnapshots':[{}],
      'scheduleSettings':{'tasks':{'scan':{'freq':'weekly','time':'16:30','weekday':1,'enabled':True}},
        'rate':{'retryMax':1,'retryIntervalMin':30,'scanIntensity':'gentle'}},
      'scheduledScan':{'scope':'virtualization','graceMinutes':60,'records':[]}})
    now=_dt.datetime(2026,12,21,18,0)
    check('scan schedule missed', cs.scan_schedule_status(store,now)['status']=='missed')
    job,created=cs.create_scan_job(store,now=now)
    check('scan job created pending collectors', created and job['status']=='pending_collectors' and job['serverMatching']['relatedKev']==1)
    job2,created2=cs.create_scan_job(store,now=now)
    check('scan job dedupe occurrence', not created2 and job2['id']==job['id'])
    claimed=cs.claim_scan_job(store,'collector-1',now=now)
    check('scan job claim attempts', claimed['status']=='claimed' and claimed['attempts']==1)
    failed_job=cs.complete_scan_job(store,job['id'],False,{'error':'x','password':'secret'},now=now)
    check('scan job retry + strip secret', failed_job['status']=='pending_collectors' and 'secret' not in str(failed_job))
    claimed2=cs.claim_scan_job(store,'collector-1',now=now+_dt.timedelta(minutes=31))
    done_job=cs.complete_scan_job(store,job['id'],True,{'score':72,'findings':3},now=now+_dt.timedelta(minutes=32))
    check('scan job complete updates status', done_job['status']=='done' and cs.scan_schedule_status(store,now+_dt.timedelta(minutes=33))['status']=='ok')
    check('scan record + history stored', store.state()['scheduledScan']['lastResult']=='success' and store.state()['scanHistory'][-1]['score']==72)


# v1.6.0 vendor advisories + per-network jobs
with tempfile.TemporaryDirectory() as d:
    store=cs.Store(d)
    def vopener(req,timeout=0):
        return _Resp(b'<rss><channel><item><title>Synology DSM critical CVE-2026-12345</title><link>https://example.invalid/sa</link><pubDate>2026-12-19</pubDate><description>Upgrade to 5.3</description></item></channel></rss>')
    ok,info=cs.fetch_vendor_advisories(store,vendor_ids=['synology'],opener=vopener,sleep=lambda *_:None)
    check('vendor feed central fetch', ok and info.get('synology')==1 and store.vendor_advisories()['assetsUploaded'] is False)
    check('vendor advisory parsed fixed', store.vendor_advisories()['items'][0]['fixedVersion']=='5.3')
    store.save_state({'assets':[{'id':'a','networkId':'net-lan-staff'}],'vulns':[],'networks':[{'id':'net-lan-staff'}],
      'networkSchedules':[{'networkId':'net-lan-staff','freq':'weekly','time':'23:00'}],
      'scheduleSettings':{'tasks':{'scan':{'freq':'weekly','time':'16:30','weekday':1,'enabled':True}},'rate':{'retryMax':1}},
      'scheduledScan':{'scope':'network','scopeId':'net-lan-staff','records':[]}})
    now=_dt.datetime(2026,12,21,18,0)
    job,created=cs.create_scan_job(store,now=now,scope='network',scope_id='net-lan-staff')
    check('per-network scan job collector label', created and job['collectorNetwork']=='net-lan-staff' and job['serverMatching']['assetCount']==1)
    check('wrong network collector cannot claim', cs.claim_scan_job(store,'c-guest',now=now,collector_network='net-wifi-guest') is None)
    claimed=cs.claim_scan_job(store,'c-staff',now=now,collector_network='net-lan-staff')
    check('matching network collector claims', claimed and claimed['status']=='claimed')
    done=cs.complete_scan_job(store,job['id'],True,{'score':80},now=now)
    check('network schedule updated on complete', store.state()['networkSchedules'][0].get('lastSuccess'))


# v2.1.0 incremental / parallel / retry / resume
import urllib.error as _ue
class _RespH(_Resp):
    def __init__(self,data,headers=None,status=200):
        super().__init__(data); self.headers=headers or {}; self.status=status
with tempfile.TemporaryDirectory() as d:
    store=cs.Store(d)
    seen={}
    def opener2(req,timeout=0):
        url=req.full_url; seen[url]=dict(req.header_items())
        if 'known_exploited' in url:
            if req.get_header('If-none-match')=='"k1"':
                raise _ue.HTTPError(url,304,'not modified',{},None)
            return _RespH(_json.dumps({'vulnerabilities':[{'cveID':'CVE-2026-1','vendorProject':'V','product':'P'}]}).encode(),{'ETag':'"k1"'})
        if 'epss_scores' in url:
            return _RespH(_gzip.compress(b'cve,epss,percentile\nCVE-2026-1,0.5,0.9\n'),{'ETag':'"e1"'})
        if 'hkcert' in url:
            return _RespH(b'<rss><item><title>CVE-2026-1</title><link>https://hkcert.example/x</link></item></rss>')
        if 'services.nvd' in url:
            if 'startIndex=0' in url:
                return _RespH(_json.dumps({'totalResults':300,'resultsPerPage':200,'startIndex':0,
                    'vulnerabilities':[{'cve':{'id':'CVE-2026-1','published':'2026-12-19','lastModified':'2026-12-19'}}]}).encode())
            return _RespH(_json.dumps({'totalResults':300,'resultsPerPage':200,'startIndex':200,
                'vulnerabilities':[{'cve':{'id':'CVE-2026-2','published':'2026-12-19','lastModified':'2026-12-19'}}]}).encode())
        if 'api.github.com/advisories' in url:
            return _RespH(_json.dumps([{'ghsa_id':'GHSA-x','cve_id':'CVE-2026-1','summary':'s'}]).encode(),{'ETag':'"g1"'})
        if 'msrc.microsoft' in url:
            return _RespH(_json.dumps({'value':[{'ID':'2026-Dec','DocumentTitle':'Dec'}]}).encode())
        raise OSError('unexpected '+url)
    ok,info=cs.fetch_intel_sources(store,opener=opener2,sleep=lambda *_:None)
    check('parallel multi-source fetch', ok and info.get('kev')==1 and info.get('nvd')==2 and info.get('ghsa')==1 and info.get('msrc')==1)
    check('nvd pagination merged', len(store.intel()['nvd'])==2 and store.intel()['sources']['nvd']['cursor']['startIndex']==0)
    check('etag stored', store.intel()['sources']['kev'].get('etag')=='"k1"')
    ok2,info2=cs.fetch_intel_sources(store,opener=opener2,sleep=lambda *_:None)
    check('304 not modified keeps kev', ok2 and info2.get('kev')==1 and len(store.intel()['items'])==1)
    check('conditional header sent', any(k.lower()=='if-none-match' for v in seen.values() for k in v))
    pack=cs.intel_offline_pack(store)
    check('offline pack v3 no assets', pack['packVersion']==3 and pack['containsAssets'] is False and pack['kev'])
    check('intel audit logged', any(a['action']=='intel_update' for a in store.audit_log()))
with tempfile.TemporaryDirectory() as d:
    store=cs.Store(d); calls={'n':0}; waits=[]
    def flaky(req,timeout=0):
        calls['n']+=1
        if calls['n']<3: raise OSError('boom')
        return _RespH(b'{}')
    status,data,hdrs=cs._fetch_conditional('https://example.invalid/x',{},opener=flaky,
        settings={'rate':{'retryMax':3,'retryIntervalMin':0.05}},sleep=waits.append,source='kev')
    check('retry with backoff succeeds', status==200 and calls['n']==3 and len(waits)==2 and waits[1]>=waits[0])
    check('backoff grows and caps', cs._backoff_seconds(3,1,'kev')>cs._backoff_seconds(1,1,'kev') and cs._backoff_seconds(99,60)<=3600)

print(f'\n{passed} passed, {failed} failed')
raise SystemExit(1 if failed else 0)
