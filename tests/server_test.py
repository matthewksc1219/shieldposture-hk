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
    ok,info=cs.fetch_intel(store, opener=lambda req,timeout=0: (_ for _ in ()).throw(OSError('offline')))
    check('intel fetch failure degrades', ok is False and store.intel()['items']==[])
m=qr.encode('http://192.168.1.10:8765/')
check('qr size/finder/dark module', len(m)==25 and m[0][0] and m[3][3] and m[len(m)-8][8])
check('qr svg', qr.to_svg('http://10.0.0.5:8765/').startswith('<svg'))
print(f'\n{passed} passed, {failed} failed')
raise SystemExit(1 if failed else 0)
