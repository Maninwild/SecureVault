import shutil
from common import *
D=TMPD+'/idl'; shutil.rmtree(D, ignore_errors=True); os.makedirs(D)
shutil.copy(APP, D+'/app.py'); shutil.copytree(STATIC, D+'/static')
A = load(D+'/app.py', 'app_idle'); A.HIBP_CHECK = False
ok = lambda label, cond: print(('PASS ' if cond else 'FAIL ') + label)
ok('idle limit is 10 minutes', A.SESSION_IDLE == 600)
c = A.app.test_client(); sec, _ = enroll(A, c, 'alice'); t = tok(c)
d = c.get(B+'/dashboard').text
ok('signed-in pages carry the idle timer', 'id=sv-idle data-idle="600"' in d and '/static/idle.js' in d)
ok('sign-in page has no idle timer', 'idle.js' not in A.app.test_client().get(B+'/login').text)
p = c.get(B+'/security').text
ok('session cookie panel on Security page', 'Session cookie' in p and '__Host-vault_session' in p and 'SameSite=Strict' in p and '10 minutes' in p)
sql(A, 'DELETE FROM ratelimit')
_r = A.app.test_client().post(B+'/register', data=dict(username='bobby', password=PW, confirm=PW, consent='1'))
_ck = ' '.join(_r.headers.getlist('Set-Cookie'))
ok('cookie flags really set', all(x in _ck for x in ('__Host-vault_session=', 'HttpOnly', 'Secure', 'SameSite=Strict', 'Path=/')))
sql(A, "UPDATE sessions SET last_seen=last_seen-540 WHERE stage='full'")          # 9 minutes idle
r = c.post(B+'/session/ping', headers={'X-CSRF-Token': t})
ok('keep-alive ping restarts the server timer', r.status_code == 200 and sql(A, "SELECT MAX(last_seen) FROM sessions WHERE stage='full'")[0][0] > time.time() - 5)
ok('ping without CSRF token refused', c.post(B+'/session/ping').status_code == 403)
sql(A, "UPDATE sessions SET last_seen=last_seen-601 WHERE stage='full'")          # 10 min + 1 s idle
ok('server ends the session after 10 idle minutes', c.get(B+'/dashboard').headers.get('Location') == '/login')
ok('expired session row deleted', not sql(A, "SELECT 1 FROM sessions WHERE stage='full'"))
r = A.app.test_client().get(B+'/login?reason=idle')
ok('sign-in page explains the idle sign-out', 'signed out after 10 minutes without activity' in r.text)
