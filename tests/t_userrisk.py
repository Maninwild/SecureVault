import shutil
from common import *
D=TMPD+'/urisk'; shutil.rmtree(D, ignore_errors=True); os.makedirs(D)
shutil.copy(APP, D+'/app.py'); shutil.copytree(STATIC, D+'/static')
A = load(D+'/app.py', 'app_urisk'); A.HIBP_CHECK = False
ok = lambda label, cond: print(('PASS ' if cond else 'FAIL ') + label)
cl = {n: A.app.test_client() for n in ('alice', 'bob', 'carol', 'dave', 'eve')}
sec = {n: enroll(A, cl[n], n)[0] for n in cl}            # alice registers first -> admin
uid = {r['username']: r['id'] for r in sql(A, "SELECT id, username FROM users")}
clear = lambda: (sql(A, "DELETE FROM ratelimit"), sql(A, "DELETE FROM ids_events"))

# bob: second factor is email only, plus two mistyped passwords  -> 3 + 1 = 4 Medium
sql(A, "UPDATE users SET totp_secret_enc=NULL, email_ok=1 WHERE username='bob'")
for i in range(2):
    clear(); A.app.test_client().post(B+'/login', data=dict(username='bob', password='oops-%d' % i))
# carol: someone knows her password (2 wrong MFA codes), then guesses until locked -> 2 + 3 + 2 = 7 High
x = A.app.test_client(); clear()
x.post(B+'/login', data=dict(username='carol', password=PW))
for i in range(2):
    r = x.get(B+'/mfa'); x.post(B+'/mfa', data=dict(csrf=csrf(r.text), code='000000'))
for i in range(5):
    clear(); A.app.test_client().post(B+'/login', data=dict(username='carol', password='guess-%d' % i))
ok('carol locked by the guesses', sql(A, "SELECT locked_until FROM users WHERE username='carol'")[0][0] > time.time())
# eve: pokes at admin pages and uploads malware -> 4 + 4 = 8 High
for i in range(3): cl['eve'].get(B+'/admin')
t = tok(cl['eve'])
for name, data in [('tool.exe', b'hello'), ('invoice.pdf', b'MZ\x90\x00' + b'0' * 40), ('eicar.txt', A.EICAR)]:
    up(cl['eve'], t, name, data)
# dave: nothing unusual -> Low

with A.app.app_context():
    rows = {r['username']: r for r in A.users_by_risk(A.db())}
for n, r in rows.items(): print(f"   {n:6} {r['level']:6} {r['score']:2}  " + '; '.join(f'+{p} {w}' for p, w, _ in r['reasons']))
ok('levels as expected', [rows[n]['level'] for n in ('alice', 'bob', 'carol', 'dave', 'eve')] == ['Low', 'Medium', 'High', 'Low', 'High'])
ok('sorted riskiest first', list(rows)[:2] == ['eve', 'carol'])

clear(); login(A, cl['alice'], 'alice', sec['alice'])
h = cl['alice'].get(B+'/reports/risks').text
ok('admin sees the users pie', 'aria-label="Users by risk level"' in h and 'High: <tspan font-weight="bold">2</tspan>' in h
   and 'Medium: <tspan font-weight="bold">1</tspan>' in h and 'Low: <tspan font-weight="bold">2</tspan>' in h and 'of 5 users' in h)
ok('admin sees every user with reasons', all(n in h for n in rows) and 'dangerous uploads blocked' in h and 'wrong second-factor codes' in h)
import xml.dom.minidom, re as _re
for s in _re.findall(r'<svg.*?</svg>', h, _re.S): xml.dom.minidom.parseString(s)
ok('all pies well-formed SVG', h.count('<svg') == 3)
open(D+'/admin_view.html', 'w').write(h)
a = cl['alice'].get(B+'/admin').text
ok('admin console shows a Risk column', '<th>Risk</th>' in a and a.count('href="/reports/risks#users"') == 5)
open(D+'/admin_console.html', 'w').write(a)

clear(); login(A, cl['dave'], 'dave', sec['dave'])
h = cl['dave'].get(B+'/reports/risks').text
ok('normal user sees only their own risk', 'Your account risk' in h and 'Users by risk level' not in h and '<b>carol</b>' not in h and '<b>eve</b>' not in h)
ok('dave is Low with nothing found', 'sev ok">Low' in h and 'Nothing risky found' in h)
ok('viewing the page is not counted as an access_denied', not sql(A, "SELECT 1 FROM audit WHERE user_id=? AND event LIKE 'access_denied%'", (uid['dave'],)))
h = cl['eve'].get(B+'/reports/risks').text
ok('eve sees her own High risk with how to lower it', 'Your account risk: <span class="sev alert">High' in h and 'Scan your computer for malware' in h
   and '<b>carol</b>' not in h)
open(D+'/eve_view.html', 'w').write(h)
