import shutil, xml.dom.minidom, re as _re
from common import *
D=TMPD+'/demo_t'; shutil.rmtree(D, ignore_errors=True); os.makedirs(D)
shutil.copy(APP, D+'/app.py'); shutil.copytree(STATIC, D+'/static')
ok = lambda label, cond: print(('PASS ' if cond else 'FAIL ') + label)

# ---- normal mode: no demo pages, real data folder
os.environ.pop('SV_DEMO', None)
N = load(D+'/app.py', 'app_norm'); N.HIBP_CHECK = False
cn = N.app.test_client(); sn, _ = enroll(N, cn, 'boss')
ok('normal mode uses the data folder', N.DATA.endswith(os.sep + 'data') and not N.DEMO)
ok('normal mode: demo page does not exist', cn.get(B+'/admin/demo').status_code == 404)
t = csrf(cn.get(B+'/admin').text)
ok('normal mode: reset cannot be triggered', cn.post(B+'/admin/demo', data=dict(csrf=t, action='reset')).status_code == 404)
ok('normal mode: no demo banner', 'DEMO MODE' not in cn.get(B+'/dashboard').text)
real_users = len(sql(N, "SELECT 1 FROM users"))

# ---- demo mode: separate folder
os.environ['SV_DEMO'] = '1'
A = load(D+'/app.py', 'app_demo'); A.HIBP_CHECK = False
ok('demo mode uses data-demo, certificate stays in data', A.DATA.endswith('data-demo') and A.CERT_DIR.endswith(os.sep + 'data') and A.DB != N.DB)
c = A.app.test_client(); sec, _ = enroll(A, c, 'presenter')
ok('demo banner on every page', 'DEMO MODE' in c.get(B+'/dashboard').text and 'DEMO MODE' in A.app.test_client().get(B+'/login').text)
h = c.get(B+'/admin').text
ok('admin console links to demo data and phone page', '/admin/demo' in h and '/admin/phone' in h)
t = csrf(c.get(B+'/admin/demo').text)
r = c.post(B+'/admin/demo', data=dict(csrf=t, action='load'), follow_redirects=True)
ok('demo data loaded', 'Demo data loaded' in r.text)
names = {r['username'] for r in sql(A, "SELECT username FROM users")}
ok('4 demo users + presenter', names == {'presenter', 'priya', 'rahul', 'old-intern', 'mallory'})
ok('6 encrypted demo files', len(sql(A, "SELECT 1 FROM files WHERE is_decoy=0")) == 6)
ok('Aadhaar copy flagged by DLP', len(sql(A, "SELECT 1 FROM files WHERE dlp_enc IS NOT NULL")) == 1)
ok('one share link without a password', len(sql(A, "SELECT 1 FROM shares WHERE has_pw=0")) == 1)
rules = sorted({r['rule'] for r in sql(A, "SELECT rule FROM alerts")})
print('    alerts:', rules)
ok('IDS raised credential stuffing, brute force, MFA, honeypot and probing alerts',
   {'Credential stuffing', 'Brute-force sign-in', 'Repeated MFA failures', 'Honeypot page requested', 'Probing'} <= set(rules))
bans = {r['ip'] for r in sql(A, "SELECT ip FROM bans")}
print('    bans:', sorted(bans))
ok('attacker addresses banned (documentation ranges only)', {'203.0.113.77', '203.0.113.99', '203.0.113.66'} <= bans
   and all(b.startswith(('203.0.113.', '198.51.100.')) for b in bans))
ok('WAF blocked SQL injection, XSS and path traversal', len(sql(A, "SELECT 1 FROM audit WHERE event LIKE 'waf_block%'")) == 3)
with A.app.app_context():
    lv = {r['username']: (r['level'], r['score']) for r in A.users_by_risk(A.db())}
    chain = A.verify_chain()
print('    user risk:', lv)
ok('user risk: mallory High, rahul Medium, priya/old-intern/presenter Low',
   lv['mallory'][0] == 'High' and lv['rahul'][0] == 'Medium' and lv['priya'][0] == lv['old-intern'][0] == lv['presenter'][0] == 'Low')
ok('audit chain valid after loading', chain[0])
r = c.post(B+'/admin/demo', data=dict(csrf=t, action='load'), follow_redirects=True)
ok('loading twice is refused', 'already loaded' in r.text and len(sql(A, "SELECT 1 FROM users")) == 5)
h = c.get(B+'/reports/risks').text
ok('risk page shows the demo users pie', 'High: <tspan font-weight="bold">1</tspan>' in h and 'of 5 users' in h)
# admin's own file survives reset
up(c, tok(c), 'presenter-notes.txt', b'keep me')
r = c.post(B+'/admin/demo', data=dict(csrf=t, action='reset'), follow_redirects=True)
ok('reset done', 'Demo reset' in r.text)
ok('only the presenter left, with their file', [r['username'] for r in sql(A, "SELECT username FROM users")] == ['presenter']
   and len(sql(A, "SELECT 1 FROM files")) == 1)
ok('alerts, bans and IDS events cleared', not sql(A, "SELECT 1 FROM alerts") and not sql(A, "SELECT 1 FROM bans") and not sql(A, "SELECT 1 FROM ids_events"))
blobs = os.listdir(A.BLOBS)
ok('demo file blobs wiped from disk', len(blobs) == 1)
with A.app.app_context(): chain = A.verify_chain()
ok('fresh audit log chain is valid', chain[0] and chain[1] >= 1)
ok('presenter still signed in after reset', c.get(B+'/dashboard').status_code == 200)
r = c.post(B+'/admin/demo', data=dict(csrf=t, action='load'), follow_redirects=True)
ok('can load again after reset', 'Demo data loaded' in r.text)
ok('real vault untouched by demo', len(sql(N, "SELECT 1 FROM users")) == real_users)
# non-admin
cu = A.app.test_client(); su, _ = enroll(A, cu, 'student1')
ok('non-admin cannot use demo controls', cu.get(B+'/admin/demo').status_code == 403)

# ---- phone page and certificate
N.ensure_cert(False)
r = A.app.test_client().get(B+'/ca.crt')
ok('CA certificate downloadable without sign-in (DER)', r.status_code == 200 and r.headers['Content-Type'] == 'application/x-x509-ca-cert' and r.data[:1] == b'0')
from cryptography import x509
cert = x509.load_der_x509_certificate(r.data)
ok('it is the CA (no private key served)', cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca and b'PRIVATE' not in r.data)
A.app.config['LAN'] = False
h = c.get(B+'/admin/phone').text
ok('phone page explains Wi-Fi mode is off', 'Wi-Fi mode is off' in h and 'start-wifi.bat' in h)
A.app.config['LAN'] = True; A.lan_ip = lambda: '192.168.1.23'
h = c.get(B+'/admin/phone').text
ok('phone page shows address and two QR codes', 'https://192.168.1.23:8443' in h and h.count('data:image/svg+xml;base64,') == 2)
ok('non-admin cannot see the phone page', cu.get(B+'/admin/phone').status_code == 403)
open(D+'/phone.html', 'w').write(h)
open(D+'/demo.html', 'w').write(c.get(B+'/admin/demo').text)
open(D+'/risks.html', 'w').write(c.get(B+'/reports/risks').text)
open(D+'/ids.html', 'w').write(c.get(B+'/admin/ids').text)
open(D+'/admin.html', 'w').write(c.get(B+'/admin').text)
