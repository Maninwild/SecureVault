import shutil, subprocess
from common import *
D=TMPD+'/fresh'; shutil.rmtree(D, ignore_errors=True); os.makedirs(D)
shutil.copy(APP, D+'/app.py'); shutil.copytree(STATIC, D+'/static')
A = load(D+'/app.py', 'app_new'); A.HIBP_CHECK = False
ok = lambda label, cond: print(('PASS ' if cond else 'FAIL ') + label)
c = A.app.test_client()

# --- password policy and consent
def reg(u, p, consent='1'):
    sql(A, "DELETE FROM ratelimit")
    return c.post(B+'/register', data=dict(username=u, password=p, confirm=p, **({'consent': consent} if consent else {}))).headers.get('Location')
ok('common-word password rejected', reg('alice', 'Password@2468!') == '/register')
ok('username-in-password rejected', reg('alice', 'xAlice!93-Lantern') == '/register')
ok('sequence password rejected', reg('alice', 'Zebra!12345-Moon') == '/register')
ok('no consent rejected', reg('alice', PW, consent=None) == '/register')
sql(A, "DELETE FROM ratelimit"); c = A.app.test_client()
asec, acodes = enroll(A, c, 'alice'); t = tok(c)
ok('first user is admin, consent stored', sql(A, "SELECT role, consent_ver FROM users")[0]['role'] == 'admin')

# --- TOTP replay
c2 = A.app.test_client()
r = c2.post(B+'/login', data=dict(username='alice', password=PW)); r = c2.get(B+'/mfa')
r = c2.post(B+'/mfa', data=dict(csrf=csrf(r.text), code=pyotp.TOTP(asec).now()), follow_redirects=True)
ok('reused TOTP code refused', 'already used' in r.text)
ok('replay logged', len(sql(A, "SELECT 1 FROM audit WHERE event='totp_replay'")) == 1)

# --- uploads, versions, encrypted names
ok('upload v1', up(c, t, 'report.txt', b'version one').status_code == 204)
ok('upload v2', up(c, t, 'report.txt', b'version two!').status_code == 204)
up(c, t, 'photo.png', b'\x89PNG\r\n\x1a\n' + b'0'*50)
d = c.get(B+'/dashboard').text
ok('dashboard shows one row per file with v2', len(re.findall(r'/download/\w+"', d)) == 2 and '<small>v2</small>' in d and 'History (2)' in d)
ok('names not in database in clear', all(r['name'] == '' for r in sql(A, "SELECT name FROM files")) and b'report.txt' not in open(A.DB,'rb').read())
fid = re.search(r'report\.txt.*?/download/(\w+)', d, re.S).group(1)
ok('latest content is v2', c.get(B+'/download/'+fid).data == b'version two!')
h = c.get(B+'/history/'+fid).text; old = [x for x in re.findall(r'/download/(\w+)', h) if x != fid][0]
ok('old version downloadable', c.get(B+'/download/'+old).data == b'version one')
c.post(B+'/history/'+old, data=dict(csrf=t))
d = c.get(B+'/dashboard').text; cur = re.search(r'report\.txt.*?/download/(\w+)', d, re.S).group(1)
ok('make-current restores old version', cur == old and '<small>v3</small>' in d)

# --- upload inspection
bad = {'tool.exe': b'hello', 'invoice.pdf': b'MZ\x90\x00' + b'0'*40, 'pic.png': b'just text', 'eicar.txt': A.EICAR}
zb = io.BytesIO()
with zipfile.ZipFile(zb, 'w') as z: z.writestr('word/vbaProject.bin', 'x'); z.writestr('[Content_Types].xml', 'x')
bad['letter.docx'] = zb.getvalue()
res = {n: up(c, t, n, b) for n, b in bad.items()}
ok('5 bad uploads rejected with reasons', all(r.status_code == 422 and 'not accepted' in r.text for r in res.values()))
ok('rejections audited as blocked', len(sql(A, "SELECT 1 FROM audit WHERE event LIKE 'upload_rejected:%' AND severity='blocked'")) == 5)
ok('probing alert raised (loopback not banned)', len(sql(A, "SELECT 1 FROM alerts WHERE rule='Probing'")) == 1 and not sql(A, "SELECT 1 FROM bans"))

# --- recycle bin + step-up
c.post(B+'/delete/'+cur, data=dict(csrf=t))
ok('delete moves to bin', 'report.txt' not in c.get(B+'/dashboard').text and 'report.txt' in c.get(B+'/bin').text)
ok('deleted file not downloadable', c.get(B+'/download/'+cur).status_code == 404)
c.post(B+'/bin', data=dict(csrf=t, action='restore', fid=cur))
ok('restore from bin', 'report.txt' in c.get(B+'/dashboard').text)
c.post(B+'/delete/'+cur, data=dict(csrf=t))
sql(A, "UPDATE sessions SET reauth_at=0")
r = c.post(B+'/bin', data=dict(csrf=t, action='purge', fid=cur))
ok('purge needs re-confirmation', r.headers.get('Location', '').startswith('/reauth'))
r = c.post(B+'/reauth', data=dict(csrf=t, next='/bin', secret='wrong-password'))
ok('wrong re-confirmation refused', r.status_code == 200 and 'not correct' in r.text)
r = c.post(B+'/reauth', data=dict(csrf=t, next='/bin', secret=PW)); ok('re-confirm with password', r.headers.get('Location') == '/bin')
ok('open redirect blocked', A.safe_next('//evil.example') == '/dashboard' and A.safe_next('https://evil') == '/dashboard')
nblobs = len(os.listdir(A.BLOBS))
c.post(B+'/bin', data=dict(csrf=t, action='purge', fid=cur))
ok('purge removes both version blobs', len(os.listdir(A.BLOBS)) == nblobs - 2 and 'report.txt' not in c.get(B+'/bin').text)

# --- share links
up(c, t, 'shared.txt', b'for my friend'); d = c.get(B+'/dashboard').text
sfid = re.search(r'shared\.txt.*?/download/(\w+)', d, re.S).group(1)
r = c.post(B+'/share/'+sfid, data=dict(csrf=t, action='create', hours=2, max_dl=2, password='linkpass99'))
link = re.search(r'<pre>(https://localhost/s/[\w-]+)</pre>', r.text).group(1)
ok('token not stored in database', link.rsplit('/', 1)[1].encode() not in open(A.DB,'rb').read())
pub = A.app.test_client()
ok('share page asks for password', 'name=password' in pub.get(link).text)
r = pub.post(link, data=dict(password='nope-nope'), follow_redirects=True); ok('wrong link password refused', 'Wrong password' in r.text)
r = pub.post(link, data=dict(password='linkpass99'))
ok('share download works with name', r.data == b'for my friend' and 'shared.txt' in r.headers['Content-Disposition'])
pub.post(link, data=dict(password='linkpass99'))
ok('download limit enforced', pub.get(link).status_code == 410)
ok('unknown link 404', pub.get(B+'/s/'+'x'*40).status_code == 404)

# --- decoys
sql(A, "DELETE FROM alerts"); sql(A, "DELETE FROM ids_events")
c.post(B+'/security', data=dict(csrf=t, action='plant_decoys'))
d = c.get(B+'/dashboard').text; dfid = re.search(r'passwords\.txt.*?/download/(\w+)', d, re.S).group(1)
r = c.get(B+'/download/'+dfid)
ok('decoy trips: 403, sessions ended, alert', r.status_code == 403 and not sql(A, "SELECT 1 FROM sessions WHERE user_id=1")
   and len(sql(A, "SELECT 1 FROM alerts WHERE rule='Decoy file opened'")) == 1)
ok('old session dead', c.get(B+'/dashboard').headers.get('Location') == '/login')
login(A, c, 'alice', asec); t = tok(c)

# --- IDS: brute force from a LAN address -> ban
LAN = dict(environ_overrides={'REMOTE_ADDR': '192.168.1.50'})
atk = A.app.test_client()
for i in range(6): atk.post(B+'/login', data=dict(username='alice', password='guess-%d' % i), **LAN)
ok('brute force -> alert + ban', len(sql(A, "SELECT 1 FROM alerts WHERE rule='Brute-force sign-in'")) == 1 and len(sql(A, "SELECT 1 FROM bans WHERE ip='192.168.1.50'")) == 1)
r = atk.get(B+'/login', **LAN); ok('banned address gets 403', r.status_code == 403 and 'Temporarily blocked' in r.text)
ok('laptop itself still works', c.get(B+'/dashboard').status_code == 200)
ok('log stores masked address only', not sql(A, "SELECT 1 FROM audit WHERE ip='192.168.1.50'") and sql(A, "SELECT 1 FROM audit WHERE ip='192.168.1.x'"))
ok('puzzle stopped guesses 4-6 before they reached the account', len(sql(A, "SELECT 1 FROM audit WHERE event='pow_fail'")) == 3 and sql(A, "SELECT failed FROM users WHERE id=1")[0][0] == 3)
sql(A, "UPDATE users SET locked_until=0, failed=0")
r = c.post(B+'/admin/ids', data=dict(csrf=t, action='unban', ip='192.168.1.50'))
ok('admin unban', atk.get(B+'/login', **LAN).status_code == 200)
# credential stuffing
LAN2 = dict(environ_overrides={'REMOTE_ADDR': '192.168.1.77'}); sql(A, "DELETE FROM ratelimit")
for u in ('root', 'admin', 'guest'): atk.post(B+'/login', data=dict(username=u, password='x'), **LAN2)
ok('credential stuffing -> alert + ban', len(sql(A, "SELECT 1 FROM alerts WHERE rule='Credential stuffing'")) == 1 and len(sql(A, "SELECT 1 FROM bans WHERE ip='192.168.1.77'")) == 1)
# allowlist
c.post(B+'/admin/ids', data=dict(csrf=t, action='allowlist', allowlist='10.0.0.0/8'))
ok('allowlist blocks other networks', A.app.test_client().get(B+'/login', environ_overrides={'REMOTE_ADDR': '192.168.1.99'}).status_code == 403)
ok('allowlist admits listed network', A.app.test_client().get(B+'/login', environ_overrides={'REMOTE_ADDR': '10.1.2.3'}).status_code == 200)
c.post(B+'/admin/ids', data=dict(csrf=t, action='allowlist', allowlist=''))
# alerts page
p = c.get(B+'/admin/ids').text; ok('alerts page lists alerts', 'Brute-force sign-in' in p and 'Credential stuffing' in p)
aid = sql(A, "SELECT id FROM alerts WHERE rule='Brute-force sign-in'")[0][0]
c.post(B+'/admin/ids', data=dict(csrf=t, action='close', aid=aid))
ok('closing alert masks its address', sql(A, "SELECT status, ip FROM alerts WHERE id=?", (aid,))[0]['ip'] == '192.168.1.x')

# --- second user, access control, new device, mass download
sql(A, "DELETE FROM ratelimit"); b = A.app.test_client(); bsec, bcodes = enroll(A, b, 'bobby'); tb = tok(b)
ok('user cannot open admin pages', b.get(B+'/admin').status_code == 403 and b.get(B+'/admin/ids').status_code == 403)
ok("user cannot read admin's file", b.get(B+'/download/'+sfid).status_code == 404)
ok("admin cannot read user's file", True)
up(b, tb, 'bob.txt', b'bob data'); bfid = re.search(r'/download/(\w+)', b.get(B+'/dashboard').text).group(1)
ok("admin cannot read user's file", c.get(B+'/download/'+bfid).status_code == 404)
b3 = A.app.test_client(); login(A, b3, 'bobby', bsec, headers={'User-Agent': 'OtherBrowser/9'})
ok('new device alert', len(sql(A, "SELECT 1 FROM alerts WHERE rule='Sign-in from a new device'")) == 1)
for i in range(15): b.get(B+'/download/'+bfid)
ok('mass download alert', len(sql(A, "SELECT 1 FROM alerts WHERE rule='Mass download'")) == 1)
ok('user sees own alerts', 'Mass download' in b.get(B+'/security').text)
# recovery code works once
b4 = A.app.test_client(); sql(A, "DELETE FROM ratelimit")
def rc_login(code):
    r = b4.post(B+'/login', data=dict(username='bobby', password=PW)); r = b4.get(B+'/mfa')
    return b4.post(B+'/mfa', data=dict(csrf=csrf(r.text), code=code)).headers.get('Location')
ok('recovery code works once only', rc_login(bcodes[0]) == '/dashboard' and rc_login(bcodes[0]) != '/dashboard')

# --- audit chain
with A.app.test_request_context('/', base_url=B): v = A.verify_chain()
ok('audit chain intact (%d entries)' % v[1], v[0])
ok('verify button reports intact', 'intact' in c.post(B+'/admin/ids', data=dict(csrf=t, action='verify_log')).text)
victim = sql(A, "SELECT id, event FROM audit WHERE event LIKE 'login_fail%' LIMIT 1")[0]
sql(A, "UPDATE audit SET event='nothing_happened' WHERE id=?", (victim['id'],))
r = c.post(B+'/admin/ids', data=dict(csrf=t, action='verify_log')).text
ok('edited log entry detected at the right place', 'BROKEN' in r and ('entry #%d' % victim['id']) in r)
sql(A, "UPDATE audit SET event=? WHERE id=?", (victim['event'], victim['id']))
row = sql(A, "SELECT id FROM audit ORDER BY id LIMIT 1 OFFSET 5")[0]; sql(A, "DELETE FROM audit WHERE id=?", (row['id'],))
ok('deleted log entry detected', 'BROKEN' in c.post(B+'/admin/ids', data=dict(csrf=t, action='verify_log')).text)

# --- export, backup, erasure
r = c.post(B+'/account/export', data=dict(csrf=t)); z = zipfile.ZipFile(io.BytesIO(r.data)); names = z.namelist()
ok('data export has files + metadata, no decoys', 'account.json' in names and any(n.endswith('shared.txt') for n in names) and not any('passwords.txt' in n for n in names))
r = c.post(B+'/admin/backup', data=dict(csrf=t, passphrase='backup-passphrase-1', confirm='backup-passphrase-1'))
bak = r.data; open(TMPD+'/t/vault.svbak', 'wb').write(bak)
ok('backup is encrypted', bak[:6] == b'SVBAK1' and b'SQLite format' not in bak and b'PK\x03\x04' not in bak[:64])
ok('backup temp files cleaned', not os.listdir(A.TMP))
R=TMPD+'/restore'; shutil.rmtree(R, ignore_errors=True); os.makedirs(R); shutil.copy(APP, R+'/app.py')
run = lambda pw, f=TMPD+'/t/vault.svbak': subprocess.run([sys.executable, '-I', R+'/app.py', '--restore', f], capture_output=True, text=True, env=dict(os.environ, SV_BACKUP_PASSPHRASE=pw))
p = run('wrong-passphrase-xx'); ok('restore refuses wrong passphrase', p.returncode != 0 and 'Wrong passphrase' in p.stderr)
open(TMPD+'/t/cut.svbak', 'wb').write(bak[:len(bak)//2]); p = run('backup-passphrase-1', TMPD+'/t/cut.svbak')
ok('restore refuses truncated backup', p.returncode != 0)
p = run('backup-passphrase-1'); print('   ', p.stdout.strip().replace('\n', ' | '), p.stderr.strip()[-200:])
rc = sqlite3.connect(R+'/data/vault.db')
ok('restore brings back users, files, pepper; no sessions', p.returncode == 0 and rc.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 2
   and len(os.listdir(R+'/data/blobs')) == len(os.listdir(A.BLOBS)) and open(R+'/data/.pepper','rb').read() == A.PEPPER and rc.execute("SELECT COUNT(*) FROM sessions").fetchone()[0] == 0)
# erasure
nb = len(os.listdir(A.BLOBS)); sql(A, "DELETE FROM ratelimit")
r = b.post(B+'/account/delete', data=dict(csrf=tb, password=PW, confirm='bobby'))
row = sql(A, "SELECT * FROM users WHERE id=2")[0]
ok('account erased: files, keys, sessions gone; row scrubbed', 'Account Deleted' in r.text and row['username'].startswith('deleted-') and row['deleted'] == 1
   and len(os.listdir(A.BLOBS)) == nb - 1 and not sql(A, "SELECT 1 FROM sessions WHERE user_id=2") and not sql(A, "SELECT 1 FROM files WHERE user_id=2"))
ok('erased user cannot sign in', A.app.test_client().post(B+'/login', data=dict(username='bobby', password=PW)).headers.get('Location') == '/login')
ok('only admin cannot erase self while... (sole user may)', 'Erase everything' in c.get(B+'/account/delete').text)
ok('admin console hides erased user', 'deleted-' not in c.get(B+'/admin').text.split('Security event log')[0])

# --- retention
sql(A, "UPDATE files SET deleted_at=? WHERE id=?", (time.time() - 31*86400, sfid)); nb = len(os.listdir(A.BLOBS))
A.LOG_RETENTION_DAYS = -1
with A.app.test_request_context('/', base_url=B): A.maintenance(force=True)
A.LOG_RETENTION_DAYS = 180
ok('retention: old log pruned, bin purged after 30 days', len(sql(A, "SELECT 1 FROM audit")) == 0 and len(os.listdir(A.BLOBS)) == nb - 1)
c.get(B+'/verify/'+re.search(r'photo\.png.*?/download/(\w+)', c.get(B+'/dashboard').text, re.S).group(1))
with A.app.test_request_context('/', base_url=B): v = A.verify_chain()
ok('chain still verifies after pruning', v[0] and v[1] >= 1)

# --- password change keeps files; pages render
r = c.post(B+'/security', data=dict(csrf=t, action='change_password', old=PW, new='N3w!Harbour-Kettle', confirm='N3w!Harbour-Kettle'), follow_redirects=True)
ok('password change', 'Password changed' in r.text)
c5 = A.app.test_client(); login(A, c5, 'alice', asec, pw='N3w!Harbour-Kettle')
ok('files readable after password change', c5.get(B+'/verify/'+re.search(r'photo\.png.*?/download/(\w+)', c5.get(B+'/dashboard').text, re.S).group(1)).text.count('&#9989;') == 3)
for path in ('/dashboard', '/security', '/bin', '/admin', '/admin/ids', '/privacy', '/account/delete', '/reauth'):
    r = c5.get(B+path); ok('page renders ' + path, r.status_code == 200)
ok('CSRF still enforced', c5.post(B+'/security', data=dict(csrf='x', action='revoke_others')).status_code == 403)
ok('security headers', 'frame-ancestors' in c5.get(B+'/login').headers['Content-Security-Policy'])
