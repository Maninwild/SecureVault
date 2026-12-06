import shutil
from common import *
D=TMPD+'/rm'; shutil.rmtree(D, ignore_errors=True); os.makedirs(D)
shutil.copy(APP, D+'/app.py'); shutil.copytree(STATIC, D+'/static')
A = load(D+'/app.py', 'app_new'); A.HIBP_CHECK = False
ok = lambda label, cond: print(('PASS ' if cond else 'FAIL ') + label)
ok('register page label', 'Username or email' in A.app.test_client().get(B+'/register').text)
c = A.app.test_client()
r = c.post(B+'/register', data=dict(username='Student.Demo@example.edu', password=PW, confirm=PW, consent='1'))
ok('email accepted as username', r.headers.get('Location') == '/mfa/setup')
row = sql(A, "SELECT username, email_enc, email_ok FROM users")[0]
ok('stored lowercase, email kept encrypted, not yet confirmed', row['username'] == 'student.demo@example.edu' and row['email_enc'] and row['email_ok'] == 0)
r = c.get(B+'/mfa/setup'); sec = re.search(r'<code>(\w+)</code>', r.text).group(1)
c.post(B+'/mfa/setup', data=dict(csrf=csrf(r.text), code=pyotp.TOTP(sec).now()))
sql(A, "DELETE FROM ratelimit"); sql(A, "DELETE FROM ids_events"); sql(A, "UPDATE users SET last_totp=0")
l = A.app.test_client()
ok('sign in with the email (different case)', l.post(B+'/login', data=dict(username='STUDENT.demo@example.edu', password=PW)).headers.get('Location') == '/mfa')
ok('Security page shows the address to confirm', 'example.edu' in c.get(B+'/security').text)
for bad in ('not an email@', 'a@b', 'x'):
    sql(A, "DELETE FROM ratelimit"); sql(A, "DELETE FROM ids_events")
    r = A.app.test_client().post(B+'/register', data=dict(username=bad, password=PW, confirm=PW, consent='1'), follow_redirects=True)
    ok(f'rejected: {bad!r}', 'valid email address' in r.text)
sql(A, "DELETE FROM ratelimit"); sql(A, "DELETE FROM ids_events")
r = A.app.test_client().post(B+'/register', data=dict(username='student.demo@example.edu', password=PW, confirm=PW, consent='1'), follow_redirects=True)
ok('same email twice refused', 'unavailable' in r.text)
sql(A, "DELETE FROM ratelimit"); sql(A, "DELETE FROM ids_events")
ok('plain usernames still work', A.app.test_client().post(B+'/register', data=dict(username='krithic', password=PW, confirm=PW, consent='1')).headers.get('Location') == '/mfa/setup')
