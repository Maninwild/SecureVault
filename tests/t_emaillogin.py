import shutil
from common import *
D=TMPD+'/el'; shutil.rmtree(D, ignore_errors=True); os.makedirs(D)
shutil.copy(APP, D+'/app.py'); shutil.copytree(STATIC, D+'/static')
A = load(D+'/app.py', 'app_new'); A.HIBP_CHECK = False
ok = lambda label, cond: print(('PASS ' if cond else 'FAIL ') + label)
sent = []
class FakeSMTP:
    def __init__(self, *a, **k): pass
    def __enter__(self): return self
    def __exit__(self, *a): return False
    def starttls(self, context=None): pass
    def login(self, u, p): pass
    def send_message(self, m): sent.append((m['To'], m.get_content()))
A.smtplib.SMTP = FakeSMTP
lastcode = lambda: re.search(r'code is (\d{6})', sent[-1][1]).group(1)
c = A.app.test_client()
r = c.post(B+'/register', data=dict(username='alice', password=PW, confirm=PW, consent='1'))
r = c.get(B+'/mfa/setup'); sec = re.search(r'<code>(\w+)</code>', r.text).group(1)
r = c.post(B+'/mfa/setup', data=dict(csrf=csrf(r.text), code=pyotp.TOTP(sec).now()))
rkey = re.search(r'([A-Z2-9]{5}(?:-[A-Z2-9]{5}){5})', r.text).group(1)
t = tok(c)
c.post(B+'/admin/mail', data=dict(csrf=t, action='save', host='smtp.gmail.com', port='587', user='vault.owner@example.com', password='abcdefghijklmnop'))
ok('email login refused before an address is confirmed', A.app.test_client().post(B+'/login', data=dict(username='Alice.User@Example.org', password=PW)).headers.get('Location') == '/login')
c.post(B+'/security', data=dict(csrf=t, action='set_email', email='Alice.User@Example.org'))
c.post(B+'/security', data=dict(csrf=t, action='confirm_email', code=lastcode()))
row = sql(A, "SELECT email_ok, email_tag FROM users")[0]
ok('confirmed; tag stored, address not in clear', row['email_ok'] == 1 and row['email_tag'] and b'alice.user@example.org' not in open(A.DB,'rb').read().lower())
sql(A, "DELETE FROM ratelimit"); sql(A, "DELETE FROM ids_events"); l = A.app.test_client()
ok('sign in with email (any letter case)', l.post(B+'/login', data=dict(username='ALICE.user@example.org ', password=PW)).headers.get('Location') == '/mfa')
sql(A, "DELETE FROM ratelimit"); sql(A, "DELETE FROM ids_events")
r = A.app.test_client().post(B+'/login', data=dict(username='alice.user@example.org', password='Wrong!Password-99'), follow_redirects=True)
ok('wrong password via email: generic message', 'Invalid username, email or password' in r.text)
r = A.app.test_client().post(B+'/login', data=dict(username='nobody@example.org', password=PW), follow_redirects=True)
ok('unknown email: same message', 'Invalid username, email or password' in r.text)
ok('username still works', (login(A, A.app.test_client(), 'alice', sec), True)[1])
# second user cannot claim the same address
sql(A, "DELETE FROM ratelimit"); sql(A, "DELETE FROM ids_events"); b = A.app.test_client(); bsec, _ = enroll(A, b, 'bobby'); tb = tok(b)
b.post(B+'/security', data=dict(csrf=tb, action='set_email', email='alice.user@example.org'))
r = b.post(B+'/security', data=dict(csrf=tb, action='confirm_email', code=lastcode()), follow_redirects=True)
ok('same address cannot be confirmed by another account', 'already used' in r.text and sql(A, "SELECT email_ok FROM users WHERE username='bobby'")[0][0] == 0)
# forgot password with email + recovery key
sql(A, "DELETE FROM ratelimit"); sql(A, "DELETE FROM ids_events"); f = A.app.test_client(); n = len(sent)
r = f.post(B+'/forgot', data=dict(username='alice.user@example.org', rkey=rkey))
ok('forgot by email: code sent automatically', r.headers.get('Location') == '/forgot/verify' and len(sent) == n + 1 and sent[-1][0] == 'Alice.User@Example.org')
pg = f.get(B+'/forgot/verify').text
ok('verify page shows where the code went', 'A***@Example.org' in pg or 'A***@example.org' in pg)
r = f.post(B+'/forgot/verify', data=dict(csrf=csrf(pg), code=lastcode(), new='N3w!Harbour-Kettle', confirm='N3w!Harbour-Kettle'))
ok('email code + recovery key resets the password', 'Password Reset' in r.text)
sql(A, "DELETE FROM ratelimit"); sql(A, "DELETE FROM ids_events")
ok('new password works with email sign-in', A.app.test_client().post(B+'/login', data=dict(username='alice.user@example.org', password='N3w!Harbour-Kettle')).headers.get('Location') == '/mfa')
sql(A, "DELETE FROM ratelimit"); sql(A, "DELETE FROM ids_events")
r = A.app.test_client().post(B+'/forgot', data=dict(username='alice.user@example.org', rkey='AAAAA-BBBBB-CCCCC-DDDDD-EEEEE-FFFFF'), follow_redirects=True)
ok('email without the right recovery key is refused', 'not correct' in r.text)
# remove email -> email sign-in stops
sql(A, "DELETE FROM ratelimit"); sql(A, "DELETE FROM ids_events"); c4 = A.app.test_client(); login(A, c4, 'alice', sec, pw='N3w!Harbour-Kettle')
c4.post(B+'/security', data=dict(csrf=tok(c4), action='remove_email')); sql(A, "DELETE FROM ratelimit"); sql(A, "DELETE FROM ids_events")
ok('removing the email stops email sign-in', A.app.test_client().post(B+'/login', data=dict(username='alice.user@example.org', password='N3w!Harbour-Kettle')).headers.get('Location') == '/login')
ok('log-on page label', 'Username or email' in A.app.test_client().get(B+'/login').text)
