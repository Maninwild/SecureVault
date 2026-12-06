import shutil
from common import *
D=TMPD+'/em'; shutil.rmtree(D, ignore_errors=True); os.makedirs(D)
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
code = lambda: re.search(r'code is (\d{6})', sent[-1][1]).group(1)
# admin (authenticator) sets up mail
adm = A.app.test_client(); asec, _ = enroll(A, adm, 'admin1')
adm.post(B+'/admin/mail', data=dict(csrf=tok(adm), action='save', host='smtp.gmail.com', port='587', user='vault.owner@example.com', password='abcdefghijklmnop'))
sql(A, "DELETE FROM ratelimit"); sql(A, "DELETE FROM ids_events")
# new user registers with email and chooses email codes
EM = 'student.demo@example.edu'
c = A.app.test_client()
c.post(B+'/register', data=dict(username=EM, password=PW, confirm=PW, consent='1'))
p = c.get(B+'/mfa/setup').text
ok('setup page offers email option', 'Use email instead' in p and 'Option 1' in p)
p = c.get(B+'/mfa/setup?via=email', follow_redirects=True).text
ok('email page shows the registered address', EM in p)
n = len(sent); c.get(B+'/mfa/setup?via=email'); ok('reopening does not send another', len(sent) == n)
ok('opening the email page sent the code automatically', sent and sent[-1][0] == EM and 'A 6-digit code was sent' in p)
r = c.post(B+'/mfa/setup', data=dict(csrf=csrf(p), action='email_verify', code='000000' if code() != '000000' else '111111'), follow_redirects=True)
ok('wrong code refused', 'wrong or has expired' in r.text)
r = c.post(B+'/mfa/setup', data=dict(csrf=csrf(p), action='email_verify', code=code()))
ok('right code enables MFA, shows recovery key and codes', 'MFA Enabled' in r.text and 'Your recovery key' in r.text)
row = sql(A, "SELECT * FROM users WHERE username=?", (EM,))[0]
ok('email confirmed, no authenticator secret kept', row['mfa_enabled'] == 1 and row['email_ok'] == 1 and row['totp_secret_enc'] is None)
ok('dashboard works', c.get(B+'/dashboard').status_code == 200)
# next sign-in: code sent automatically
sql(A, "DELETE FROM ratelimit"); sql(A, "DELETE FROM ids_events"); l = A.app.test_client(); n = len(sent)
r = l.post(B+'/login', data=dict(username=EM, password=PW)); p = l.get(B+'/mfa').text
ok('sign-in sends the code automatically', len(sent) == n + 1 and 'Code from your email' in p and 'sign-in code was sent' in p)
l.get(B+'/mfa'); ok('refreshing does not resend', len(sent) == n + 1)
r = l.post(B+'/mfa', data=dict(csrf=csrf(p), code='123456' if code() != '123456' else '654321'), follow_redirects=True)
ok('wrong code refused at sign-in', 'Invalid code' in r.text)
r = l.post(B+'/mfa', data=dict(csrf=csrf(p), code=code()))
ok('emailed code signs in', r.headers.get('Location') == '/dashboard')
ok('Security page describes email second step', 'emailed to you each time you sign in' in l.get(B+'/security').text)
sql(A, "UPDATE sessions SET reauth_at=0")
ok('re-confirm with a 6-digit code is refused (no app), password works',
   'not correct' in l.post(B+'/reauth', data=dict(csrf=tok(l), next='/bin', secret='123456')).text and
   l.post(B+'/reauth', data=dict(csrf=tok(l), next='/bin', secret=PW)).headers.get('Location') == '/bin')
# authenticator path still works for others
ok('authenticator users unaffected', (login(A, A.app.test_client(), 'admin1', asec), True)[1])
# no mail configured -> email option explains
adm2 = A.app.test_client(); login(A, adm2, 'admin1', asec)
r = adm2.post(B+'/admin/mail', data=dict(csrf=tok(adm2), action='clear'), follow_redirects=True)
ok('turning off needs the tick box', 'Tick the box' in r.text and A.app.test_client() and sql(A, "SELECT value FROM settings WHERE key='mail_host'")[0][0] == 'smtp.gmail.com')
adm2.post(B+'/admin/mail', data=dict(csrf=tok(adm2), action='clear', really='1')); sql(A, "DELETE FROM ratelimit"); sql(A, "DELETE FROM ids_events")
c2 = A.app.test_client(); c2.post(B+'/register', data=dict(username='krithic', password=PW, confirm=PW, consent='1'))
ok('without mail settings the email option says so', 'not available yet' in c2.get(B+'/mfa/setup?via=email').text)
