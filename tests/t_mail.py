import shutil
from common import *
D=TMPD+'/mailt'; shutil.rmtree(D, ignore_errors=True); os.makedirs(D)
shutil.copy(APP, D+'/app.py'); shutil.copytree(STATIC, D+'/static')
A = load(D+'/app.py', 'app_new'); A.HIBP_CHECK = False
ok = lambda label, cond: print(('PASS ' if cond else 'FAIL ') + label)
sent = []
class FakeSMTP:
    def __init__(self, host, port, timeout=None, context=None): self.calls = [('connect', host, port)]
    def __enter__(self): return self
    def __exit__(self, *a): return False
    def starttls(self, context=None): self.calls.append(('starttls', context is not None and context.verify_mode.name))
    def login(self, u, p): self.calls.append(('login', u, p))
    def send_message(self, m): self.calls.append(('send',)); sent.append((m['To'], m['Subject'], m.get_content(), list(self.calls)))
A.smtplib.SMTP = FakeSMTP
c = A.app.test_client(); sec, codes = enroll(A, c, 'alice'); t = tok(c)
ok('no email option before setup', 'not set up email sending yet' in c.get(B+'/security').text)
c.post(B+'/admin/mail', data=dict(csrf=t, action='save', host='smtp.gmail.com', port='587', user='vault.owner@example.com', password='abcd efgh ijkl mnop'))
raw = open(A.DB,'rb').read()
ok('mail settings saved, app password not in clear', 'set up, sending as' in c.get(B+'/admin').text and b'abcdefghijklmnop' not in raw and b'abcd efgh' not in raw)
c.post(B+'/admin/mail', data=dict(csrf=t, action='test', to='someone@example.org'))
ok('test email: STARTTLS with certificate check, then login, then send', sent[-1][3][1] == ('starttls', 'CERT_REQUIRED') and sent[-1][3][2] == ('login', 'vault.owner@example.com', 'abcdefghijklmnop'))
r = c.post(B+'/security', data=dict(csrf=t, action='set_email', email='not-an-email'), follow_redirects=True); ok('bad address refused', 'valid email' in r.text)
c.post(B+'/security', data=dict(csrf=t, action='set_email', email='alice.user@example.org'))
to, subj, body, _ = sent[-1]; code = re.search(r'code is (\d{6})', body).group(1)
ok('confirmation code emailed to the address', to == 'alice.user@example.org' and 'confirmation' in subj)
ok('address stored encrypted', b'alice.user@example.org' not in open(A.DB,'rb').read())
r = c.post(B+'/security', data=dict(csrf=t, action='confirm_email', code='000000' if code != '000000' else '111111'), follow_redirects=True)
ok('wrong confirmation code refused', 'wrong or has expired' in r.text and sql(A, "SELECT email_ok FROM users")[0][0] == 0)
r = c.post(B+'/security', data=dict(csrf=t, action='confirm_email', code=code), follow_redirects=True)
ok('right code confirms the address', sql(A, "SELECT email_ok FROM users")[0][0] == 1 and 'alice.user@example.org' in r.text)
# sign in with an emailed code
def pw_step():
    sql(A, "DELETE FROM ratelimit"); sql(A, "DELETE FROM ids_events"); cl = A.app.test_client()
    cl.post(B+'/login', data=dict(username='alice', password=PW)); return cl, cl.get(B+'/mfa').text
c2, page = pw_step()
ok('two-factor page offers masked address', 'a***@example.org' in page and 'alice.user' not in page)
n = len(sent); c2.post(B+'/mfa/email', data=dict(csrf=csrf(page)))
code = re.search(r'code is (\d{6})', sent[-1][2]).group(1)
ok('sign-in code emailed', len(sent) == n + 1 and 'sign-in' in sent[-1][1])
r = c2.post(B+'/mfa', data=dict(csrf=csrf(page), code=code))
ok('emailed code signs in', r.headers.get('Location') == '/dashboard' and sql(A, "SELECT 1 FROM audit WHERE event='login_success:email'"))
c3, page3 = pw_step(); r = c3.post(B+'/mfa', data=dict(csrf=csrf(page3), code=code))
ok('same code is useless in another session', r.headers.get('Location') != '/dashboard')
c3.post(B+'/mfa/email', data=dict(csrf=csrf(page3))); code3 = re.search(r'code is (\d{6})', sent[-1][2]).group(1)
sql(A, "UPDATE sessions SET email_exp=? WHERE stage='mfa'", (time.time() - 1,))
ok('expired code refused', c3.post(B+'/mfa', data=dict(csrf=csrf(page3), code=code3)).headers.get('Location') != '/dashboard')
c4, page4 = pw_step()
for i in range(3): c4.post(B+'/mfa/email', data=dict(csrf=csrf(page4)))
r = c4.post(B+'/mfa/email', data=dict(csrf=csrf(page4)), follow_redirects=True); ok('sending is rate limited', 'Too many codes' in r.text)
ok('authenticator still works alongside', (login(A, A.app.test_client(), 'alice', sec), True)[1])
t = tok(c); c.post(B+'/security', data=dict(csrf=t, action='remove_email'))
ok('remove email', sql(A, "SELECT email_enc, email_ok FROM users")[0]['email_enc'] is None)
r = A.app.test_client().get(B+'/login').text; ok('show-password script on every page', '/static/app.js' in r)
