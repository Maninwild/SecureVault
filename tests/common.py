import sys, re, io, os, time, sqlite3, importlib.util, zipfile, json, tempfile
# Paths: the project folder is the parent of tests/; scratch folders go in the system temp folder.
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
APP, STATIC = os.path.join(ROOT, 'app.py'), os.path.join(ROOT, 'static')
TMPD = os.path.join(tempfile.gettempdir(), 'securevault-tests')
os.makedirs(os.path.join(TMPD, 't'), exist_ok=True)
import pyotp
B = 'https://localhost'
PW = 'Tr1cky!Maple-Lantern'
def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path); m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m); return m
def csrf(html): return re.search(r'name=csrf value="([^"]+)"', html).group(1)
def sql(A, q, a=()):
    c = sqlite3.connect(A.DB); c.row_factory = sqlite3.Row; r = c.execute(q, a).fetchall(); c.commit(); c.close(); return r
def enroll(A, c, u, pw=PW, **kw):
    r = c.post(B+'/register', data=dict(username=u, password=pw, confirm=pw, consent='1'), **kw)
    assert r.headers.get('Location') == '/mfa/setup', (r.status_code, r.headers.get('Location'))
    r = c.get(B+'/mfa/setup', **kw); sec = re.search(r'<code>(\w+)</code>', r.text).group(1)
    r = c.post(B+'/mfa/setup', data=dict(csrf=csrf(r.text), code=pyotp.TOTP(sec).now()), **kw)
    assert 'recovery codes' in r.text, r.text[-300:]
    codes = re.search(r'<pre>(.*?)</pre>', r.text, re.S).group(1).split()
    return sec, codes
def login(A, c, u, sec, pw=PW, **kw):
    sql(A, "UPDATE users SET last_totp=0 WHERE username=?", (u,)); sql(A, "DELETE FROM ratelimit"); sql(A, "DELETE FROM ids_events")
    r = c.post(B+'/login', data=dict(username=u, password=pw), **kw)
    assert r.headers.get('Location') == '/mfa', r.headers.get('Location')
    r = c.get(B+'/mfa', **kw)
    r = c.post(B+'/mfa', data=dict(csrf=csrf(r.text), code=pyotp.TOTP(sec).now()), **kw)
    assert r.headers.get('Location') == '/dashboard', r.text[-300:]
def tok(c): return csrf(c.get(B+'/security').text)
def up(c, t, name, data, xhr=True):
    return c.post(B+'/upload', data=dict(csrf=t, file=(io.BytesIO(data), name)), content_type='multipart/form-data',
                  headers={'X-Requested-With': 'vault-upload'} if xhr else {})
