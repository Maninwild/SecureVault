import shutil
from common import *
D=TMPD+'/ciph'; shutil.rmtree(D, ignore_errors=True); os.makedirs(D)
shutil.copy(APP, D+'/app.py'); shutil.copytree(STATIC, D+'/static')
A = load(D+'/app.py', 'app_c'); A.HIBP_CHECK = False
ok = lambda label, cond: print(('PASS ' if cond else 'FAIL ') + label)
ok('all four algorithms available', A.AVAILABLE_CIPHERS == ['aes-gcm', 'chacha20', 'aes-gcm-siv', 'aes-ocb3'])
c = A.app.test_client(); sec, _ = enroll(A, c, 'alice'); t = tok(c)
d = c.get(B+'/dashboard').text
ok('dropdown on the upload form', '<select name=cipher' in d and 'ChaCha20-Poly1305' in d and 'AES-256-GCM-SIV' in d and 'AES-256-OCB3' in d and '(recommended)' in d)
ids = {}
for cid in A.AVAILABLE_CIPHERS:
    body = f'secret notes for {cid}'.encode() * 50
    r = c.post(B+'/upload', data=dict(csrf=t, cipher=cid, file=(io.BytesIO(body), f'{cid}.txt')), content_type='multipart/form-data',
               headers={'X-Requested-With': 'vault-upload'})
    fid = sql(A, "SELECT id FROM files ORDER BY created DESC LIMIT 1")[0][0]; ids[cid] = (fid, body)
    ok(f'{cid}: stored with that algorithm', r.status_code == 204 and sql(A, "SELECT cipher FROM files WHERE id=?", (fid,))[0][0] == cid)
    ok(f'{cid}: downloads correctly', c.get(B+'/download/'+fid).data == body)
    v = c.get(B+'/verify/'+fid).text
    ok(f'{cid}: verify names the algorithm, 3 checks pass', A.cipher_name(cid) in v and v.count('&#9989;') == 3)
    blob = open(os.path.join(A.BLOBS, fid), 'rb').read()
    ok(f'{cid}: nothing readable on disk', b'secret notes' not in blob)
d = c.get(B+'/dashboard').text
ok('each file shows its algorithm', all(A.cipher_name(x) in d for x in A.AVAILABLE_CIPHERS) and 'class=algo' in d)
ok('flash names the algorithm', 'encrypted with' in c.post(B+'/upload', data=dict(csrf=t, cipher='chacha20', file=(io.BytesIO(b'x'*10), 'y.txt')), content_type='multipart/form-data', follow_redirects=True).text.lower())
# tamper detection works for every algorithm
for cid, (fid, body) in ids.items():
    p = os.path.join(A.BLOBS, fid); bb = bytearray(open(p, 'rb').read()); bb[20] ^= 1; open(p, 'wb').write(bb)
    ok(f'{cid}: tampering detected and file withheld', c.get(B+'/download/'+fid).status_code == 500)
    bb[20] ^= 1; open(p, 'wb').write(bb)
ok('invalid algorithm refused', c.post(B+'/upload', data=dict(csrf=t, cipher='rot13', file=(io.BytesIO(b'x'), 'z.txt')), content_type='multipart/form-data').status_code == 400)
ok('no choice = AES-256-GCM', up(c, t, 'plain.txt', b'hello there').status_code == 204 and sql(A, "SELECT cipher FROM files ORDER BY created DESC LIMIT 1")[0][0] == 'aes-gcm')
# old files (no cipher recorded) still open as AES-256-GCM
fid0 = ids['aes-gcm'][0]; sql(A, "UPDATE files SET cipher=NULL WHERE id=?", (fid0,))
ok('files from before this update still open', c.get(B+'/download/'+fid0).data == ids['aes-gcm'][1])
sql(A, "UPDATE files SET cipher='aes-gcm' WHERE id=?", (fid0,))
# share link and rotation keep the algorithm
r = c.post(B+'/share/'+ids['chacha20'][0], data=dict(csrf=t, action='create', hours=1, max_dl=1, password=''))
link = re.search(r'<pre>(https://localhost/s/[\w-]+)</pre>', r.text).group(1)
ok('share link works for ChaCha20 file', A.app.test_client().post(link).data == ids['chacha20'][1])
c.post(B+'/security', data=dict(csrf=t, action='rotate_keys', password=PW))
ok('key rotation keeps each algorithm', all(sql(A, "SELECT cipher FROM files WHERE id=?", (f,))[0][0] == cid for cid, (f, _) in ids.items()))
ok('every file opens after rotation', all(c.get(B+'/download/'+f).data == body for f, body in ids.values()))
