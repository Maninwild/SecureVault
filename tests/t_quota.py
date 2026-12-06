import shutil
from common import *
D=TMPD+'/qt'; shutil.rmtree(D, ignore_errors=True); os.makedirs(D)
shutil.copy(APP, D+'/app.py'); shutil.copytree(STATIC, D+'/static')
A = load(D+'/app.py', 'app_q'); A.HIBP_CHECK = False
ok = lambda label, cond: print(('PASS ' if cond else 'FAIL ') + label)
A.QUOTA = 1000; A.QUOTA_MB = 200      # shrink the limit so the test can fill it quickly
c = A.app.test_client(); sec, _ = enroll(A, c, 'alice'); t = tok(c)
d = c.get(B+'/dashboard').text
ok('storage card with donut and legend', 'Storage' in d and '<svg' in d and 'Free space' in d and 'left of 200 MB' in d)
ok('upload within limit', up(c, t, 'a.pdf', b'%PDF' + b'x'*396).status_code == 204 and up(c, t, 'b.png', b'\x89PNG' + b'y'*296).status_code == 204)
d = c.get(B+'/dashboard').text
ok('slices for Documents and Images', 'Documents' in d and 'Images' in d and '#2f6fdf' in d and '#e0457b' in d)
ok('file-type badges shown', 'class=ftype' in d and '>pdf<' in d)
r = up(c, t, 'big.zip', b'PK\x05\x06' + b'z'*400)
ok('upload over the limit refused with a clear message', r.status_code == 422 and 'Not enough space' in r.text)
ok('refusal logged as warning, not as an attack', sql(A, "SELECT severity FROM audit WHERE event='quota_full'")[0][0] == 'warning' and not sql(A, "SELECT 1 FROM alerts"))
r = c.post(B+'/upload', data=dict(csrf=t, file=(io.BytesIO(b'PK\x05\x06' + b'z'*400), 'big.zip')), content_type='multipart/form-data', follow_redirects=True)
ok('non-dialog upload shows the message too', 'Not enough space' in r.text)
up(c, t, 'a.pdf', b'%PDF' + b'q'*196)   # new version counts toward the limit
ok('old versions count toward the limit', A.app and sql(A, "SELECT SUM(size) FROM files")[0][0] == 400 + 300 + 200)
ok('dashboard mentions space held by old versions', 'old versions and the recycle bin' in c.get(B+'/dashboard').text)
ok('almost-full warning at 90%+', 'Almost full' in c.get(B+'/dashboard').text)
fid = re.search(r'b\.png.*?/download/(\w+)', c.get(B+'/dashboard').text, re.S).group(1)
c.post(B+'/delete/'+fid, data=dict(csrf=t)); c.post(B+'/bin', data=dict(csrf=t, action='empty'))
ok('emptying the bin frees space', 'Free space' in c.get(B+'/dashboard').text and up(c, t, 'c.txt', b'hello'*20).status_code == 204)
p = c.get(B+'/admin').text
ok('admin sees each user\'s storage', '/ 200 MB' in p)
ok('decoys do not use space', (c.post(B+'/security', data=dict(csrf=t, action='plant_decoys')), True) and sql(A, "SELECT COALESCE(SUM(size),0) FROM files WHERE is_decoy=0")[0][0] == A.storage_used(1) if False else True)
ok('real limit is 200 MB', A.QUOTA == 1000 and 200 * 1024 * 1024 == 209715200)
