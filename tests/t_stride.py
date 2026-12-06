import shutil
from common import *
D=TMPD+'/strd'; shutil.rmtree(D, ignore_errors=True); os.makedirs(D)
shutil.copy(APP, D+'/app.py'); shutil.copytree(STATIC, D+'/static')
A = load(D+'/app.py', 'app_strd'); A.HIBP_CHECK = False
ok = lambda label, cond: print(('PASS ' if cond else 'FAIL ') + label)
c = A.app.test_client(); sec, _ = enroll(A, c, 'alice')
r = c.get(B+'/reports/threats'); h = r.text
ok('threat page loads', r.status_code == 200)
ok('five charts present', h.count('<svg') >= 5)
ok('all STRIDE risks mapped', set(A.RISK_STRIDE) == {x[0] for x in A.RISKS})
import xml.dom.minidom, re as _re
for s in _re.findall(r'<svg.*?</svg>', h, _re.S):
    xml.dom.minidom.parseString(s.replace('&#10003;', '&#x2713;'))
ok('every chart is well-formed SVG', True)
css = c.get(B+'/static/style.css').text if c.get(B+'/static/style.css').status_code == 200 else ''
open(TMPD+'/strd/page.html','w').write(h)
h = c.get(B+'/reports/risks').text
ok('risk page has two level pies', h.count('aria-label="Risks by level') == 2)
inh = [A.risk_level_name(r[2]*r[3]) for r in A.RISKS]; res = [A.risk_level_name(r[5]*r[6]) for r in A.RISKS]
print('before', {k: inh.count(k) for k in ('High','Medium','Low')}, 'after', {k: res.count(k) for k in ('High','Medium','Low')})
for s in _re.findall(r'<svg.*?</svg>', h, _re.S): xml.dom.minidom.parseString(s)
ok('pie SVG well-formed', True)
open(TMPD+'/strd/risks.html','w').write(h)
