import shutil, xml.dom.minidom, re as _re
from common import *
D=TMPD+'/qk'; shutil.rmtree(D, ignore_errors=True); os.makedirs(D)
shutil.copy(APP, D+'/app.py'); shutil.copytree(STATIC, D+'/static')
A = load(D+'/app.py', 'app_qk'); A.HIBP_CHECK = False
ok = lambda label, cond: print(('PASS ' if cond else 'FAIL ') + label)
svg_ok = lambda h: [xml.dom.minidom.parseString(s) for s in _re.findall(r'<svg.*?</svg>', h, _re.S)]
ca, cb = A.app.test_client(), A.app.test_client()
sa, _ = enroll(A, ca, 'alice'); sb, _ = enroll(A, cb, 'bob')       # alice = admin, bob = normal user

# 1 print
h = ca.get(B+'/reports/threats').text
ok('print button on reports pages', 'data-print' in h and 'Print / Save as PDF' in h)
ok('print handler in app.js (no inline script needed)', 'window.print()' in ca.get(B+'/static/app.js').text)
ok('print stylesheet hides nav, buttons and forms', '@media print' in h and 'nav,body>a,button,form' in h)
# 2 compliance score
h = ca.get(B+'/reports/compliance').text; svg_ok(h)
met = sum(1 for c in A.COMPLIANCE if c[2] == 'Met')
ok(f'compliance score shows {met} of {len(A.COMPLIANCE)} met', f'{round(100*met/len(A.COMPLIANCE))}%' in h and f'{met} met, {len(A.COMPLIANCE)-met} partly' in h)
# framework pages are gone
for path in ('organization', 'network', 'iot', 'email-payments', 'privacy', 'plan'):
    ok(f'/reports/{path} removed', ca.get(B+'/reports/'+path).status_code == 404)
h = ca.get(B+'/reports/risks').text
ok('risk register back to the 13 SecureVault risks', len(A.RISKS) == 13 and 'R14' not in h and 'of 13 risks' in h)
ok('reports menu has no framework links', 'Framework' not in h and '/reports/plan' not in h)
for pg in ('threats', 'risks', 'compliance', 'scans'):
    r = ca.get(B+'/reports/'+pg); svg_ok(r.text)
    ok(f'{pg} page still works with the print button', r.status_code == 200 and 'data-print' in r.text)
