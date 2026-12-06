"""
SecureVault - a self-hosted encrypted file vault for your laptop.

Run:      python app.py            (https://localhost:8443)
          python app.py --lan      (also reachable from other devices on your Wi-Fi)
Restore:  python app.py --restore <backup.svbak>

Security features (see README.md for the full list)
* Argon2id password hashing, weak / breached password blocking
* MFA: TOTP with replay protection, passkeys (WebAuthn), one-time recovery codes
* Server-side session tokens, step-up re-confirmation for sensitive actions, CSRF tokens
* AES-256-GCM encryption of file contents AND file names, ECDSA-signed uploads
* Version history, recycle bin, expiring share links, upload inspection, decoy files
* Intrusion detection rules, automatic IP bans, allowlist, alerts page
* Tamper-evident (hash-chained) audit log, retention policy, masked IP addresses
* Privacy notice + consent, data export, account erasure, encrypted backups
"""
import base64, functools, getpass, hashlib, hmac, io, ipaddress, json, os, re, secrets, shutil, socket
import smtplib, sqlite3, ssl, struct, subprocess, sys, threading, time, urllib.request, uuid, zipfile  # nosec B404 - subprocess only runs Microsoft Defender with fixed arguments
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage

from flask import (Flask, Response, abort, flash, g, get_flashed_messages, jsonify, make_response, redirect,
                   render_template_string, request, send_file, url_for)
from argon2 import PasswordHasher
from argon2.low_level import Type, hash_secret_raw
from cryptography import x509
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
import pyotp, qrcode, qrcode.image.svg

try:                                    # passkeys are optional: the vault still runs without the library
    import webauthn
    from webauthn.helpers import base64url_to_bytes, bytes_to_base64url
    from webauthn.helpers.structs import (AuthenticatorSelectionCriteria, PublicKeyCredentialDescriptor,
                                          ResidentKeyRequirement, UserVerificationRequirement)
    PASSKEYS = True
except Exception:
    PASSKEYS = False

# ----------------------------------------------------------------- configuration
BASE = os.path.dirname(os.path.abspath(__file__))
DEMO = "--demo" in sys.argv or os.environ.get("SV_DEMO") == "1"   # practice copy: start-demo.bat
DATA = os.path.join(BASE, "data-demo" if DEMO else "data")       # the demo never touches the real vault's folder
CERT_DIR = os.path.join(BASE, "data")                             # one certificate for both, so the browser trusts both
BLOBS = os.path.join(DATA, "blobs")
TMP = os.path.join(DATA, "tmp")
DB = os.path.join(DATA, "vault.db")
for _d in (BLOBS, TMP, CERT_DIR):
    os.makedirs(_d, exist_ok=True)

PORT = 8443
MAX_UPLOAD = 100 * 1024 * 1024         # 100 MB
SESSION_IDLE = 10 * 60                 # 10 min idle timeout (signed out after 10 minutes without activity)
SESSION_ABSOLUTE = 8 * 3600            # 8 h max lifetime
REAUTH_WINDOW = 5 * 60                 # sensitive actions need a confirmation newer than this
LOCKOUT_THRESHOLD = 5
LOCKOUT_SECONDS = 15 * 60
BAN_SECONDS = 15 * 60                  # automatic IP ban length
BAN_LOOPBACK = False                   # never ban 127.0.0.1, or you could lock yourself out of your own laptop
LOG_RETENTION_DAYS = 365               # one year: DPDP Rules 2025, Rule 8(3) (also covers CERT-In's 180 days)
BIN_RETENTION_DAYS = 30                # recycle bin emptied after 30 days
MAX_VERSIONS = 10                      # versions kept per file
HIBP_CHECK = True                      # check new passwords against known breaches (k-anonymity: only 5 hash chars leave the laptop)
DEFENDER_SCAN = os.name == "nt"        # scan uploads with Microsoft Defender when it is installed
BLOCK_EXECUTABLES = True
PRIVACY_VERSION = "2026-11c"
EMAIL_CODE_MINUTES = 10                # emailed sign-in codes expire after this
COOKIE = "__Host-vault_session"

app = Flask(__name__, static_folder=os.path.join(BASE, "static"), static_url_path="/static")
app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD
app.secret_key = secrets.token_bytes(32)   # only used for flash messages
ph = PasswordHasher(time_cost=3, memory_cost=64 * 1024, parallelism=2)

# Server-side "pepper": mixed into key derivation and used to key the audit-log chain. Stored outside the DB.
PEPPER_FILE = os.path.join(DATA, ".pepper")
if not os.path.exists(PEPPER_FILE):
    with open(PEPPER_FILE, "wb") as _f:
        _f.write(secrets.token_bytes(32))
    os.chmod(PEPPER_FILE, 0o600)
with open(PEPPER_FILE, "rb") as _f:
    PEPPER = _f.read()


def fmt_ts(t, secs=False):
    return datetime.fromtimestamp(t).strftime("%Y-%m-%d %H:%M:%S" if secs else "%Y-%m-%d %H:%M") if t else "-"


# --------------------------------------------------------------------------- DB
def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB, timeout=15)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys=ON")
    return g.db


@app.teardown_appcontext
def close_db(_):
    d = g.pop("db", None)
    if d:
        d.close()


def mask_ip(ip):
    """Data minimisation: logs keep only the network part of an address (192.168.1.x)."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return ip or "?"                 # already masked
    if a.version == 4:
        return ".".join(str(a).split(".")[:3]) + ".x"
    return str(ipaddress.ip_network(f"{a}/48", strict=False).network_address) + "/48"


def chain_hash(prev, ts, uid, ip, event, sev):
    """Each log entry is HMAC-chained to the one before it, so edits and deletions are detectable."""
    return hmac.new(PEPPER, f"{prev}|{ts!r}|{uid}|{ip}|{event}|{sev}".encode(), hashlib.sha256).hexdigest()


def init_db():
    c = sqlite3.connect(DB)
    c.execute("PRAGMA journal_mode=WAL")
    c.executescript("""
    CREATE TABLE IF NOT EXISTS users(
        id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, pw_hash TEXT NOT NULL,
        kdf_salt BLOB NOT NULL, wrapped_mk BLOB NOT NULL,
        totp_secret_enc BLOB, mfa_enabled INTEGER DEFAULT 0,
        failed INTEGER DEFAULT 0, locked_until REAL DEFAULT 0, created REAL);
    CREATE TABLE IF NOT EXISTS recovery_codes(
        id INTEGER PRIMARY KEY, user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
        code_hash TEXT NOT NULL, used INTEGER DEFAULT 0);
    CREATE TABLE IF NOT EXISTS sessions(
        token_hash TEXT PRIMARY KEY, user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
        stage TEXT NOT NULL, csrf TEXT NOT NULL, mk_enc BLOB, created REAL, last_seen REAL,
        ip TEXT, ua TEXT);
    CREATE TABLE IF NOT EXISTS files(
        id TEXT PRIMARY KEY, user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
        name TEXT NOT NULL, size INTEGER, wrapped_key BLOB NOT NULL, sha256 TEXT, created REAL);
    CREATE TABLE IF NOT EXISTS audit(
        id INTEGER PRIMARY KEY, ts REAL, user_id INTEGER, ip TEXT, event TEXT);
    CREATE TABLE IF NOT EXISTS ratelimit(key TEXT, ts REAL);
    CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT);
    CREATE TABLE IF NOT EXISTS alerts(
        id INTEGER PRIMARY KEY, ts REAL, rule TEXT, severity TEXT, detail TEXT, user_id INTEGER, ip TEXT,
        status TEXT DEFAULT 'open', handled_by INTEGER, handled_at REAL);
    CREATE TABLE IF NOT EXISTS bans(ip TEXT PRIMARY KEY, until REAL, reason TEXT, created REAL, hits INTEGER DEFAULT 0);
    CREATE TABLE IF NOT EXISTS ids_events(ts REAL, ip TEXT, kind TEXT, user_id INTEGER, extra TEXT);
    CREATE TABLE IF NOT EXISTS known_devices(user_id INTEGER, device TEXT, first_seen REAL, PRIMARY KEY(user_id, device));
    CREATE TABLE IF NOT EXISTS passkeys(
        id INTEGER PRIMARY KEY, user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
        cred_id BLOB UNIQUE NOT NULL, public_key BLOB NOT NULL, sign_count INTEGER DEFAULT 0, name TEXT, created REAL);
    CREATE TABLE IF NOT EXISTS shares(
        id TEXT PRIMARY KEY, file_id TEXT, user_id INTEGER, wrapped_key BLOB NOT NULL, name_enc BLOB NOT NULL,
        salt BLOB NOT NULL, has_pw INTEGER DEFAULT 0, expires REAL, max_dl INTEGER, downloads INTEGER DEFAULT 0, created REAL);
    CREATE INDEX IF NOT EXISTS ix_ids ON ids_events(kind, ts);
    CREATE INDEX IF NOT EXISTS ix_rate ON ratelimit(key, ts);
    """)

    def addcol(t, col, decl):
        if col not in [r[1] for r in c.execute(f"PRAGMA table_info({t})")]:
            c.execute(f"ALTER TABLE {t} ADD COLUMN {col} {decl}")
    for t, col, decl in [
        ("users", "role", "TEXT DEFAULT 'user'"), ("users", "sign_key_enc", "BLOB"), ("users", "sign_pub", "BLOB"),
        ("users", "last_totp", "INTEGER DEFAULT 0"), ("users", "consent_at", "REAL"), ("users", "consent_ver", "TEXT"),
        ("users", "deleted", "INTEGER DEFAULT 0"), ("users", "rk_wrapped_mk", "BLOB"), ("users", "rk_salt", "BLOB"), ("users", "rk_created", "REAL"), ("users", "email_enc", "BLOB"), ("users", "email_tag", "TEXT"), ("users", "email_ok", "INTEGER DEFAULT 0"),
        ("sessions", "email_code", "TEXT"), ("sessions", "email_exp", "REAL"), ("sessions", "email_tries", "INTEGER DEFAULT 0"),
        ("sessions", "reauth_at", "REAL DEFAULT 0"), ("sessions", "challenge", "TEXT"),
        ("files", "signature", "BLOB"), ("files", "name_enc", "BLOB"), ("files", "name_tag", "TEXT"),
        ("files", "group_id", "TEXT"), ("files", "version", "INTEGER DEFAULT 1"), ("files", "deleted_at", "REAL"),
        ("files", "is_decoy", "INTEGER DEFAULT 0"), ("files", "blob", "TEXT"), ("files", "cipher", "TEXT"), ("files", "dlp_enc", "BLOB"),
        ("audit", "severity", "TEXT DEFAULT 'info'"), ("audit", "prev_hash", "TEXT"), ("audit", "hash", "TEXT"),
    ]:
        addcol(t, col, decl)
    c.execute("UPDATE files SET group_id=id WHERE group_id IS NULL")
    # accounts created before roles existed: the first account becomes the admin
    if not c.execute("SELECT 1 FROM users WHERE role='admin' AND deleted=0").fetchone():
        c.execute("UPDATE users SET role='admin' WHERE id=(SELECT MIN(id) FROM users WHERE deleted=0)")
    # log entries written before the hash chain existed: mask their IPs and chain them now
    row = c.execute("SELECT value FROM settings WHERE key='audit_anchor'").fetchone()
    prev = row[0] if row else "genesis"
    for r in c.execute("SELECT id,ts,user_id,ip,event,severity,hash FROM audit ORDER BY id").fetchall():
        if r[6] is None:
            ip, sev = mask_ip(r[3]), r[5] or "info"
            h = chain_hash(prev, r[1], r[2], ip, r[4], sev)
            c.execute("UPDATE audit SET ip=?, severity=?, prev_hash=?, hash=? WHERE id=?", (ip, sev, prev, h, r[0]))
            prev = h
        else:
            prev = r[6]
    c.commit()
    c.close()


def get_setting(key, default=""):
    r = db().execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    return r["value"] if r else default


def set_setting(key, value):
    db().execute("INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                 (key, value))
    db().commit()


def client_ip():
    return request.remote_addr or "0.0.0.0"  # nosec B104 - a placeholder address, not a server bind


def is_loopback(ip):
    try:
        return ipaddress.ip_address(ip).is_loopback
    except ValueError:
        return False


# ------------------------------------------------------- audit log (tamper-evident)
SEVERITY = {
    "login_fail": "warning", "login_fail_unknown": "warning", "mfa_fail": "warning", "totp_replay": "warning",
    "recovery_code_used": "warning", "reauth_fail": "warning", "password_change_fail": "warning",  # nosec B105 - event names, not passwords
    "quota_full": "warning", "password_changed": "warning", "pow_fail": "warning", "keys_rotated": "warning", "honeypot": "alert", "waf_block": "blocked", "login_outside_hours": "blocked", "password_reset": "warning", "recovery_fail": "warning", "account_deleted": "warning", "backup_created": "warning",  # nosec B105 - event names, not passwords
    "malware_scan_inconclusive": "warning", "passkey_fail": "warning",
    "admin_lock": "warning", "admin_revoke": "warning", "admin_ban": "warning", "role_change": "warning",
    "login_fail_locked": "alert", "login_while_locked": "alert", "rate_limited_login": "alert",
    "mfa_rate_limited": "alert", "integrity_failure": "alert", "decoy_opened": "alert", "ip_banned": "alert",
    "csrf_failure": "blocked", "access_denied": "blocked", "upload_rejected": "blocked", "share_denied": "blocked",
}
_audit_lock = threading.Lock()


def audit(event, user_id=None, extra=""):
    ip = client_ip()
    sev = SEVERITY.get(event.split(":")[0], "info")
    with _audit_lock:
        d = db()
        last = d.execute("SELECT hash FROM audit ORDER BY id DESC LIMIT 1").fetchone()
        prev = last["hash"] if last and last["hash"] else get_setting("audit_anchor", "genesis")
        ts, mip = time.time(), mask_ip(ip)
        d.execute("INSERT INTO audit(ts,user_id,ip,event,severity,prev_hash,hash) VALUES(?,?,?,?,?,?,?)",
                  (ts, user_id, mip, event, sev, prev, chain_hash(prev, ts, user_id, mip, event, sev)))
        d.commit()
    ids_observe(event, user_id, ip, extra)


def verify_chain():
    """Returns (ok, entries_checked, first_bad_id)."""
    prev, n = get_setting("audit_anchor", "genesis"), 0
    for r in db().execute("SELECT * FROM audit ORDER BY id"):
        if r["prev_hash"] != prev or r["hash"] != chain_hash(prev, r["ts"], r["user_id"], r["ip"], r["event"], r["severity"]):
            return False, n, r["id"]
        prev, n = r["hash"], n + 1
    return True, n, None


# ------------------------------------------- intrusion detection and response (IDS)
LOGIN_FAIL_EVENTS = {"login_fail", "login_fail_locked", "login_fail_unknown", "login_while_locked", "recovery_fail", "pow_fail"}
BLOCKED_EVENTS = {"csrf_failure", "access_denied", "share_denied", "upload_rejected", "waf_block", "login_outside_hours"}


def raise_alert(rule, severity, detail, user_id=None, ip=None):
    """Open an alert unless the same rule already has an open alert for this user / address (10 min de-dupe)."""
    d = db()
    if d.execute("SELECT 1 FROM alerts WHERE rule=? AND COALESCE(user_id,0)=? AND COALESCE(ip,'')=? "
                 "AND status='open' AND ts>?", (rule, user_id or 0, ip or "", time.time() - 600)).fetchone():
        return False
    d.execute("INSERT INTO alerts(ts,rule,severity,detail,user_id,ip) VALUES(?,?,?,?,?,?)",
              (time.time(), rule, severity, detail, user_id, ip))
    d.commit()
    notify_alert(rule, severity, detail)
    return True


def ban_ip(ip, reason, seconds=BAN_SECONDS):
    if is_loopback(ip) and not BAN_LOOPBACK:
        return False
    db().execute("INSERT INTO bans(ip,until,reason,created) VALUES(?,?,?,?) ON CONFLICT(ip) DO UPDATE SET "
                 "until=excluded.until, reason=excluded.reason", (ip, time.time() + seconds, reason, time.time()))
    db().commit()
    audit(f"ip_banned:{mask_ip(ip)}:{reason}")
    return True


def _respond(ip, reason):
    return (f"Address {mask_ip(ip)} was banned for {BAN_SECONDS // 60} minutes." if ban_ip(ip, reason)
            else f"Address {mask_ip(ip)} is this laptop itself, so it was not banned.")


def ids_observe(event, uid, ip, extra=""):
    kind, d, now = event.split(":")[0], db(), time.time()

    def record(k):
        d.execute("INSERT INTO ids_events(ts,ip,kind,user_id,extra) VALUES(?,?,?,?,?)", (now, ip, k, uid, extra))
        d.commit()

    def count(k, window, col, val, distinct=False):
        what = "COUNT(DISTINCT extra)" if distinct else "COUNT(*)"
        return d.execute(f"SELECT {what} FROM ids_events WHERE kind=? AND {col}=? AND ts>?",  # nosec B608 - column names are fixed in code; values use ?
                         (k, val, now - window)).fetchone()[0]

    if kind in LOGIN_FAIL_EVENTS:
        record("login_fail")
        if count("login_fail", 600, "ip", ip, distinct=True) >= 3:
            if raise_alert("Credential stuffing", "alert",
                           "Failed sign-ins against 3 or more different accounts from one address in 10 minutes. "
                           + _respond(ip, "credential stuffing"), ip=ip):
                pass
        elif count("login_fail", 300, "ip", ip) >= 6:
            raise_alert("Brute-force sign-in", "alert",
                        "6 or more failed sign-ins from one address in 5 minutes. " + _respond(ip, "brute force"), uid, ip)
    elif kind == "mfa_fail":
        record("mfa_fail")
        if uid and count("mfa_fail", 300, "user_id", uid) >= 3:
            raise_alert("Repeated MFA failures", "alert",
                        "The correct password was entered but the second step failed 3 times: the password may be stolen.",
                        uid, ip)
    elif kind == "download":
        record("download")
        if uid and count("download", 120, "user_id", uid) >= 15:
            raise_alert("Mass download", "alert", "15 or more downloads in 2 minutes: possible data exfiltration.", uid, ip)
    elif kind in BLOCKED_EVENTS:
        record("blocked")
        if count("blocked", 300, "ip", ip) >= 4:
            raise_alert("Probing", "alert", "4 or more blocked requests from one address in 5 minutes. "
                        + _respond(ip, "probing"), uid, ip)
    elif kind == "integrity_failure":
        raise_alert("File integrity failure", "alert", "A stored file failed its integrity check: " + event, uid, ip)
    elif kind == "recovery_code_used":
        raise_alert("Recovery code used", "warning", "A one-time recovery code was used instead of the authenticator.", uid, ip)
    elif kind == "login_success" and uid:
        ua = request.headers.get("User-Agent", "")[:200]
        dev = hashlib.sha256(f"{uid}|{mask_ip(ip)}|{ua}".encode()).hexdigest()
        known = d.execute("SELECT COUNT(*) FROM known_devices WHERE user_id=?", (uid,)).fetchone()[0]
        if not d.execute("SELECT 1 FROM known_devices WHERE user_id=? AND device=?", (uid, dev)).fetchone():
            d.execute("INSERT INTO known_devices VALUES(?,?,?)", (uid, dev, now))
            d.commit()
            if known:
                raise_alert("Sign-in from a new device", "warning", f"{ua[:70]} from {mask_ip(ip)}", uid, ip)


def allowlist_networks():
    nets = []
    for part in get_setting("allowlist", "").split():
        try:
            nets.append(ipaddress.ip_network(part, strict=False))
        except ValueError:
            pass
    return nets


@app.before_request
def firewall():
    """Application firewall: allowlist and bans are enforced before anything else runs."""
    ip = client_ip()
    if not is_loopback(ip):                      # the laptop itself is always allowed
        nets = allowlist_networks()
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            abort(403)
        if nets and not any(addr in n for n in nets):
            return page("<div class=card><h2>Access denied</h2><p>This address is not on the allowlist.</p></div>"), 403
        b = db().execute("SELECT until FROM bans WHERE ip=? AND until>?", (ip, time.time())).fetchone()
        if b:
            db().execute("UPDATE bans SET hits=hits+1 WHERE ip=?", (ip,))
            db().commit()
            return page("<div class=card><h2>Temporarily blocked</h2><p>Too many suspicious requests came from "
                        "this address. Try again after {{t}}.</p></div>", t=fmt_ts(b["until"])), 403
    blocked = extra_checks()                     # honeypot pages and web application firewall rules
    if blocked:
        return blocked
    maintenance()


# ------------------------------------------------------------ retention / cleanup
_maint = {"last": 0.0}


def maintenance(force=False):
    """Retention policy, run at most once an hour."""
    now = time.time()
    if not force and now - _maint["last"] < 3600:
        return
    _maint["last"] = now
    d, cut = db(), now - LOG_RETENTION_DAYS * 86400
    d.execute("DELETE FROM sessions WHERE ?-last_seen>? OR ?-created>?", (now, SESSION_IDLE, now, SESSION_ABSOLUTE))
    d.execute("DELETE FROM ids_events WHERE ts<?", (now - 86400,))       # full IP addresses live 24 h at most
    d.execute("DELETE FROM ratelimit WHERE ts<?", (now - 3600,))
    d.execute("DELETE FROM bans WHERE until<?", (now - 7 * 86400,))
    d.execute("DELETE FROM shares WHERE expires<?", (now - 86400,))
    d.execute("DELETE FROM alerts WHERE status='closed' AND ts<?", (cut,))
    with _audit_lock:                                                     # prune old log entries, keep the chain verifiable
        last = d.execute("SELECT id,hash FROM audit WHERE ts<? ORDER BY id DESC LIMIT 1", (cut,)).fetchone()
        if last:
            d.execute("DELETE FROM audit WHERE id<=?", (last["id"],))
            d.execute("INSERT INTO settings(key,value) VALUES('audit_anchor',?) ON CONFLICT(key) DO UPDATE SET "
                      "value=excluded.value", (last["hash"],))
        d.commit()
    for r in d.execute("SELECT DISTINCT user_id, group_id FROM files WHERE deleted_at IS NOT NULL AND deleted_at<?",
                       (now - BIN_RETENTION_DAYS * 86400,)).fetchall():
        purge_group(r["user_id"], r["group_id"])
    for name in os.listdir(TMP):                                          # leftovers from interrupted scans / backups
        p = os.path.join(TMP, name)
        if os.path.isfile(p) and now - os.path.getmtime(p) > 3600:
            wipe(p)


# ---------------------------------------------------------------------- crypto
def aes_encrypt(key, data, aad=b""):
    n = secrets.token_bytes(12)
    return n + AESGCM(key).encrypt(n, data, aad)


def aes_decrypt(key, blob, aad=b""):
    return AESGCM(key).decrypt(blob[:12], blob[12:], aad)


def derive_kek(password, salt):
    """Key-encryption-key from password (Argon2id) mixed with the server pepper."""
    raw = hash_secret_raw(password.encode(), salt, time_cost=3, memory_cost=64 * 1024,
                          parallelism=2, hash_len=32, type=Type.ID)
    return hmac.new(PEPPER, raw, hashlib.sha256).digest()


# The user's master key lives in the session row, encrypted with a key derived from the raw
# session token, which only the browser holds.
def session_key(token):
    return hmac.new(PEPPER, b"session-mk|" + token.encode(), hashlib.sha256).digest()


def sha(s):
    return hashlib.sha256(s.encode()).hexdigest()


def pw_ok(pw_hash, password):
    try:
        return ph.verify(pw_hash, password)
    except Exception:
        return False


def new_signing_key(mk):
    """ECDSA P-256 key pair; the private key is stored encrypted under the user's master key."""
    k = ec.generate_private_key(ec.SECP256R1())
    priv = k.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    pub = k.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return aes_encrypt(mk, priv, b"sign"), pub


def signing_key(user, mk):
    enc = user["sign_key_enc"]
    if not enc:
        enc, pub = new_signing_key(mk)
        db().execute("UPDATE users SET sign_key_enc=?, sign_pub=? WHERE id=?", (enc, pub, user["id"]))
        db().commit()
    return serialization.load_der_private_key(aes_decrypt(mk, enc, b"sign"), None)


def wipe(path):
    """Best-effort overwrite before deleting."""
    try:
        if os.path.exists(path):
            with open(path, "r+b") as h:
                h.write(secrets.token_bytes(os.path.getsize(path)))
            os.remove(path)
    except OSError:
        pass


# ------------------------------------------------------------- password policy
PW_RULE = re.compile(r"^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9]).{12,128}$")
USER_RULE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
COMMON_WORDS = {
    "password", "passw", "qwerty", "welcome", "admin", "administrator", "letmein", "iloveyou", "dragon", "monkey",
    "football", "baseball", "sunshine", "princess", "master", "login", "starwars", "trustno", "superman", "batman",
    "shadow", "secret", "summer", "winter", "spring", "autumn", "india", "cricket", "krishna", "ganesh", "computer",
    "internet", "samsung", "google", "facebook", "whatever", "freedom", "hello", "charlie", "securevault", "vault",
    "changeme", "default", "student", "university", "bangalore", "bengaluru", "test", "guest", "root", "user"}
SEQUENCES = ["0123456789", "abcdefghijklmnopqrstuvwxyz", "qwertyuiop", "asdfghjkl", "zxcvbnm"]
LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})


def pwned_count(password):
    """Have I Been Pwned range API: only the first 5 characters of the SHA-1 hash are sent. Fails open offline."""
    if not HIBP_CHECK:
        return 0
    h = hashlib.sha1(password.encode(), usedforsecurity=False).hexdigest().upper()   # the HIBP range API is defined on SHA-1
    try:
        req = urllib.request.Request("https://api.pwnedpasswords.com/range/" + h[:5],
                                     headers={"User-Agent": "SecureVault-local", "Add-Padding": "true"})
        with urllib.request.urlopen(req, timeout=3) as r:  # nosec B310 - fixed https address
            body = r.read().decode()
    except Exception:
        return 0
    for line in body.splitlines():
        suffix, _, n = line.partition(":")
        if suffix.strip() == h[5:]:
            return int(n.strip() or 0)
    return 0


def password_problem(p, username=""):
    """Returns a message when the password is not acceptable, otherwise None."""
    if not PW_RULE.match(p):
        return "Password needs 12 or more characters with upper case, lower case, a digit and a symbol."
    low = p.lower()
    if username and username.lower() in low:
        return "Password must not contain your username."
    if re.search(r"(.)\1{3,}", p):
        return "Password must not repeat the same character 4 or more times in a row."
    for s in SEQUENCES:
        for i in range(len(s) - 4):
            if s[i:i + 5] in low or s[i:i + 5][::-1] in low:
                return "Password must not contain keyboard or alphabet sequences such as 'qwert' or '12345'."
    for core in (re.sub(r"[^a-z]", "", low), re.sub(r"[^a-z]", "", low.translate(LEET))):
        for w in COMMON_WORDS:
            if w in core and len(w) >= 0.6 * max(len(core), 1):
                return "Password is based on a common word. Use an unrelated phrase instead."
    n = pwned_count(p)
    if n:
        return f"This password appears in known data breaches ({n:,} times). Choose a different one."
    return None


# ------------------------------------------------------------------ rate limit
def rate_limited(key, limit, window):
    now, d = time.time(), db()
    n = d.execute("SELECT COUNT(*) FROM ratelimit WHERE key=? AND ts>?", (key, now - window)).fetchone()[0]
    d.execute("INSERT INTO ratelimit VALUES(?,?)", (key, now))
    d.commit()
    return n >= limit


# -------------------------------------------------------------------- sessions
def create_session(user_id, stage, mk=None):
    token, now = secrets.token_urlsafe(32), time.time()
    mk_enc = aes_encrypt(session_key(token), mk) if mk else None
    db().execute("INSERT INTO sessions(token_hash,user_id,stage,csrf,mk_enc,created,last_seen,ip,ua,reauth_at) "
                 "VALUES(?,?,?,?,?,?,?,?,?,?)",
                 (sha(token), user_id, stage, secrets.token_urlsafe(32), mk_enc, now, now, client_ip(),
                  request.headers.get("User-Agent", "")[:200], now if stage == "full" else 0))
    db().commit()
    return token


def set_cookie(resp, token):
    resp.set_cookie(COOKIE, token, httponly=True, secure=True, samesite="Strict", path="/", max_age=SESSION_ABSOLUTE)
    return resp


def clear_cookie(resp):
    resp.delete_cookie(COOKIE, path="/", secure=True, samesite="Strict")
    return resp


def destroy_session(token):
    if token:
        db().execute("DELETE FROM sessions WHERE token_hash=?", (sha(token),))
        db().commit()


def load_session():
    token = request.cookies.get(COOKIE)
    if not token:
        return None
    s = db().execute("SELECT * FROM sessions WHERE token_hash=?", (sha(token),)).fetchone()
    if not s:
        return None
    now = time.time()
    if now - s["last_seen"] > SESSION_IDLE or now - s["created"] > SESSION_ABSOLUTE:
        destroy_session(token)
        return None
    db().execute("UPDATE sessions SET last_seen=? WHERE token_hash=?", (now, s["token_hash"]))
    db().commit()
    g.token = token
    return s


def login_required(stage="full"):
    def deco(fn):
        @functools.wraps(fn)
        def wrapper(*a, **kw):
            s = load_session()
            if not s or s["stage"] != stage:
                return redirect(url_for("login"))
            g.sess = s
            g.user = db().execute("SELECT * FROM users WHERE id=? AND deleted=0", (s["user_id"],)).fetchone()
            if g.user is None:
                destroy_session(g.token)
                return redirect(url_for("login"))
            if request.method == "POST":
                sent = request.form.get("csrf") or request.headers.get("X-CSRF-Token", "")
                if not hmac.compare_digest(sent, s["csrf"]):
                    audit("csrf_failure", s["user_id"])
                    abort(403)
            return fn(*a, **kw)
        return wrapper
    return deco


def master_key():
    return aes_decrypt(session_key(g.token), g.sess["mk_enc"])


def stale():
    """True when the last identity confirmation is older than REAUTH_WINDOW."""
    return time.time() - (g.sess["reauth_at"] or 0) > REAUTH_WINDOW


def need_fresh(back):
    """Step-up authentication: sensitive actions need a recent password / code confirmation."""
    if not stale():
        return None
    flash("Please confirm it's you, then repeat the action.")
    return redirect(url_for("reauth", next=back))


def safe_next(target):
    return target if target and target.startswith("/") and not target.startswith("//") and "\\" not in target else "/dashboard"


# --------------------------------------------------------------------- MFA helpers
def totp_check(user, secret, code):
    """Returns 'ok', 'replay' or 'bad'. Each code works once: its time-step is remembered and never accepted again."""
    if not re.fullmatch(r"\d{6}", code or ""):
        return "bad"
    t, step = pyotp.TOTP(secret), int(time.time()) // 30
    for c in (step - 1, step, step + 1):
        if hmac.compare_digest(t.at(c * 30), code):
            if c <= (user["last_totp"] or 0):
                return "replay"
            db().execute("UPDATE users SET last_totp=? WHERE id=?", (c, user["id"]))
            db().commit()
            return "ok"
    return "bad"


def recovery_hash(code):
    return "h1$" + hmac.new(PEPPER, b"recovery|" + code.encode(), hashlib.sha256).hexdigest()


def new_recovery_codes(uid):
    codes = [secrets.token_hex(5) for _ in range(10)]
    db().execute("DELETE FROM recovery_codes WHERE user_id=?", (uid,))
    db().executemany("INSERT INTO recovery_codes(user_id,code_hash) VALUES(?,?)", [(uid, recovery_hash(c)) for c in codes])
    db().commit()
    return codes


def use_recovery_code(uid, code):
    if not re.fullmatch(r"[0-9a-f]{10}", code or ""):
        return False
    for rc in db().execute("SELECT * FROM recovery_codes WHERE user_id=? AND used=0", (uid,)).fetchall():
        h = rc["code_hash"]
        if (hmac.compare_digest(h, recovery_hash(code)) if h.startswith("h1$") else pw_ok(h, code)):
            db().execute("UPDATE recovery_codes SET used=1 WHERE id=?", (rc["id"],))
            db().commit()
            return True
    return False


# ------------------------------------------------------------- headers / layout
@app.after_request
def headers(r):
    r.headers["Content-Security-Policy"] = ("default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
                                            "frame-ancestors 'none'; form-action 'self'; base-uri 'none'; object-src 'none'")
    r.headers["X-Frame-Options"] = "DENY"
    r.headers["X-Content-Type-Options"] = "nosniff"
    r.headers["Referrer-Policy"] = "no-referrer"
    r.headers["Strict-Transport-Security"] = "max-age=31536000"
    r.headers["Cache-Control"] = "no-store"
    r.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    return r


LAYOUT = """<!doctype html><html lang=en><head><meta charset=utf-8><title>SecureVault</title>
<meta name=viewport content="width=device-width,initial-scale=1">
<style>
body{font:13px Tahoma,Verdana,sans-serif;background:#008080;color:#000;max-width:820px;margin:24px auto;padding:0 12px}
h1{color:#fff;font-size:20px;text-shadow:1px 1px #000}
a{color:#0000c0}body>a{color:#fff;font-weight:bold}
.card{background:#d4d0c8;border:2px solid;border-color:#fff #404040 #404040 #fff;box-shadow:1px 1px 0 #000;padding:0 14px 14px;margin:14px 0}
.card h2{background:linear-gradient(90deg,#0a246a,#3a6ea5);color:#fff;font-size:13px;margin:0 -14px 12px;padding:4px 8px}
input,select,textarea{font:inherit;padding:4px;background:#fff;color:#000;border:2px solid;border-color:#808080 #fff #fff #808080;border-radius:0}
input,textarea{width:100%;box-sizing:border-box;margin:4px 0 10px}
input[type=checkbox]{width:auto;margin:0 6px 0 0;vertical-align:middle}
button{font:inherit;padding:4px 14px;background:#d4d0c8;color:#000;border:2px solid;border-color:#fff #404040 #404040 #fff;border-radius:0;cursor:pointer}
button:active{border-color:#404040 #fff #fff #404040}button.danger{color:#a00000;font-weight:bold}
button.sm{padding:2px 8px}form.in{display:inline}
.flash{background:#ffffe1;border:1px solid #000;padding:8px;margin:10px 0}
table{width:100%;border-collapse:collapse;background:#fff;border:2px solid;border-color:#808080 #fff #fff #808080;margin:8px 0}
td,th{padding:4px 8px;text-align:left;vertical-align:top}td{border-bottom:1px solid #e0e0e0}
th{background:#d4d0c8;border:1px solid;border-color:#fff #808080 #808080 #fff;font-weight:normal}
.sev{padding:1px 6px;font-size:11px;color:#fff;border:1px solid #000;white-space:nowrap}.sev.info{background:#1f3a8f}
.sev.warning{background:#8a5a00}.sev.alert{background:#a01818}.sev.blocked{background:#5a2a8a}.sev.ok{background:#1d6b2c}
code,pre{background:#fff;border:1px solid #808080;padding:2px 6px;font-family:"Courier New",monospace;word-break:break-all}
nav{display:flex;gap:12px;align-items:center;flex-wrap:wrap;background:#d4d0c8;border:2px solid;border-color:#fff #404040 #404040 #fff;padding:6px 10px}
small,.muted{color:#404040}.grid{display:grid;grid-template-columns:1fr 1fr;gap:0 12px}
.auth{max-width:420px;margin:48px auto}.auth h2{margin-bottom:0}
.banner{background:linear-gradient(90deg,#0a246a,#6f9fd8);color:#fff;font:bold 24px Tahoma,sans-serif;padding:18px 16px;margin:0 -14px 14px;
border-bottom:3px solid #e68b2c}.banner small{display:block;color:#dfe8f5;font:11px Tahoma,sans-serif;margin-top:2px}
.pwrow{display:flex;gap:6px;align-items:flex-start}.pwrow input{flex:1;min-width:0}.pwrow button{margin-top:4px;min-width:52px}
.btns{text-align:right}.btns button{min-width:86px;outline:1px solid #000}
@media print{*{-webkit-print-color-adjust:exact;print-color-adjust:exact}body{background:#fff;max-width:none;margin:0}
nav,body>a,button,form,.flash,.noprint{display:none!important}h1{color:#000;text-shadow:none}
.card{box-shadow:none;border:1px solid #808080}svg,tr,h3{break-inside:avoid}.card h2{break-after:avoid}}
.demobar{background:#ffff80;border:2px solid #000;padding:4px 8px;margin:0 0 10px;font-weight:bold;text-align:center}
</style></head><body>{% if demo_mode %}<div class=demobar>&#9888; DEMO MODE: practice copy (data-demo folder). Your real vault is not touched.</div>{% endif %}{% if 'card auth' not in body %}<h1>&#128272; SecureVault</h1>{% endif %}
{% for m in get_flashed_messages() %}<div class=flash>{{m}}</div>{% endfor %}
{{ body|safe }}<script src="/static/app.js" defer></script>
{% if idle_ms %}<div id=sv-idle data-idle="{{idle_ms}}" data-csrf="{{idle_csrf}}" hidden></div><script src="/static/idle.js" defer></script>{% endif %}
</body></html>"""
BANNER = "<div class=banner>&#128272; SecureVault<small>Encrypted file vault</small></div>"


def page(body, **ctx):
    ctx.setdefault("fmt", fmt_ts)
    ctx.setdefault("banner", BANNER)
    inner = render_template_string(body, **ctx)
    sess = g.get("sess")
    signed_in = bool(sess) and sess["stage"] == "full" and g.get("token")
    return render_template_string(LAYOUT, body=inner, get_flashed_messages=get_flashed_messages,
                                  idle_ms=SESSION_IDLE if signed_in else 0, idle_csrf=sess["csrf"] if signed_in else "")


# ============================================================ sign-in and accounts
PRIVACY_NOTICE = """
<p><b>What SecureVault stores about you</b></p>
<table><tr><th>Data</th><th>Why</th><th>How it is protected / how long it is kept</th></tr>
<tr><td>Username</td><td>To identify your account</td><td>Kept until you delete your account</td></tr>
<tr><td>Password</td><td>To sign you in and unlock your files</td><td>Never stored. Only an Argon2id hash is kept</td></tr>
<tr><td>Authenticator secret, passkeys, recovery codes</td><td>Second sign-in step</td><td>Secret is encrypted; codes are stored as hashes</td></tr>
<tr><td>Your files and their names</td><td>The service itself</td><td>AES-256-GCM encrypted with keys only your password unlocks.
  Administrators cannot read them. Deleted files stay in the recycle bin for {{bin}} days</td></tr>
<tr><td>Email address (optional)</td><td>Sending you sign-in codes, if you turn that on</td>
  <td>Encrypted with your own key; administrators cannot read it. Removed when you remove it or delete your account</td></tr>
<tr><td>Sensitive-data labels on your files (for example "PAN x1")</td><td>Warning you before you share personal data</td>
  <td>Encrypted with your own key, like the file name</td></tr>
<tr><td>Your username on watermarked copies</td><td>Tracing leaked copies</td><td>Only on copies you choose to download watermarked</td></tr>
<tr><td>Activity log (sign-ins, uploads, downloads, security events)</td><td>Security monitoring and breach investigation</td>
  <td>Kept {{log}} days, then deleted automatically. Network addresses are shortened (192.168.1.x)</td></tr>
<tr><td>Full network address and browser name</td><td>Showing your active sessions, blocking attacks</td>
  <td>Only while a session, ban or open security alert exists, and for at most 24 hours in the attack-detection buffer</td></tr></table>
<p><b>What is never done:</b> no advertising, no analytics, no selling or sharing of your data. Two things do leave this
computer: emailed codes travel through the mail service the administrator set up, which sees your address and the code; and when you choose a new password,
the first 5 characters of its SHA-1 hash are sent to the Have I Been Pwned service to check it against known breaches;
the password itself never leaves this computer.</p>
<p><b>Your rights</b> (in line with India's Digital Personal Data Protection Act, 2023): you can see and download everything
held about you (<i>Security &rarr; Export my data</i>), correct it (change your password or re-upload files), and erase it
(<i>Security &rarr; Delete my account</i>). Deleting your account withdraws your consent. For any complaint, contact the
vault administrator, who is the person running this laptop.</p>"""


def privacy_html():
    return render_template_string(PRIVACY_NOTICE, bin=BIN_RETENTION_DAYS, log=LOG_RETENTION_DAYS)


@app.route("/")
def index():
    s = load_session()
    return redirect(url_for("dashboard" if s and s["stage"] == "full" else "login"))


@app.route("/privacy")
def privacy():
    return page("""<a href="/">&larr; Back</a><div class=card><h2>Privacy notice (version {{v}})</h2>{{notice|safe}}</div>""",
                notice=privacy_html(), v=PRIVACY_VERSION)


@app.route("/consent", methods=["GET", "POST"])
@login_required()
def consent():
    if request.method == "POST":
        db().execute("UPDATE users SET consent_at=?, consent_ver=? WHERE id=?", (time.time(), PRIVACY_VERSION, g.user["id"]))
        db().commit()
        audit(f"consent_given:{PRIVACY_VERSION}", g.user["id"])
        return redirect(url_for("dashboard"))
    return page("""<div class=card><h2>Privacy notice (version {{v}})</h2>{{notice|safe}}
      <form method=post><input type=hidden name=csrf value="{{csrf}}"><div class=btns><button>I agree</button></div></form>
      <p class=muted>If you do not agree, you can erase your account from the <a href="/account/delete">delete account</a> page.</p></div>""",
                notice=privacy_html(), v=PRIVACY_VERSION, csrf=g.sess["csrf"])


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        if rate_limited("reg:" + client_ip(), 5, 3600):
            abort(429)
        u, p = request.form.get("username", "").strip(), request.form.get("password", "")
        is_mail = "@" in u
        if is_mail:
            u = u.lower()                                # an email address can be the username
        problem = None
        if (is_mail and (not EMAIL_RULE.match(u) or len(u) > 254)) or (not is_mail and (not USER_RULE.match(u) or u.lower().startswith("deleted-"))):
            problem = "Use a username (3-32 characters: letters, digits and . _ -) or a valid email address."
        elif is_mail and db().execute("SELECT 1 FROM users WHERE email_tag=? AND email_ok=1 AND deleted=0", (email_tag(u),)).fetchone():
            problem = "That email address is already used by another account."
        elif p != request.form.get("confirm"):
            problem = "Passwords do not match."
        elif not request.form.get("consent"):
            problem = "Please accept the privacy notice to create an account."
        else:
            problem = password_problem(p, u)
        if problem:
            flash(problem)
            return redirect(url_for("register"))
        salt, mk = secrets.token_bytes(16), secrets.token_bytes(32)      # mk = the user's master key
        wrapped = aes_encrypt(derive_kek(p, salt), mk, b"mk")
        sk, pub = new_signing_key(mk)
        first = db().execute("SELECT COUNT(*) FROM users WHERE deleted=0").fetchone()[0] == 0
        try:
            db().execute("INSERT INTO users(username,pw_hash,kdf_salt,wrapped_mk,created,role,sign_key_enc,sign_pub,"
                         "consent_at,consent_ver) VALUES(?,?,?,?,?,?,?,?,?,?)",
                         (u, ph.hash(p), salt, wrapped, time.time(), "admin" if first else "user", sk, pub,
                          time.time(), PRIVACY_VERSION))
            db().commit()
        except sqlite3.IntegrityError:
            flash("Username unavailable.")
            return redirect(url_for("register"))
        uid = db().execute("SELECT id FROM users WHERE username=?", (u,)).fetchone()[0]
        if is_mail:                                      # also keep it (encrypted) as the account's email, to confirm later
            db().execute("UPDATE users SET email_enc=? WHERE id=?", (aes_encrypt(mk, u.encode(), b"email"), uid))
            db().commit()
        audit("register", uid)
        return set_cookie(redirect(url_for("mfa_setup")), create_session(uid, "enroll", mk))   # MFA enrolment is mandatory
    return page("""<div class="card auth"><h2>Create a SecureVault Account</h2>{{banner|safe}}<form method=post>
      <label>Username or email<input name=username required autocomplete=username placeholder="e.g. manju or you@example.com" maxlength=254></label>
      <label>Password<input type=password name=password required autocomplete=new-password minlength=12></label>
      <label>Confirm password<input type=password name=confirm required autocomplete=new-password></label>
      <p><label><input type=checkbox name=consent value=1 required>I have read and agree to the
      <a href="/privacy" target=_blank rel=noopener>privacy notice</a></label></p>
      <div class=btns><button>Register</button></div></form><p><a href="/login">Have an account? Log in</a></p></div>""")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        if rate_limited("login:" + client_ip(), 10, 300):
            audit("rate_limited_login")
            abort(429)
        if pow_needed() and not pow_verify(request.form.get("pow_ch", ""), request.form.get("pow_sol", "")):
            audit("pow_fail")
            flash("Several sign-ins failed from this address, so this browser must finish a short check first. Try again.")
            return redirect(url_for("login"))
        u, p = request.form.get("username", ""), request.form.get("password", "")
        user = find_user(u)
        generic = "Invalid username, email or password."
        if not user:
            ph.hash(p)                                   # equalise timing against username enumeration
            audit("login_fail_unknown", extra="u:" + sha(u)[:16])
            flash(generic)
            return redirect(url_for("login"))
        if user["locked_until"] > time.time():
            audit("login_while_locked", user["id"], extra=str(user["id"]))
            flash("Account temporarily locked. Try later.")
            return redirect(url_for("login"))
        if not pw_ok(user["pw_hash"], p):
            failed = user["failed"] + 1
            locked = time.time() + LOCKOUT_SECONDS if failed >= LOCKOUT_THRESHOLD else 0
            db().execute("UPDATE users SET failed=?, locked_until=? WHERE id=?", (0 if locked else failed, locked, user["id"]))
            db().commit()
            audit("login_fail" + ("_locked" if locked else ""), user["id"], extra=str(user["id"]))
            flash(generic)
            return redirect(url_for("login"))
        if outside_hours(user):
            audit("login_outside_hours", user["id"])
            flash("Sign-in is only allowed between {} and {}.".format(*get_setting("login_hours").split("-")))
            return redirect(url_for("login"))
        if ph.check_needs_rehash(user["pw_hash"]):
            db().execute("UPDATE users SET pw_hash=? WHERE id=?", (ph.hash(p), user["id"]))
        db().execute("UPDATE users SET failed=0 WHERE id=?", (user["id"],))
        db().commit()
        mk = aes_decrypt(derive_kek(p, user["kdf_salt"]), user["wrapped_mk"], b"mk")
        destroy_session(request.cookies.get(COOKIE))     # prevent session fixation
        audit("password_ok", user["id"])
        stage, nxt = ("mfa", "mfa_verify") if user["mfa_enabled"] else ("enroll", "mfa_setup")
        return set_cookie(redirect(url_for(nxt)), create_session(user["id"], stage, mk))
    pow_on = pow_needed()
    return page("""<div class="card auth"><h2>Log On to SecureVault</h2>{{banner|safe}}
      {% if idle %}<div class=flash>&#9203; You were signed out after {{mins}} minutes without activity, to keep your vault safe.</div>{% endif %}
      <form method=post{% if pow_on %} data-pow="{{bits}}"{% endif %}>
      {% if pow_on %}<input type=hidden name=pow_ch value="{{ch}}"><input type=hidden name=pow_sol value="">{% endif %}
      <label>Username or email<input name=username required autocomplete=username autofocus></label>
      <label>Password<input type=password name=password required autocomplete=current-password></label>
      <div class=btns><button>OK</button></div></form>
      {% if pow_on %}<p id=pow-msg class=muted>Several sign-ins failed from this address. Your browser will do a short check when you press OK.</p>
      <script src="/static/pow.js" defer></script>{% endif %}
      <p><a href="/forgot">Forgot password?</a> &middot; <a href="/register">Create an account</a> &middot; <a href="/privacy">Privacy notice</a></p></div>""",
                pow_on=pow_on, bits=POW_BITS, ch=pow_challenge() if pow_on else "",
                idle=request.args.get("reason") == "idle", mins=SESSION_IDLE // 60)


def finish_login(user, mk, method):
    """Second step passed: rotate the session token and open a full session."""
    destroy_session(g.token)
    token = create_session(user["id"], "full", mk)
    audit(f"login_success:{method}", user["id"])
    enforce_session_limit(user["id"], sha(token))
    return token


@app.route("/mfa/setup", methods=["GET", "POST"])
@login_required("enroll")
def mfa_setup():
    mk, u = master_key(), g.user
    if u["totp_secret_enc"] is None or (request.method == "GET" and not u["mfa_enabled"]):
        secret = pyotp.random_base32()
        db().execute("UPDATE users SET totp_secret_enc=? WHERE id=?", (aes_encrypt(mk, secret.encode(), b"totp"), u["id"]))
        db().commit()
    else:
        secret = aes_decrypt(mk, u["totp_secret_enc"], b"totp").decode()
    if request.method == "POST":
        if rate_limited(f"mfa:{u['id']}", 5, 300):
            abort(429)
        act = request.form.get("action", "totp")
        if act == "email_send":                                   # second step by email instead of an app
            if not mail_cfg():
                abort(404)
            addr = request.form.get("email", "").strip().lower() or (user_email(u, mk) or "")
            if not EMAIL_RULE.match(addr) or len(addr) > 254:
                flash("Enter a valid email address.")
            elif db().execute("SELECT 1 FROM users WHERE email_tag=? AND email_ok=1 AND id!=? AND deleted=0",
                              (email_tag(addr), u["id"])).fetchone():
                flash("That email address is already used by another account.")
            elif rate_limited(f"mailsend:{u['id']}", 3, 600):
                flash("Too many codes requested. Wait a few minutes.")
            else:
                db().execute("UPDATE users SET email_enc=? WHERE id=?", (aes_encrypt(mk, addr.encode(), b"email"), u["id"]))
                db().commit()
                err = send_email_code(addr, "enrol")
                flash(err or f"A 6-digit code was sent to {addr}. Enter it below. It expires in {EMAIL_CODE_MINUTES} minutes.")
            return redirect(url_for("mfa_setup", via="email"))
        ok_email = act == "email_verify" and u["email_enc"] and check_email_code(request.form.get("code", "").strip(), "enrol")
        if act == "email_verify" and not ok_email:
            flash("That code is wrong or has expired.")
            return redirect(url_for("mfa_setup", via="email"))
        if ok_email or (act == "totp" and totp_check(u, secret, request.form.get("code", "").strip()) == "ok"):
            if ok_email:                                          # email is the second step: no authenticator secret kept
                addr = user_email(u, mk)
                db().execute("UPDATE users SET email_ok=1, email_tag=?, totp_secret_enc=NULL WHERE id=?", (email_tag(addr), u["id"]))
            codes = new_recovery_codes(u["id"])
            rkey = new_recovery_key(u["id"], mk) if not u["rk_wrapped_mk"] else None
            db().execute("UPDATE users SET mfa_enabled=1 WHERE id=?", (u["id"],))
            db().commit()
            audit("mfa_enabled:" + ("email" if ok_email else "totp"), u["id"])
            token = finish_login(u, mk, "enrolment")
            resp = make_response(page("""<div class="card auth"><h2>MFA Enabled</h2>{{banner|safe}}
              {% if rkey %}""" + RK_BOX + """{% endif %}
              <p>And these one-time recovery codes, for when your phone is not at hand. They will <b>not</b> be shown again.</p>
              <pre>{{ codes|join('\n') }}</pre><div class=btns><a href="/dashboard">Go to vault &rarr;</a></div></div>""", codes=codes, rkey=rkey))
            return set_cookie(resp, token)
        flash("Invalid code, try again.")
    uri = pyotp.TOTP(secret).provisioning_uri(name=u["username"], issuer_name="SecureVault")
    buf = io.BytesIO()
    qrcode.make(uri, image_factory=qrcode.image.svg.SvgPathImage).save(buf)
    qr = "data:image/svg+xml;base64," + base64.b64encode(buf.getvalue()).decode()
    if request.args.get("via") == "email":
        cur = user_email(u, mk) or ""
        if (cur and mail_cfg() and not g.sess["email_code"] and EMAIL_RULE.match(cur)
                and not rate_limited(f"mailsend:{u['id']}", 3, 600)):     # address known: send the code straight away
            err = send_email_code(cur, "enrol")
            flash(err or f"A 6-digit code was sent to {cur}. Enter it below. It expires in {EMAIL_CODE_MINUTES} minutes.")
            return redirect(url_for("mfa_setup", via="email"))
        return page("""<div class="card auth"><h2>Set Up Two-Factor Authentication</h2>{{banner|safe}}
          {% if not mail_on %}<p><b>Email codes are not available yet.</b> The administrator has to set up email sending first
          (Admin console &rarr; Email for one-time codes). Until then, use the authenticator app.</p>
          {% else %}<p>Each time you sign in, a 6-digit code is emailed to you automatically. Type it below.</p>
          <form method=post><input type=hidden name=csrf value="{{csrf}}"><input type=hidden name=action value=email_verify>
          <label>6-digit code from the email<input name=code inputmode=numeric autocomplete=one-time-code maxlength=6 required autofocus></label>
          <div class=btns><button>Verify &amp; enable</button></div></form>
          <form method=post><input type=hidden name=csrf value="{{csrf}}"><input type=hidden name=action value=email_send>
          <label>{{ 'Sent to' if cur else 'Your email address' }}<input type=email name=email value="{{cur}}" required autocomplete=email maxlength=254></label>
          <button class=sm>{{ 'Send again / change address' if cur else 'Send code' }}</button></form>
          <p class=muted>An emailed code is only as safe as your mailbox. An authenticator app is stronger.</p>{% endif %}
          <p><a href="/mfa/setup">&larr; Use an authenticator app instead</a></p></div>""", csrf=g.sess["csrf"], cur=cur, mail_on=bool(mail_cfg()))
    return page("""<div class="card auth"><h2>Set Up Two-Factor Authentication</h2>{{banner|safe}}
      <p><b>Option 1: authenticator app.</b> Scan with Google Authenticator, Authy, Microsoft Authenticator, etc.</p>
      <img src="{{qr}}" width=220 alt="QR code" style="background:#fff;padding:8px;border:2px solid;border-color:#808080 #fff #fff #808080">
      <p>Or enter the key manually: <code>{{secret}}</code></p>
      <form method=post><input type=hidden name=csrf value="{{csrf}}">
      <label>6-digit code<input name=code inputmode=numeric autocomplete=one-time-code required></label>
      <div class=btns><button>Verify &amp; enable</button></div></form>
      <hr><p><b>Option 2: code by email.</b> Get the 6-digit code in your inbox each time you sign in.</p>
      <div class=btns><a href="/mfa/setup?via=email"><button type=button>Use email instead</button></a></div></div>""", qr=qr, secret=secret, csrf=g.sess["csrf"])


@app.route("/mfa", methods=["GET", "POST"])
@login_required("mfa")
def mfa_verify():
    u = g.user
    if request.method == "POST":
        if rate_limited(f"mfa:{u['id']}", 5, 300):
            audit("mfa_rate_limited", u["id"])
            abort(429)
        mk = master_key()
        code = request.form.get("code", "").strip().lower()
        result = totp_check(u, aes_decrypt(mk, u["totp_secret_enc"], b"totp").decode(), code) if u["totp_secret_enc"] else "bad"
        method = "totp"
        if result == "replay":
            audit("totp_replay", u["id"])
            flash("That code was already used. Wait for the next code from your app.")
            return redirect(url_for("mfa_verify"))
        if result != "ok" and u["email_ok"] and check_email_code(code, "login"):
            result, method = "ok", "email"
        if result != "ok" and use_recovery_code(u["id"], code):
            audit("recovery_code_used", u["id"])
            result, method = "ok", "recovery"
        if result == "ok":
            return set_cookie(redirect(url_for("dashboard")), finish_login(u, mk, method))
        audit("mfa_fail", u["id"])
        flash("Invalid code.")
    has_pk = PASSKEYS and db().execute("SELECT 1 FROM passkeys WHERE user_id=?", (u["id"],)).fetchone()
    mail_to = mask_email(user_email(u, master_key())) if u["email_ok"] and mail_cfg() else None
    email_only = not u["totp_secret_enc"]
    if email_only and mail_to and not g.sess["email_code"] and not rate_limited(f"mailsend:{u['id']}", 3, 600):
        err = send_email_code(user_email(u, master_key()), "login")          # email is this account's second step: send it now
        audit("email_code_sent" if not err else "email_code_send_failed", u["id"])
        flash(err or f"A sign-in code was sent to {mail_to}.")
    return page("""<div class="card auth"><h2>Two-Factor Verification</h2>{{banner|safe}}<form method=post>
      <input type=hidden name=csrf value="{{csrf}}">
      <label>{{ 'Code from your email, or a recovery code' if email_only else 'Authenticator code, emailed code or recovery code' }}<input name=code autocomplete=one-time-code required autofocus></label>
      <div class=btns><button>Verify</button></div></form>
      {% if email_only and not mail_to %}<p class=muted>Email sending is not set up, so no code can be sent. Use a recovery code.</p>{% endif %}
      {% if has_pk %}<hr><p>Or use a passkey (fingerprint, face, PIN or security key):</p>
      {% if local %}<div class=btns><button type=button id=pk-login data-csrf="{{csrf}}">Use a passkey</button></div>
      <p id=pk-msg class=muted></p><script src="/static/passkey.js" defer></script>
      {% else %}<p class=muted>Passkeys work when the vault is opened as <a href="https://localhost:{{port}}/">https://localhost:{{port}}</a>.</p>{% endif %}
      {% endif %}
      {% if mail_to %}<hr><form method=post action="/mfa/email"><input type=hidden name=csrf value="{{csrf}}">
      <p>{{ "Didn't get it? Send a new code to " ~ mail_to if email_only else "Or get a code by email at " ~ mail_to ~ ":" }}</p>
      <div class=btns><button>{{ 'Send again' if email_only else 'Email me a code' }}</button></div></form>{% endif %}
      </div>""", csrf=g.sess["csrf"], has_pk=has_pk, local=bool(pk_origin()), port=PORT, mail_to=mail_to, email_only=email_only)


# -------------------------------------------------------------- email one-time codes
# An optional extra second step: a 6-digit code sent to the user's own email address.
# The address is stored encrypted under the user's master key, so administrators cannot read it.
EMAIL_RULE = re.compile(r"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,180}\.[A-Za-z]{2,24}$")


def _mail_key():
    return hmac.new(PEPPER, b"mail-settings", hashlib.sha256).digest()


def mail_cfg():
    host = get_setting("mail_host")
    if not host:
        return None
    try:
        pw = aes_decrypt(_mail_key(), base64.b64decode(get_setting("mail_pass")), b"mail").decode()
        return {"host": host, "port": int(get_setting("mail_port", "587")), "user": get_setting("mail_user"),
                "password": pw, "sender": get_setting("mail_from") or get_setting("mail_user")}
    except Exception:
        return None


def send_mail(to, subject, body):
    """Returns None on success, otherwise a short reason. Always uses TLS and checks the mail server's certificate."""
    cfg = mail_cfg()
    if not cfg:
        return "Email sending is not set up."
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = cfg["sender"], to, subject
    msg.set_content(body)
    ctx = ssl.create_default_context()
    try:
        if cfg["port"] == 465:
            with smtplib.SMTP_SSL(cfg["host"], cfg["port"], timeout=15, context=ctx) as s:
                s.login(cfg["user"], cfg["password"])
                s.send_message(msg)
        else:
            with smtplib.SMTP(cfg["host"], cfg["port"], timeout=15) as s:
                s.starttls(context=ctx)
                s.login(cfg["user"], cfg["password"])
                s.send_message(msg)
        return None
    except smtplib.SMTPAuthenticationError:
        return "The mail server refused the username or password."
    except Exception as e:
        return f"Could not send ({type(e).__name__})."


def mask_email(addr):
    name, _, domain = addr.partition("@")
    return name[:1] + "***@" + domain


def email_tag(addr):
    """Keyed fingerprint of an email address. Lets the vault find an account by email without storing the address in clear."""
    return hmac.new(PEPPER, b"email-tag|" + addr.strip().lower().encode(), hashlib.sha256).hexdigest()


def find_user(ident):
    """Look an account up by username, or by its confirmed email address."""
    ident = (ident or "").strip()
    if "@" in ident:
        return (db().execute("SELECT * FROM users WHERE email_tag=? AND email_ok=1 AND deleted=0", (email_tag(ident),)).fetchone()
                or db().execute("SELECT * FROM users WHERE username=? AND deleted=0", (ident.lower(),)).fetchone())
    return db().execute("SELECT * FROM users WHERE username=? AND deleted=0", (ident,)).fetchone()


def user_email(user, mk):
    return aes_decrypt(mk, user["email_enc"], b"email").decode() if user["email_enc"] else None


def _email_code_hash(code, purpose):
    return hmac.new(PEPPER, f"email-code|{g.sess['token_hash']}|{purpose}|{code}".encode(), hashlib.sha256).hexdigest()


def send_email_code(to, purpose):
    """Create a one-time code bound to this session and purpose, store only its hash, and email it."""
    code = f"{secrets.randbelow(10 ** 6):06d}"
    db().execute("UPDATE sessions SET email_code=?, email_exp=?, email_tries=0 WHERE token_hash=?",
                 (_email_code_hash(code, purpose), time.time() + EMAIL_CODE_MINUTES * 60, g.sess["token_hash"]))
    db().commit()
    what = "sign-in" if purpose == "login" else "confirmation"
    return send_mail(to, f"SecureVault {what} code",
                     f"Your SecureVault {what} code is {code}\n\nIt expires in {EMAIL_CODE_MINUTES} minutes and works once.\n\n"
                     "If you did not ask for this code, someone may know your password. Sign in and change it.\n")


def check_email_code(code, purpose):
    s = g.sess
    if not s["email_code"] or not re.fullmatch(r"\d{6}", code or "") or time.time() > (s["email_exp"] or 0) or (s["email_tries"] or 0) >= 5:
        return False
    if hmac.compare_digest(s["email_code"], _email_code_hash(code, purpose)):
        db().execute("UPDATE sessions SET email_code=NULL WHERE token_hash=?", (s["token_hash"],))
        db().commit()
        return True
    db().execute("UPDATE sessions SET email_tries=email_tries+1 WHERE token_hash=?", (s["token_hash"],))
    db().commit()
    return False


@app.route("/mfa/email", methods=["POST"])
@login_required("mfa")
def mfa_email():
    u = g.user
    if not u["email_ok"] or not mail_cfg():
        abort(404)
    if rate_limited(f"mailsend:{u['id']}", 3, 600):
        flash("Too many codes requested. Wait a few minutes.")
        return redirect(url_for("mfa_verify"))
    addr = user_email(u, master_key())
    err = send_email_code(addr, "login")
    audit("email_code_sent" if not err else "email_code_send_failed", u["id"])
    flash(err or f"A code was sent to {mask_email(addr)}. Enter it below. It expires in {EMAIL_CODE_MINUTES} minutes.")
    return redirect(url_for("mfa_verify"))


# ------------------------------------------------------- recovery key + forgot password
# Files are encrypted with a master key that only the password unwraps, so a normal "email me a reset
# link" would lose every file. Instead each user keeps a recovery key: a second, random secret that also
# unwraps the master key. Forgot password = recovery key + a second factor, then a new password.
RK_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"          # no 0/O or 1/I to misread


def rk_norm(key):
    return re.sub(r"[^A-Z0-9]", "", (key or "").upper())


def new_recovery_key(uid, mk):
    """Create a recovery key (30 characters, about 150 bits), wrap the master key with it, return it once."""
    raw = "".join(secrets.choice(RK_ALPHABET) for _ in range(30))
    salt = secrets.token_bytes(16)
    db().execute("UPDATE users SET rk_wrapped_mk=?, rk_salt=?, rk_created=? WHERE id=?",
                 (aes_encrypt(derive_kek(raw, salt), mk, b"rk-mk"), salt, time.time(), uid))
    db().commit()
    return "-".join(raw[i:i + 5] for i in range(0, 30, 5))


def rk_unwrap(user, key):
    if not user["rk_wrapped_mk"] or len(rk_norm(key)) != 30:
        return None
    try:
        return aes_decrypt(derive_kek(rk_norm(key), user["rk_salt"]), user["rk_wrapped_mk"], b"rk-mk")
    except InvalidTag:
        return None


RK_BOX = """<div class=flash style="background:#fff;border:2px solid #000"><b>Your recovery key</b>
  <pre style="font-size:18px;text-align:center;margin:6px 0">{{rkey}}</pre>
  This is the only way to get your files back if you forget your password. Write it down or print it and keep it
  away from this laptop. It is shown only once.</div>"""


@app.route("/forgot", methods=["GET", "POST"])
def forgot():
    if request.method == "POST":
        if rate_limited("forgot:" + client_ip(), 5, 900):
            audit("rate_limited_login")
            abort(429)
        u_name, key = request.form.get("username", ""), request.form.get("rkey", "")
        user = find_user(u_name)
        generic = "The username, email or recovery key is not correct."
        if not user:
            derive_kek("x" * 30, b"\0" * 16)              # same work either way, so usernames cannot be probed
            audit("recovery_fail", extra="u:" + sha(u_name)[:16])
            flash(generic)
            return redirect(url_for("forgot"))
        if user["locked_until"] > time.time() + 86400:      # locked by an administrator: recovery does not bypass that
            audit("login_while_locked", user["id"], extra=str(user["id"]))
            flash("This account is locked. Ask the administrator.")
            return redirect(url_for("forgot"))
        mk = rk_unwrap(user, key)
        if mk is None:
            audit("recovery_fail", user["id"], extra=str(user["id"]))
            flash(generic)
            return redirect(url_for("forgot"))
        destroy_session(request.cookies.get(COOKIE))
        audit("recovery_key_ok", user["id"])
        token = create_session(user["id"], "recover", mk)
        if "@" in u_name and mail_cfg():                 # signed in by email: send the code there straight away
            g.sess = db().execute("SELECT * FROM sessions WHERE token_hash=?", (sha(token),)).fetchone()
            if not rate_limited(f"mailsend:{user['id']}", 3, 600):
                err = send_email_code(user_email(user, mk), "recover")
                flash(err or f"A code was sent to {mask_email(user_email(user, mk))}. Enter it below.")
        return set_cookie(redirect(url_for("forgot_verify")), token)
    return page("""<div class="card auth"><h2>Forgot Password</h2>{{banner|safe}}
      <p>Enter your username or email and the <b>recovery key</b> you saved when you created your account
      (6 groups of 5 letters and digits). If you enter your email, a code is sent there for the next step;
      otherwise use your authenticator app or a recovery code.</p>
      <form method=post><label>Username or email<input name=username required autocomplete=username autofocus></label>
      <label>Recovery key<input name=rkey required autocomplete=off spellcheck=false placeholder="XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX"></label>
      <div class=btns><button>Next</button></div></form>
      <p class=muted>No recovery key? Then the password cannot be reset: your files are encrypted with it, and nobody,
      not even the administrator, can open them without it.</p><p><a href="/login">Back to log on</a></p></div>""")


@app.route("/forgot/email", methods=["POST"])
@login_required("recover")
def forgot_email():
    u = g.user
    if not u["email_ok"] or not mail_cfg():
        abort(404)
    if rate_limited(f"mailsend:{u['id']}", 3, 600):
        flash("Too many codes requested. Wait a few minutes.")
        return redirect(url_for("forgot_verify"))
    addr = user_email(u, master_key())
    err = send_email_code(addr, "recover")
    flash(err or f"A code was sent to {mask_email(addr)}.")
    return redirect(url_for("forgot_verify"))


@app.route("/forgot/verify", methods=["GET", "POST"])
@login_required("recover")
def forgot_verify():
    u, mk = g.user, master_key()
    if request.method == "POST":
        if rate_limited(f"mfa:{u['id']}", 5, 300):
            audit("mfa_rate_limited", u["id"])
            abort(429)
        new = request.form.get("new", "")
        problem = "New passwords do not match." if new != request.form.get("confirm") else password_problem(new, u["username"])
        if problem:                                   # checked first, so a rejected password does not use up a code
            flash(problem)
            return redirect(url_for("forgot_verify"))
        code = request.form.get("code", "").strip().lower()
        ok = totp_check(u, aes_decrypt(mk, u["totp_secret_enc"], b"totp").decode(), code) == "ok" if u["totp_secret_enc"] else False
        if not ok and u["email_ok"]:
            ok = check_email_code(code, "recover")
        if not ok and use_recovery_code(u["id"], code):
            audit("recovery_code_used", u["id"])
            ok = True
        if not ok:
            audit("mfa_fail", u["id"])
            flash("That code is not correct.")
            return redirect(url_for("forgot_verify"))
        salt = secrets.token_bytes(16)
        db().execute("UPDATE users SET pw_hash=?, kdf_salt=?, wrapped_mk=?, failed=0, locked_until=0 WHERE id=?",
                     (ph.hash(new), salt, aes_encrypt(derive_kek(new, salt), mk, b"mk"), u["id"]))
        db().execute("DELETE FROM sessions WHERE user_id=?", (u["id"],))       # sign out everywhere, this one included
        db().commit()
        rkey = new_recovery_key(u["id"], mk)                                    # the used key is retired
        audit("password_reset:recovery_key", u["id"])
        raise_alert("Password reset with recovery key", "warning",
                    "The password was reset using the recovery key. If this was not you, the recovery key is known to someone else.",
                    u["id"], client_ip())
        if u["email_ok"] and mail_cfg():
            send_mail(user_email(u, mk), "SecureVault password was reset",
                      f"The password for {u['username']} was reset with the recovery key at {fmt_ts(time.time())}.\n"
                      "If this was not you, sign in and create a new recovery key, then tell the administrator.\n")
        return clear_cookie(make_response(page("""<div class="card auth"><h2>Password Reset</h2>{{banner|safe}}
          <p>Your password was changed and every session was signed out. Your files are untouched.</p>
          <p>Your old recovery key no longer works. Here is the new one:</p>""" + RK_BOX + """
          <div class=btns><a href="/login"><button type=button>Log on</button></a></div></div>""", rkey=rkey)))
    mail_to = mask_email(user_email(u, mk)) if u["email_ok"] and mail_cfg() else None
    return page("""<div class="card auth"><h2>Choose a New Password</h2>{{banner|safe}}
      <p>Recovery key accepted for <b>{{name}}</b>. Prove it's you with a second factor, then choose a new password.</p>
      <form method=post><input type=hidden name=csrf value="{{csrf}}">
      <input type=text name=username value="{{name}}" autocomplete=username hidden>
      <label>Authenticator code, emailed code or recovery code<input name=code autocomplete=one-time-code required autofocus></label>
      <label>New password<input type=password name=new required minlength=12 autocomplete=new-password></label>
      <label>Confirm new password<input type=password name=confirm required autocomplete=new-password></label>
      <div class=btns><button>Reset password</button></div></form>
      {% if mail_to %}<form method=post action="/forgot/email"><input type=hidden name=csrf value="{{csrf}}">
      <p>No phone? <button class=sm>Email a code to {{mail_to}}</button></p></form>{% endif %}
      <p><a href="/login">Cancel</a></p></div>""", name=u["username"], csrf=g.sess["csrf"], mail_to=mail_to)


# ------------------------------------------------------------ passkeys (WebAuthn)
# A passkey replaces the 6-digit code as the second step. It is bound to the site address, so a
# phishing page on another address cannot use it. The password is still needed to unlock the file keys.
RP_ID = "localhost"


def pk_origin():
    return f"https://localhost:{PORT}" if request.host.split(":")[0] == RP_ID else None


def _pk_unavailable():
    if not PASSKEYS:
        return jsonify(error="Passkey support is not installed (pip install webauthn)."), 400
    if not pk_origin():
        return jsonify(error=f"Open the vault as https://localhost:{PORT} to use passkeys."), 400
    return None


def _set_challenge(challenge):
    db().execute("UPDATE sessions SET challenge=? WHERE token_hash=?", (bytes_to_base64url(challenge), g.sess["token_hash"]))
    db().commit()


def _take_challenge():
    ch = g.sess["challenge"]
    db().execute("UPDATE sessions SET challenge=NULL WHERE token_hash=?", (g.sess["token_hash"],))
    db().commit()
    return base64url_to_bytes(ch) if ch else None


@app.route("/passkey/register/options", methods=["POST"])
@login_required()
def pk_register_options():
    bad = _pk_unavailable()
    if bad:
        return bad
    if stale():
        return jsonify(error="reauth", next=url_for("reauth", next="/security")), 401
    rows = db().execute("SELECT cred_id FROM passkeys WHERE user_id=?", (g.user["id"],)).fetchall()
    opts = webauthn.generate_registration_options(
        rp_id=RP_ID, rp_name="SecureVault", user_id=f"securevault-{g.user['id']}".encode(), user_name=g.user["username"],
        exclude_credentials=[PublicKeyCredentialDescriptor(id=r["cred_id"]) for r in rows],
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.DISCOURAGED, user_verification=UserVerificationRequirement.PREFERRED))
    _set_challenge(opts.challenge)
    return Response(webauthn.options_to_json(opts), mimetype="application/json")


@app.route("/passkey/register/verify", methods=["POST"])
@login_required()
def pk_register_verify():
    bad = _pk_unavailable()
    if bad:
        return bad
    data, challenge = request.get_json(silent=True) or {}, _take_challenge()
    try:
        v = webauthn.verify_registration_response(credential=data.get("credential") or {}, expected_challenge=challenge or b"",
                                                  expected_rp_id=RP_ID, expected_origin=pk_origin())
        name = re.sub(r"[^\w .()-]", "", str(data.get("name") or ""))[:40] or "Passkey"
        db().execute("INSERT INTO passkeys(user_id,cred_id,public_key,sign_count,name,created) VALUES(?,?,?,?,?,?)",
                     (g.user["id"], v.credential_id, v.credential_public_key, v.sign_count, name, time.time()))
        db().commit()
    except Exception:
        audit("passkey_fail:register", g.user["id"])
        return jsonify(error="The passkey could not be verified."), 400
    audit("passkey_added", g.user["id"])
    flash("Passkey added. You can use it instead of the 6-digit code next time.")
    return jsonify(ok=True)


@app.route("/passkey/login/options", methods=["POST"])
@login_required("mfa")
def pk_login_options():
    bad = _pk_unavailable()
    if bad:
        return bad
    rows = db().execute("SELECT cred_id FROM passkeys WHERE user_id=?", (g.user["id"],)).fetchall()
    opts = webauthn.generate_authentication_options(
        rp_id=RP_ID, allow_credentials=[PublicKeyCredentialDescriptor(id=r["cred_id"]) for r in rows],
        user_verification=UserVerificationRequirement.PREFERRED)
    _set_challenge(opts.challenge)
    return Response(webauthn.options_to_json(opts), mimetype="application/json")


@app.route("/passkey/login/verify", methods=["POST"])
@login_required("mfa")
def pk_login_verify():
    bad = _pk_unavailable()
    if bad:
        return bad
    u = g.user
    if rate_limited(f"mfa:{u['id']}", 5, 300):
        audit("mfa_rate_limited", u["id"])
        return jsonify(error="Too many attempts. Wait a few minutes."), 429
    cred, challenge = (request.get_json(silent=True) or {}).get("credential") or {}, _take_challenge()
    try:
        pk = db().execute("SELECT * FROM passkeys WHERE user_id=? AND cred_id=?",
                          (u["id"], base64url_to_bytes(str(cred.get("rawId", ""))))).fetchone()
        v = webauthn.verify_authentication_response(
            credential=cred, expected_challenge=challenge or b"", expected_rp_id=RP_ID, expected_origin=pk_origin(),
            credential_public_key=pk["public_key"], credential_current_sign_count=pk["sign_count"])
    except Exception:
        audit("mfa_fail", u["id"])
        return jsonify(error="The passkey could not be verified."), 400
    db().execute("UPDATE passkeys SET sign_count=? WHERE id=?", (v.new_sign_count, pk["id"]))
    db().commit()
    return set_cookie(jsonify(ok=True, next=url_for("dashboard")), finish_login(u, master_key(), "passkey"))


# ----------------------------------------------- step-up authentication (re-confirm)
@app.route("/reauth", methods=["GET", "POST"])
@login_required()
def reauth():
    nxt, u = safe_next(request.values.get("next")), g.user
    if request.method == "POST":
        if rate_limited(f"reauth:{u['id']}", 5, 300):
            abort(429)
        secret = request.form.get("secret", "").strip()
        if re.fullmatch(r"\d{6}", secret):
            ok = u["totp_secret_enc"] is not None and totp_check(u, aes_decrypt(master_key(), u["totp_secret_enc"], b"totp").decode(), secret) == "ok"
        else:
            ok = pw_ok(u["pw_hash"], secret)
        if ok:
            db().execute("UPDATE sessions SET reauth_at=? WHERE token_hash=?", (time.time(), g.sess["token_hash"]))
            db().commit()
            audit("reauth_ok", u["id"])
            return redirect(nxt)
        audit("reauth_fail", u["id"])
        flash("That was not correct.")
    return page("""<div class="card auth"><h2>Confirm It's You</h2>{{banner|safe}}
      <p>This action is sensitive. Enter your password or a fresh 6-digit authenticator code to continue.</p>
      <form method=post><input type=hidden name=csrf value="{{csrf}}"><input type=hidden name=next value="{{nxt}}">
      <input type=text name=username value="{{uname}}" autocomplete=username hidden>
      <label>Password or 6-digit code<input type=password name=secret required autofocus autocomplete=current-password></label>
      <div class=btns><button>Confirm</button></div></form><p><a href="{{nxt}}">Cancel</a></p></div>""",
                csrf=g.sess["csrf"], nxt=nxt, uname=u["username"])


@app.route("/logout", methods=["POST"])
@login_required()
def logout():
    audit("logout", g.user["id"])
    destroy_session(g.token)
    return clear_cookie(redirect(url_for("login")))


# ========================================================================== files
def safe_name(n):
    n = os.path.basename((n or "file").replace("\\", "/")).replace("\x00", "")
    n = re.sub(r"[^\w.\- ()]", "_", n)[:200]
    return n or "file"


def name_tag(mk, name):
    """Keyed fingerprint of a file name: lets the vault find 'the same file' without storing the name in clear."""
    return hmac.new(mk, b"name-tag|" + name.lower().encode(), hashlib.sha256).hexdigest()


def fname(f, mk):
    if f["name_enc"]:
        return aes_decrypt(mk, f["name_enc"], b"name|" + f["id"].encode()).decode()
    return f["name"]


def migrate_names(uid, mk):
    """Files stored before file-name encryption existed: encrypt their names now and blank the clear copy."""
    rows = db().execute("SELECT id,name FROM files WHERE user_id=? AND name_enc IS NULL", (uid,)).fetchall()
    for r in rows:
        db().execute("UPDATE files SET name_enc=?, name_tag=?, name='' WHERE id=?",
                     (aes_encrypt(mk, r["name"].encode(), b"name|" + r["id"].encode()), name_tag(mk, r["name"]), r["id"]))
    if rows:
        db().commit()


def purge_file(fid):
    for nm in os.listdir(BLOBS):                  # the blob, plus any re-keyed copy (fid-rXXXXXXXX)
        if nm == fid or nm.startswith(fid + "-r"):
            wipe(os.path.join(BLOBS, nm))
    db().execute("DELETE FROM shares WHERE file_id=?", (fid,))
    db().execute("DELETE FROM files WHERE id=?", (fid,))
    db().commit()


def purge_group(uid, gid):
    for r in db().execute("SELECT id FROM files WHERE user_id=? AND group_id=?", (uid, gid)).fetchall():
        purge_file(r["id"])


def store_file(user, mk, name, data, decoy=False, cipher=None):
    """Encrypt and store one file. Uploading a name that already exists creates a new version."""
    d, uid = db(), user["id"]
    fid, fkey, tag = uuid.uuid4().hex, secrets.token_bytes(32), name_tag(mk, name)
    gid, ver = fid, 1
    if not decoy:
        r = d.execute("SELECT group_id, MAX(version) v FROM files WHERE user_id=? AND name_tag=? AND deleted_at IS NULL "
                      "AND is_decoy=0 GROUP BY group_id ORDER BY MAX(created) DESC LIMIT 1", (uid, tag)).fetchone()
        if r:
            gid, ver = r["group_id"], r["v"] + 1
    with open(os.path.join(BLOBS, fid), "wb") as out:
        out.write(blob_encrypt(cipher or DEFAULT_CIPHER, fkey, data, fid.encode()))
    digest = hashlib.sha256(data).hexdigest()
    sig = signing_key(user, mk).sign(f"{fid}|{digest}".encode(), ec.ECDSA(hashes.SHA256()))
    d.execute("INSERT INTO files(id,user_id,name,size,wrapped_key,sha256,created,signature,name_enc,name_tag,group_id,"
              "version,is_decoy,cipher) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
              (fid, uid, "", len(data), aes_encrypt(mk, fkey, fid.encode()), digest, time.time(), sig,
               aes_encrypt(mk, name.encode(), b"name|" + fid.encode()), tag, gid, ver, 1 if decoy else 0, cipher or DEFAULT_CIPHER))
    d.commit()
    for old in d.execute("SELECT id FROM files WHERE user_id=? AND group_id=? ORDER BY version DESC LIMIT -1 OFFSET ?",
                         (uid, gid, MAX_VERSIONS)).fetchall():
        purge_file(old["id"])
    return fid, ver


def read_file(f, mk):
    """Decrypt a stored file and check it against its recorded SHA-256."""
    fkey = aes_decrypt(mk, f["wrapped_key"], f["id"].encode())
    with open(blob_path(f), "rb") as h:
        data = blob_decrypt(f["cipher"], fkey, h.read(), f["id"].encode())   # authentication tag -> tamper detection
    if hashlib.sha256(data).hexdigest() != f["sha256"]:
        raise InvalidTag()
    return data


def owned_file(fid, deleted=False):
    if not re.fullmatch(r"[0-9a-f]{32}", fid):
        abort(404)
    f = db().execute("SELECT * FROM files WHERE id=? AND user_id=?", (fid, g.user["id"])).fetchone()
    if not f or (f["deleted_at"] is not None) != deleted:
        audit(f"access_denied:file:{fid}", g.user["id"])
        abort(404)
    return f


# ---------------------------------------------------------------- upload inspection
BLOCKED_EXT = {"exe", "dll", "scr", "com", "msi", "lnk", "hta", "pif", "cpl", "jar", "vbs", "vbe", "jse", "wsf",
               "ps1", "bat", "cmd"}
MAGIC = {
    "pdf": [b"%PDF"], "png": [b"\x89PNG"], "jpg": [b"\xff\xd8\xff"], "jpeg": [b"\xff\xd8\xff"], "gif": [b"GIF8"],
    "zip": [b"PK\x03\x04", b"PK\x05\x06"], "docx": [b"PK\x03\x04"], "xlsx": [b"PK\x03\x04"], "pptx": [b"PK\x03\x04"],
    "doc": [b"\xd0\xcf\x11\xe0"], "xls": [b"\xd0\xcf\x11\xe0"], "ppt": [b"\xd0\xcf\x11\xe0"],
    "rar": [b"Rar!"], "7z": [b"7z\xbc\xaf"], "gz": [b"\x1f\x8b"], "bmp": [b"BM"],
}
EICAR = rb"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


def _defender_exe():
    if os.name != "nt" or not DEFENDER_SCAN:
        return None
    cands = []
    plat = os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), "Microsoft", "Windows Defender", "Platform")
    if os.path.isdir(plat):
        cands += [os.path.join(plat, v, "MpCmdRun.exe") for v in sorted(os.listdir(plat), reverse=True)]
    cands.append(os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "Windows Defender", "MpCmdRun.exe"))
    return next((c for c in cands if os.path.isfile(c)), None)


def defender_scan(data):
    """True = malware found, False = clean, None = no scanner / inconclusive (the upload is then allowed)."""
    exe = _defender_exe()
    if not exe:
        return None
    path = os.path.join(TMP, uuid.uuid4().hex + ".scan")
    try:
        with open(path, "wb") as f:
            f.write(data)
        r = subprocess.run([exe, "-Scan", "-ScanType", "3", "-File", path, "-DisableRemediation"], capture_output=True,  # nosec B603 - fixed Defender path and arguments, no shell
                           timeout=60, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        return True if r.returncode == 2 else False if r.returncode == 0 else None
    except Exception:
        return None
    finally:
        wipe(path)


def inspect_upload(name, data):
    """Returns None when the file is acceptable, otherwise (reason_code, message for the user)."""
    ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    head = data[:16]
    if BLOCK_EXECUTABLES:
        if ext in BLOCKED_EXT:
            return "executable_type", f"Files of type .{ext} can run programs and are not accepted."
        if head[:2] == b"MZ" or head[:4] == b"\x7fELF" or head[:4] in (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf"):
            return "disguised_executable", "This file is a program, whatever its name says. It was not accepted."
    if EICAR in data[:1024]:
        return "malware_signature", "A malware test signature was found in this file. It was not accepted."
    if ext in MAGIC and data and not any(head.startswith(m) for m in MAGIC[ext]):
        return "type_mismatch", f"The contents do not match a .{ext} file. It was not accepted."
    if head[:4] == b"PK\x03\x04":
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                infos = z.infolist()
                total = sum(i.file_size for i in infos)
                if total > 2 * 1024 ** 3 or (len(data) and total / len(data) > 500):
                    return "zip_bomb", "This archive expands to an unreasonable size. It was not accepted."
                if ext in ("docx", "xlsx", "pptx") and any(i.filename.lower().endswith("vbaproject.bin") for i in infos):
                    return "hidden_macros", f"This .{ext} file contains hidden macros. It was not accepted."
        except zipfile.BadZipFile:
            if ext in ("zip", "docx", "xlsx", "pptx"):
                return "type_mismatch", f"The contents do not match a .{ext} file. It was not accepted."
    sig = rule_scan(data)                         # YARA-style signature rules
    if sig:
        return "signature_" + sig[0], f"This file matches the malware rule \"{sig[1]}\". It was not accepted."
    verdict = defender_scan(data)
    if verdict:
        return "malware", "Microsoft Defender detected malware in this file. It was not accepted."
    if verdict is None and _defender_exe():
        audit("malware_scan_inconclusive", g.user["id"])
    return None


# ------------------------------------------------------------------- decoy files
DECOYS = {
    "passwords.txt": "gmail: {a}\nnetbanking: {b}\nwifi-home: {c}\n",
    "bank-details.txt": "Account holder: -\nAccount no: 00{a}\nIFSC: SVLT000{b}\nUPI PIN: {c}\n",
    "crypto-wallet-seed.txt": "seed phrase (do not share): {a} {b} {c}\n",
}


def trip_decoy(f, how):
    """Nobody has a reason to open a decoy. Treat it as an intrusion: alert and end every session of the account."""
    uid = g.user["id"]
    audit(f"decoy_opened:{how}:{f['id']}", uid)
    raise_alert("Decoy file opened", "alert",
                f"A decoy file was touched ({how}). All sessions of this account were signed out.", uid, client_ip())
    db().execute("DELETE FROM sessions WHERE user_id=?", (uid,))
    db().commit()
    return clear_cookie(make_response(page("<div class=card><h2>Session ended</h2><p>Unusual activity was detected "
                                           "and this session was closed. Sign in again to continue.</p>"
                                           "<a href='/login'>Log in</a></div>"), 403))


# --------------------------------------------------------------------- file routes
@app.route("/dashboard")
@login_required()
def dashboard():
    u = g.user
    if not u["consent_at"] or u["consent_ver"] != PRIVACY_VERSION:      # also asks again when the notice changes
        return redirect(url_for("consent"))
    mk = master_key()
    migrate_names(u["id"], mk)
    if u["email_ok"] and not u["email_tag"]:
        db().execute("UPDATE users SET email_tag=? WHERE id=?", (email_tag(user_email(u, mk)), u["id"]))
        db().commit()
    groups = {}
    for r in db().execute("SELECT * FROM files WHERE user_id=? AND deleted_at IS NULL ORDER BY version DESC", (u["id"],)):
        groups.setdefault(r["group_id"], []).append(r)
    items = sorted(({"f": v[0], "name": fname(v[0], mk), "n": len(v), "dlp": dlp_labels(v[0], mk)} for v in groups.values()),
                   key=lambda i: i["f"]["created"], reverse=True)
    for i in items:
        i["kind"], i["colour"] = file_kind(i["name"])
        i["ext"] = (i["name"].rsplit(".", 1)[-1][:4] if "." in i["name"] else "file")
    st = storage_card(u["id"], mk)
    nbin = db().execute("SELECT COUNT(DISTINCT group_id) FROM files WHERE user_id=? AND deleted_at IS NOT NULL",
                        (u["id"],)).fetchone()[0]
    nalerts = db().execute("SELECT COUNT(*) FROM alerts WHERE status='open'").fetchone()[0] if u["role"] == "admin" else 0
    no_rk = not u["rk_wrapped_mk"]
    return page(STORAGE_CSS + """<nav><span>Signed in as <b>{{u}}</b></span><a href="/security">Security</a><a href="/reports">Reports</a>
      <a href="/pipeline">Pipeline</a><a href="/bin">Recycle bin ({{nbin}})</a>{% if admin %}<a href="/admin">Admin console</a>
      <a href="/admin/ids">Alerts ({{nalerts}})</a>{% endif %}
      <form method=post action="/logout" style="margin-left:auto"><input type=hidden name=csrf value="{{csrf}}"><button class=danger>Log out</button></form></nav>
      {% if no_rk %}<div class=flash><b>You have no recovery key.</b> If you forget your password, your files cannot be
      recovered. <a href="/security#recovery-key">Create a recovery key now</a>.</div>{% endif %}
      <div class=dash-grid><div class=card><h2>&#128228; Upload</h2>
      <div class=upl-drop><div class=big>&#128274;</div><b>Encrypt a file into your vault</b><br>
      <small>{{human(st.free)}} free &middot; up to 100 MB per file</small></div>
      <form id=upform method=post action="/upload" enctype=multipart/form-data>
      <input type=hidden name=csrf value="{{csrf}}"><input type=file name=file required>""" + CIPHER_SELECT + """
      <button>Encrypt &amp; upload</button></form>
      <small>Files are checked, then encrypted with the algorithm you choose. Uploading a file with the same name keeps the old one as a previous version.</small></div>
      """ + STORAGE_HTML + """</div>
      <script src="/static/upload.js" defer></script>
      <div class=card><h2>&#128193; Your files ({{items|length}})</h2>{% if items %}<table><tr><th>Name</th><th>Size</th><th>Uploaded</th><th></th></tr>
      {% for i in items %}<tr><td><span class=ftype style="background:{{i.colour}}" title="{{i.kind}}">{{i.ext}}</span>{{i.name}}{% if i.f.version > 1 %} <small>v{{i.f.version}}</small>{% endif %}
      <span class=algo title="Encrypted with {{ cipher_name(i.f.cipher) }}">&#128273; {{ cipher_name(i.f.cipher) }}</span>
      {% if i.dlp %}<br><span class="sev warning" title="{{ i.dlp|join(', ') }}">sensitive: {{ i.dlp|join(', ') }}</span>{% endif %}</td>
      <td>{{ human(i.f.size) }}</td><td>{{ fmt(i.f.created) }}</td>
      <td><a href="/download/{{i.f.id}}">Download</a> &middot; <a href="/verify/{{i.f.id}}">Verify</a> &middot;
      <a href="/share/{{i.f.id}}">Share</a> &middot; <a href="/history/{{i.f.id}}">History ({{i.n}})</a>
      {% if i.name.lower().endswith(wm_ext) %} &middot; <a href="/download/{{i.f.id}}/watermark">Watermarked copy</a>{% endif %}
      <form class=in method=post action="/delete/{{i.f.id}}"><input type=hidden name=csrf value="{{csrf}}">
      <button class="danger sm">Delete</button></form></td></tr>{% endfor %}</table>
      {% else %}<p>No files yet. Choose a file above to encrypt your first one.</p>{% endif %}</div>""",
                st=st, human=human, quota=QUOTA_MB, ciphers=AVAILABLE_CIPHERS, cipher_info=CIPHERS,
                default_cipher=DEFAULT_CIPHER, cipher_name=cipher_name, u=u["username"], csrf=g.sess["csrf"], items=items, no_rk=no_rk, wm_ext=WATERMARK_EXT, admin=u["role"] == "admin", nbin=nbin, nalerts=nalerts)


@app.route("/upload", methods=["POST"])
@login_required()
def upload():
    xhr = request.headers.get("X-Requested-With") == "vault-upload"
    f = request.files.get("file")
    if not f:
        abort(400)
    data, name = f.read(), safe_name(f.filename)
    bad = inspect_upload(name, data)
    if bad:
        audit(f"upload_rejected:{bad[0]}", g.user["id"])
        if xhr:
            return bad[1], 422
        flash(bad[1])
        return redirect(url_for("dashboard"))
    used = storage_used(g.user["id"])
    if used + len(data) > QUOTA:                     # 200 MB per user, counting old versions and the recycle bin
        audit("quota_full", g.user["id"])
        msg = (f"Not enough space: this file is {human(len(data))} but only {human(max(QUOTA - used, 0))} of your "
               f"{QUOTA_MB} MB is left. Empty the recycle bin or delete old versions to make room.")
        if xhr:
            return msg, 422
        flash(msg)
        return redirect(url_for("dashboard"))
    cipher = request.form.get("cipher") or DEFAULT_CIPHER
    if cipher not in AVAILABLE_CIPHERS:
        abort(400)
    mk = master_key()
    fid, ver = store_file(g.user, mk, name, data, cipher=cipher)
    audit(f"upload:{fid}:{cipher}", g.user["id"])
    flash((f"File encrypted with {cipher_name(cipher)} and stored." if ver == 1 else
           f"Stored as version {ver}, encrypted with {cipher_name(cipher)}. Earlier versions are under History."))
    labels = dlp_scan(name, data)
    if labels:
        set_dlp(fid, mk, labels)
        audit(f"dlp_flagged:{fid}", g.user["id"])
        flash("Sensitive data found in this file: " + ", ".join(labels) + ". Share links to it will need a password.")
    return ("", 204) if xhr else redirect(url_for("dashboard"))     # the copy dialog reloads the page itself


@app.route("/download/<fid>")
@login_required()
def download(fid):
    f = owned_file(fid)
    if f["is_decoy"]:
        return trip_decoy(f, "download")
    mk = master_key()
    try:
        data = read_file(f, mk)
    except (InvalidTag, OSError):
        audit(f"integrity_failure:{fid}", g.user["id"])
        return page("""<a href="/dashboard">&larr; Back</a><div class=card><h2>Integrity failure</h2>
          <p>This file failed its integrity check and was not released. It has been changed on disk.</p></div>"""), 500
    audit(f"download:{fid}", g.user["id"])
    return send_file(io.BytesIO(data), download_name=fname(f, mk), as_attachment=True)


@app.route("/verify/<fid>")
@login_required()
def verify(fid):
    f = owned_file(fid)
    if f["is_decoy"]:
        return trip_decoy(f, "verify")
    mk, checks = master_key(), []
    try:
        fkey = aes_decrypt(mk, f["wrapped_key"], fid.encode())
        with open(blob_path(f), "rb") as h:
            data = blob_decrypt(f["cipher"], fkey, h.read(), fid.encode())
        checks.append(("Confidentiality", f"{cipher_name(f['cipher'])} decryption and authentication tag", True))
    except Exception:
        data = None
        checks.append(("Confidentiality", f"{cipher_name(f['cipher'])} authentication failed: the stored file was altered", False))
    digest = hashlib.sha256(data).hexdigest() if data is not None else "-"
    checks.append(("Integrity", f"SHA-256 matches the recorded digest ({f['sha256'][:16]}...)", digest == f["sha256"]))
    sig_ok = False
    if f["signature"] and g.user["sign_pub"]:
        try:
            serialization.load_der_public_key(g.user["sign_pub"]).verify(
                f["signature"], f"{fid}|{f['sha256']}".encode(), ec.ECDSA(hashes.SHA256()))
            sig_ok = True
        except InvalidSignature:
            pass
    checks.append(("Authenticity", "ECDSA P-256 signature made with your signing key", sig_ok))
    ok = all(c[2] for c in checks)
    audit(("verify_ok:" if ok else "integrity_failure:") + fid, g.user["id"])
    return page("""<a href="/dashboard">&larr; Back</a><div class=card><h2>Integrity report: {{name}}</h2>
      <table>{% for c in checks %}<tr><td><b>{{c[0]}}</b></td><td>{{c[1]}}</td><td>{{ '&#9989;'|safe if c[2] else '&#10060;'|safe }}</td></tr>{% endfor %}</table>
      <p>{{ 'File is intact and signed by you.' if ok else 'WARNING: this file failed verification.' }}</p></div>""",
                name=fname(f, mk), checks=checks, ok=ok)


@app.route("/history/<fid>", methods=["GET", "POST"])
@login_required()
def history(fid):
    f = owned_file(fid)
    if f["is_decoy"]:
        return trip_decoy(f, "history")
    uid = g.user["id"]
    if request.method == "POST":                                  # make an older version the current one
        top = db().execute("SELECT MAX(version) FROM files WHERE user_id=? AND group_id=?", (uid, f["group_id"])).fetchone()[0]
        db().execute("UPDATE files SET version=? WHERE id=?", (top + 1, fid))
        db().commit()
        audit(f"version_restored:{fid}", uid)
        flash("That version is now the current one.")
        return redirect(url_for("history", fid=fid))
    mk = master_key()
    vers = db().execute("SELECT * FROM files WHERE user_id=? AND group_id=? AND deleted_at IS NULL ORDER BY version DESC",
                        (uid, f["group_id"])).fetchall()
    return page("""<a href="/dashboard">&larr; Back</a><div class=card><h2>Version history: {{name}}</h2>
      <table><tr><th>Version</th><th>Size</th><th>Uploaded</th><th>SHA-256</th><th></th></tr>{% for v in vers %}
      <tr><td>v{{v.version}}{% if loop.first %} <b>(current)</b>{% endif %}</td><td>{{ (v.size/1024)|round(1) }} KB</td>
      <td>{{fmt(v.created)}}</td><td><code>{{v.sha256[:16]}}</code></td><td><a href="/download/{{v.id}}">Download</a>
      {% if not loop.first %}<form class=in method=post action="/history/{{v.id}}"><input type=hidden name=csrf value="{{csrf}}">
      <button class=sm>Make current</button></form>{% endif %}</td></tr>{% endfor %}</table>
      <small>The newest {{maxv}} versions are kept. This protects against accidental overwrites and ransomware-style changes.</small></div>""",
                name=fname(f, mk), vers=vers, csrf=g.sess["csrf"], maxv=MAX_VERSIONS)


@app.route("/delete/<fid>", methods=["POST"])
@login_required()
def delete(fid):
    f = owned_file(fid)
    if f["is_decoy"]:
        return trip_decoy(f, "delete")
    db().execute("UPDATE files SET deleted_at=? WHERE user_id=? AND group_id=?", (time.time(), g.user["id"], f["group_id"]))
    db().commit()
    audit(f"delete:{fid}", g.user["id"])
    flash(f"Moved to the recycle bin. It is removed for good after {BIN_RETENTION_DAYS} days.")
    return redirect(url_for("dashboard"))


@app.route("/bin", methods=["GET", "POST"])
@login_required()
def recycle_bin():
    uid = g.user["id"]
    if request.method == "POST":
        act, fid = request.form.get("action"), request.form.get("fid", "")
        if act == "restore":
            f = owned_file(fid, deleted=True)
            db().execute("UPDATE files SET deleted_at=NULL WHERE user_id=? AND group_id=?", (uid, f["group_id"]))
            db().commit()
            audit(f"restore:{fid}", uid)
            flash("File restored.")
        elif act in ("purge", "empty"):
            r = need_fresh("/bin")
            if r:
                return r
            if act == "purge":
                purge_group(uid, owned_file(fid, deleted=True)["group_id"])
            else:
                for row in db().execute("SELECT DISTINCT group_id FROM files WHERE user_id=? AND deleted_at IS NOT NULL",
                                        (uid,)).fetchall():
                    purge_group(uid, row["group_id"])
            audit(f"purge:{fid or 'all'}", uid)
            flash("Permanently deleted.")
        return redirect(url_for("recycle_bin"))
    mk, groups = master_key(), {}
    for r in db().execute("SELECT * FROM files WHERE user_id=? AND deleted_at IS NOT NULL ORDER BY version DESC", (uid,)):
        groups.setdefault(r["group_id"], []).append(r)
    items = [{"f": v[0], "name": fname(v[0], mk), "n": len(v)} for v in groups.values()]
    return page("""<a href="/dashboard">&larr; Back</a><div class=card><h2>Recycle bin</h2>{% if items %}
      <table><tr><th>Name</th><th>Versions</th><th>Deleted</th><th>Removed for good on</th><th></th></tr>{% for i in items %}
      <tr><td>{{i.name}}</td><td>{{i.n}}</td><td>{{fmt(i.f.deleted_at)}}</td><td>{{fmt(i.f.deleted_at + keep)}}</td><td>
      <form class=in method=post><input type=hidden name=csrf value="{{csrf}}"><input type=hidden name=fid value="{{i.f.id}}">
      <button class=sm name=action value=restore>Restore</button>
      <button class="sm danger" name=action value=purge>Delete forever</button></form></td></tr>{% endfor %}</table>
      <form method=post><input type=hidden name=csrf value="{{csrf}}"><button class=danger name=action value=empty>Empty recycle bin</button></form>
      {% else %}<p>The recycle bin is empty.</p>{% endif %}</div>""",
                items=items, csrf=g.sess["csrf"], keep=BIN_RETENTION_DAYS * 86400)


# ---------------------------------------------------------------------- share links
# The link itself is the key: the file key is re-wrapped with a key derived from the random token in the
# link (plus an optional password). Only a hash of the token is stored, so the server alone cannot open it.
def share_key(token, password, salt):
    return hash_secret_raw((token + "\0" + password).encode(), salt, time_cost=2, memory_cost=32 * 1024,
                           parallelism=2, hash_len=32, type=Type.ID)


@app.route("/share/<fid>", methods=["GET", "POST"])
@login_required()
def share(fid):
    f = owned_file(fid)
    if f["is_decoy"]:
        return trip_decoy(f, "share")
    uid, mk, link = g.user["id"], master_key(), None
    if request.method == "POST":
        r = need_fresh(f"/share/{fid}")
        if r:
            return r
        if request.form.get("action") == "revoke":
            db().execute("DELETE FROM shares WHERE id=? AND user_id=?", (request.form.get("sid", ""), uid))
            db().commit()
            audit(f"share_revoked:{fid}", uid)
            flash("Link revoked.")
            return redirect(url_for("share", fid=fid))
        try:
            hours = min(max(int(request.form.get("hours", 24)), 1), 168)
            max_dl = min(max(int(request.form.get("max_dl", 1)), 1), 100)
        except ValueError:
            abort(400)
        pw = request.form.get("password", "")
        if not pw and dlp_labels(f, mk):
            flash("This file contains sensitive data (" + ", ".join(dlp_labels(f, mk)) + "), so its link must have a password.")
            return redirect(url_for("share", fid=fid))
        if pw and len(pw) < 8:
            flash("A link password needs at least 8 characters.")
            return redirect(url_for("share", fid=fid))
        token, salt = secrets.token_urlsafe(32), secrets.token_bytes(16)
        key = share_key(token, pw, salt)
        fkey = aes_decrypt(mk, f["wrapped_key"], fid.encode())
        db().execute("INSERT INTO shares(id,file_id,user_id,wrapped_key,name_enc,salt,has_pw,expires,max_dl,created) "
                     "VALUES(?,?,?,?,?,?,?,?,?,?)",
                     (sha(token), fid, uid, aes_encrypt(key, fkey, b"share-key"), aes_encrypt(key, fname(f, mk).encode(), b"share-name"),
                      salt, 1 if pw else 0, time.time() + hours * 3600, max_dl, time.time()))
        db().commit()
        audit(f"share_created:{fid}", uid)
        link = request.host_url + "s/" + token
    links = db().execute("SELECT * FROM shares WHERE file_id=? AND user_id=? AND expires>? ORDER BY created DESC",
                         (fid, uid, time.time())).fetchall()
    return page("""<a href="/dashboard">&larr; Back</a>
      {% if link %}<div class=card><h2>Link created</h2><p>Copy it now. It is shown only once and cannot be recovered.</p>
      <pre>{{link}}</pre><small>Anyone on your network who has this link{{ ' and the password' if pw }} can download the file until it expires.
      Other devices can only reach it while the vault runs with <code>--lan</code>.</small></div>{% endif %}
      <div class=card><h2>Share: {{name}}</h2><form method=post><input type=hidden name=csrf value="{{csrf}}">
      <div class=grid><label>Expires after (hours, 1-168)<input type=number name=hours value=24 min=1 max=168 required></label>
      <label>Maximum downloads (1-100)<input type=number name=max_dl value=1 min=1 max=100 required></label></div>
      <label>Password (optional, 8+ characters)<input type=password name=password autocomplete=new-password></label>
      <button name=action value=create>Create link</button></form></div>
      <div class=card><h2>Active links for this file</h2>{% if links %}<table><tr><th>Created</th><th>Expires</th><th>Downloads</th><th>Password</th><th></th></tr>
      {% for s in links %}<tr><td>{{fmt(s.created)}}</td><td>{{fmt(s.expires)}}</td><td>{{s.downloads}} / {{s.max_dl}}</td>
      <td>{{ 'yes' if s.has_pw else 'no' }}</td><td><form class=in method=post><input type=hidden name=csrf value="{{csrf}}">
      <input type=hidden name=sid value="{{s.id}}"><button class="sm danger" name=action value=revoke>Revoke</button></form></td></tr>{% endfor %}</table>
      {% else %}<p>No active links.</p>{% endif %}</div>""",
                name=fname(f, mk), csrf=g.sess["csrf"], links=links, link=link, pw=bool(request.form.get("password")))


@app.route("/s/<token>", methods=["GET", "POST"])
def shared(token):
    if rate_limited("share:" + client_ip(), 20, 300):
        abort(429)
    gone = ("<div class='card auth'><h2>Link not available</h2>{{banner|safe}}<p>This link has expired, reached its "
            "download limit, or was revoked.</p></div>")
    s = db().execute("SELECT * FROM shares WHERE id=?", (sha(token),)).fetchone()
    if not s:
        audit("share_denied:unknown_link")
        return page(gone), 404
    f = db().execute("SELECT * FROM files WHERE id=? AND deleted_at IS NULL", (s["file_id"],)).fetchone()
    if not f or s["expires"] < time.time() or s["downloads"] >= s["max_dl"]:
        return page(gone), 410
    if request.method == "POST":
        try:
            key = share_key(token, request.form.get("password", "") if s["has_pw"] else "", s["salt"])
            fkey = aes_decrypt(key, s["wrapped_key"], b"share-key")
            name = aes_decrypt(key, s["name_enc"], b"share-name").decode()
        except InvalidTag:
            audit("share_denied:wrong_password", s["user_id"])
            flash("Wrong password.")
            return redirect(url_for("shared", token=token))
        if db().execute("UPDATE shares SET downloads=downloads+1 WHERE id=? AND downloads<max_dl", (s["id"],)).rowcount != 1:
            return page(gone), 410
        db().commit()
        try:
            with open(blob_path(f), "rb") as h:
                data = blob_decrypt(f["cipher"], fkey, h.read(), f["id"].encode())
        except (InvalidTag, OSError):
            audit(f"integrity_failure:{f['id']}", s["user_id"])
            abort(500)
        audit(f"share_download:{f['id']}", s["user_id"])
        return send_file(io.BytesIO(data), download_name=name, as_attachment=True)
    return page("""<div class="card auth"><h2>Shared File</h2>{{banner|safe}}<p>A file has been shared with you.</p>
      <form method=post>{% if pw %}<label>Password<input type=password name=password required autofocus autocomplete=off></label>{% endif %}
      <div class=btns><button>Download</button></div></form>
      <p class=muted>Expires {{fmt(exp)}} &middot; {{left}} download(s) left</p></div>""",
                pw=s["has_pw"], exp=s["expires"], left=s["max_dl"] - s["downloads"])


# ------------------------------------------------- pipeline (animated explanation)
@app.route("/pipeline")
@login_required()
def pipeline():
    return page("""<style>
      body{max-width:1140px}
      .pl{display:grid;grid-template-columns:220px minmax(0,1fr);gap:0 14px;align-items:start}
      .pl2{display:grid;grid-template-columns:minmax(0,1.2fr) minmax(0,1fr);gap:0 14px;align-items:start}
      #pl-lib h3{font-size:12px;margin:10px 0 4px}#pl-lib h3:first-child{margin-top:0}
      #pl-lib button{display:block;width:100%;text-align:left;margin:3px 0;padding:3px 8px}
      #pl-lib button.on{border-color:#404040 #fff #fff #404040;background:#fff;font-weight:bold}
      #pipe{display:block;width:100%;height:auto;background:#fff;border:2px solid;border-color:#808080 #fff #fff #808080}
      #pipe text{font-family:Tahoma,Verdana,sans-serif;fill:#000}
      .zone{fill:#f4f2ec;stroke:#808080;stroke-dasharray:4 4}.zl{font-size:9.5px;fill:#404040!important;letter-spacing:1px}
      .edge{stroke:#b0aca0;stroke-width:2}
      .nd{cursor:pointer}.nd>rect{fill:#d4d0c8;stroke:#404040;stroke-width:1.5}
      .nd .l{font-size:12px;font-weight:bold;text-anchor:middle}.nd .s{font-size:9.5px;text-anchor:middle;fill:#404040!important}
      .nd.surface>rect{stroke:#8a5a00;stroke-width:2;stroke-dasharray:5 3}
      .nd.good>rect{stroke:#1d6b2c;stroke-width:3;fill:#dcefd9}.nd.hit>rect{stroke:#a01818;stroke-width:3;fill:#f6dada}
      .nd.safe>rect{stroke:#1d6b2c;stroke-width:4;fill:#b9e3b2}.nd.sel>rect{stroke:#0a246a;stroke-width:3.5}
      .nd:focus{outline:none}.nd:focus-visible>rect{stroke:#0a246a;stroke-width:3.5}
      .badge rect{fill:#ffffe1;stroke:#000;stroke-width:1}.badge text{font-size:10px;font-weight:bold;text-anchor:middle}
      .gpath{stroke:#1d6b2c;stroke-width:4;stroke-linecap:round}.apath{stroke:#a01818;stroke-width:4;stroke-linecap:round}
      #pkt{stroke:#000;stroke-width:1.5}#pkt.ok{fill:#2fae48}#pkt.bad{fill:#e02424}
      .cap{background:#ffffe1;border:1px solid #000;padding:8px 10px;margin:8px 0;min-height:70px;line-height:1.5}
      .cap.bad{background:#f6dada}.cap.good{background:#dcefd9}.note{color:#0a246a}
      .chip{border:1px solid #808080;background:#fff;padding:0 6px;font-size:11px;font-weight:normal}
      .pl-bar{display:flex;gap:8px;align-items:center;flex-wrap:wrap}.pl-bar button{min-width:74px}
      .pl-head{display:flex;justify-content:space-between;gap:10px;margin:0 0 6px}
      #pl-log{margin:0;padding:6px 6px 6px 30px;max-height:300px;overflow:auto;background:#fff;border:2px solid;border-color:#808080 #fff #fff #808080;line-height:1.45}
      #pl-log li{padding:3px 2px;border-bottom:1px solid #e0e0e0}#pl-log li.la{color:#8a1010}#pl-log li.lb{background:#dcefd9;font-weight:bold}
      #pl-log li.lr{color:#14561f}#pl-info th{width:90px}
      .key span{display:inline-block;margin-right:14px}.key i{display:inline-block;width:14px;height:10px;border:2px solid;margin-right:4px;vertical-align:middle}
      @media(max-width:860px){.pl,.pl2{grid-template-columns:1fr}}
      </style>
      <a href="/dashboard">&larr; Back</a>
      <div class=pl>
       <div class=card><h2>Workflows</h2><div id=pl-lib></div></div>
       <div>
        <div class=card><h2>SecureVault pipeline</h2>
         <div class=pl-head><b id=pl-title></b><span id=pl-status class=muted></span></div>
         <svg id=pipe viewBox="0 0 882 430" role=img aria-label="SecureVault pipeline: browser, HTTPS server, firewall, sign-in, upload inspection, crypto engine, database, file store, audit log and intrusion detection"></svg>
         <div class=cap id=pl-cap aria-live=polite></div>
         <div class=pl-bar><button type=button id=pl-play>Play</button><button type=button id=pl-next>Next stage</button>
          <button type=button id=pl-reset>Restart</button><button type=button id=pl-speed style="min-width:44px">1&times;</button>
          <label><input type=checkbox id=pl-hold>Pause at each stage</label></div>
         <p class="key muted"><span><i style="border-color:#1d6b2c;background:#dcefd9"></i>normal step or vault response</span>
          <span><i style="border-color:#a01818;background:#f6dada"></i>attack advancing</span>
          <span><i style="border-color:#1d6b2c;background:#b9e3b2;border-width:3px"></i>attack stopped here</span></p>
        </div>
        <div class=pl2>
         <div class=card><h2>Step by step</h2><ol id=pl-log></ol></div>
         <div class=card><h2>Component</h2><div id=pl-info></div></div>
        </div>
       </div>
      </div>
      <p class=muted style="color:#e8f4f4">This page is an animated explanation of how this vault handles requests. It sends no real requests and changes nothing.
      To see the real events, open Security, or Admin console &rarr; Alerts.</p>
      <script src="/static/pipeline.js" defer></script>""")


# ================================================================= security page
@app.route("/security", methods=["GET", "POST"])
@login_required()
def security():
    u, uid, d = g.user, g.user["id"], db()
    act = request.form.get("action") if request.method == "POST" else None
    if act == "rotate_keys":
        return rotate_keys_view()
    if act == "change_password":
        old, new = request.form.get("old", ""), request.form.get("new", "")
        if not pw_ok(u["pw_hash"], old):
            audit("password_change_fail", uid)
            flash("Current password is wrong.")
            return redirect(url_for("security"))
        problem = "New passwords do not match." if new != request.form.get("confirm") else password_problem(new, u["username"])
        if problem:
            flash(problem)
            return redirect(url_for("security"))
        salt = secrets.token_bytes(16)                    # re-wrap the same master key: files stay readable
        d.execute("UPDATE users SET pw_hash=?, kdf_salt=?, wrapped_mk=? WHERE id=?",
                  (ph.hash(new), salt, aes_encrypt(derive_kek(new, salt), master_key(), b"mk"), uid))
        d.execute("DELETE FROM sessions WHERE user_id=? AND token_hash!=?", (uid, g.sess["token_hash"]))
        d.commit()
        audit("password_changed", uid)
        flash("Password changed. Other sessions were signed out.")
        return redirect(url_for("security"))
    if act == "revoke_others":
        d.execute("DELETE FROM sessions WHERE user_id=? AND token_hash!=?", (uid, g.sess["token_hash"]))
        d.commit()
        audit("revoke_other_sessions", uid)
        flash("Other sessions signed out.")
        return redirect(url_for("security"))
    if act == "confirm_email":
        if rate_limited(f"mailcheck:{uid}", 8, 600):
            abort(429)
        addr = user_email(u, master_key()) if u["email_enc"] else None
        taken = addr and d.execute("SELECT 1 FROM users WHERE email_tag=? AND email_ok=1 AND id!=? AND deleted=0",
                                   (email_tag(addr), uid)).fetchone()
        if taken:
            flash("That email address is already used by another account.")
        elif addr and check_email_code(request.form.get("code", "").strip(), "enrol"):
            d.execute("UPDATE users SET email_ok=1, email_tag=? WHERE id=?", (email_tag(addr), uid))
            d.commit()
            audit("email_added", uid)
            flash("Email confirmed. You can now sign in with it, get sign-in codes, and use it for Forgot password.")
        else:
            flash("That code is wrong or has expired.")
        return redirect(url_for("security"))
    if act in ("regen_codes", "plant_decoys", "remove_decoys", "remove_passkey", "set_email", "remove_email", "new_rkey"):
        r = need_fresh("/security")
        if r:
            return r
        if act == "set_email":
            addr = request.form.get("email", "").strip()
            if not EMAIL_RULE.match(addr) or len(addr) > 254:
                flash("Enter a valid email address.")
            elif rate_limited(f"mailsend:{uid}", 3, 600):
                flash("Too many codes requested. Wait a few minutes.")
            else:
                d.execute("UPDATE users SET email_enc=?, email_ok=0, email_tag=NULL WHERE id=?", (aes_encrypt(master_key(), addr.encode(), b"email"), uid))
                d.commit()
                err = send_email_code(addr, "enrol")
                flash(err or f"A confirmation code was sent to {addr}. Enter it below within {EMAIL_CODE_MINUTES} minutes.")
            return redirect(url_for("security"))
        if act == "remove_email":
            d.execute("UPDATE users SET email_enc=NULL, email_ok=0, email_tag=NULL WHERE id=?", (uid,))
            d.commit()
            audit("email_removed", uid)
            flash("Email address removed.")
            return redirect(url_for("security"))
        if act == "new_rkey":
            rkey = new_recovery_key(uid, master_key())
            audit("recovery_key_created", uid)
            return page("""<div class=card><h2>New recovery key</h2><p>Any earlier recovery key no longer works.</p>""" + RK_BOX +
                        """<a href="/security">Back</a></div>""", rkey=rkey)
        if act == "regen_codes":
            codes = new_recovery_codes(uid)
            audit("recovery_codes_regenerated", uid)
            return page("""<div class=card><h2>New recovery codes</h2><p>Old codes no longer work. Save these now.</p>
              <pre>{{ codes|join('\n') }}</pre><a href="/security">Back</a></div>""", codes=codes)
        if act == "plant_decoys":
            mk = master_key()
            have = {fname(r, mk) for r in d.execute("SELECT * FROM files WHERE user_id=? AND is_decoy=1", (uid,)).fetchall()}
            for name, body in DECOYS.items():
                if name not in have:
                    store_file(u, mk, name, body.format(a=secrets.token_hex(6), b=secrets.token_hex(4),
                                                        c=secrets.token_hex(3)).encode(), decoy=True)
            audit("decoys_planted", uid)
            flash("Decoy files planted. Do not open them: opening one raises an alert and signs the account out.")
        elif act == "remove_decoys":
            for r in d.execute("SELECT id FROM files WHERE user_id=? AND is_decoy=1", (uid,)).fetchall():
                purge_file(r["id"])
            audit("decoys_removed", uid)
            flash("Decoy files removed.")
        elif act == "remove_passkey":
            d.execute("DELETE FROM passkeys WHERE id=? AND user_id=?", (request.form.get("pid", ""), uid))
            d.commit()
            audit("passkey_removed", uid)
            flash("Passkey removed.")
        return redirect(url_for("security"))
    sessions = d.execute("SELECT * FROM sessions WHERE user_id=? AND stage='full'", (uid,)).fetchall()
    events = d.execute("SELECT * FROM audit WHERE user_id=? ORDER BY id DESC LIMIT 25", (uid,)).fetchall()
    left = d.execute("SELECT COUNT(*) FROM recovery_codes WHERE user_id=? AND used=0", (uid,)).fetchone()[0]
    keys = d.execute("SELECT * FROM passkeys WHERE user_id=? ORDER BY created", (uid,)).fetchall()
    ndecoy = d.execute("SELECT COUNT(*) FROM files WHERE user_id=? AND is_decoy=1", (uid,)).fetchone()[0]
    alerts = d.execute("SELECT * FROM alerts WHERE user_id=? ORDER BY id DESC LIMIT 10", (uid,)).fetchall()
    return page("""<a href="/dashboard">&larr; Back</a>""" + SCORE_CARD + COOKIE_CARD + """
      {% if alerts %}<div class=card><h2>Security alerts on your account</h2><table>{% for a in alerts %}<tr><td>{{fmt(a.ts)}}</td>
      <td><span class="sev {{a.severity}}">{{a.severity}}</span></td><td><b>{{a.rule}}</b><br>{{a.detail}}</td><td>{{a.status}}</td></tr>{% endfor %}</table></div>{% endif %}
      <div class=card><h2>Active sessions</h2><table>{% for s in sessions %}<tr><td>{{s.ip}}</td><td>{{s.ua[:60]}}</td>
      <td>last seen {{fmt(s.last_seen, True)}}</td><td>{% if s.token_hash==cur %}<b>this device</b>{% endif %}</td></tr>{% endfor %}</table>
      <form method=post><input type=hidden name=csrf value="{{csrf}}"><button class=danger name=action value=revoke_others>Sign out all other sessions</button></form></div>
      <div class=card><h2>Two-factor sign-in</h2><p>{% if u.totp_secret_enc %}Authenticator app (TOTP): enabled. Each code can be used once.{% else %}Second step: a code
      emailed to you each time you sign in.{% endif %} {{left}} recovery codes remaining.</p>
      <form method=post><input type=hidden name=csrf value="{{csrf}}"><button name=action value=regen_codes>Generate new recovery codes</button></form>
      <hr><p><b>Passkeys</b> (fingerprint, face, PIN or security key instead of the 6-digit code; cannot be phished)</p>
      {% if keys %}<table>{% for k in keys %}<tr><td>{{k.name}}</td><td>added {{fmt(k.created)}}</td><td>
      <form class=in method=post><input type=hidden name=csrf value="{{csrf}}"><input type=hidden name=pid value="{{k.id}}">
      <button class="sm danger" name=action value=remove_passkey>Remove</button></form></td></tr>{% endfor %}</table>{% endif %}
      {% if not pk_lib %}<p class=muted>Passkey support is not installed.</p>
      {% elif not local %}<p class=muted>To add or use a passkey, open the vault as <a href="https://localhost:{{port}}/security">https://localhost:{{port}}</a>
      and trust its certificate first (run <code>trust-cert.bat</code>).</p>
      {% else %}<input id=pk-name placeholder="Name for this passkey, e.g. Laptop fingerprint" maxlength=40>
      <button type=button id=pk-add data-csrf="{{csrf}}">Add a passkey</button> <span id=pk-msg class=muted></span>
      <script src="/static/passkey.js" defer></script>{% endif %}</div>
      <div class=card id=recovery-key><h2>Recovery key (forgot password)</h2>
      {% if u.rk_created %}<p>You have a recovery key, created {{fmt(u.rk_created)}}. With it, plus your authenticator, an emailed code
      or a recovery code, you can set a new password from the "Forgot password?" link and keep all your files.</p>
      {% else %}<p><b>You have no recovery key.</b> If you forget your password, your files are lost: they are encrypted with it,
      and nobody can open them without it. Create one now and keep it somewhere safe, away from this laptop.</p>{% endif %}
      <form method=post><input type=hidden name=csrf value="{{csrf}}"><button name=action value=new_rkey>
      {{ 'Replace my recovery key' if u.rk_created else 'Create a recovery key' }}</button></form></div>
      <div class=card><h2>Emailed sign-in codes</h2>
      {% if not mail_on %}<p class=muted>The administrator has not set up email sending yet (Admin console &rarr; Email for one-time codes).</p>
      {% elif email and u.email_ok %}<p>Confirmed: <b>{{email}}</b>. You can sign in with it instead of your username, get a sign-in code on the
      two-factor page, and use it with your recovery key under "Forgot password?".</p>
      <form method=post><input type=hidden name=csrf value="{{csrf}}"><button class=danger name=action value=remove_email>Remove email address</button></form>
      {% else %}<p>Add an email address to receive a 6-digit sign-in code as another second step.
      It is weaker than the authenticator app or a passkey, because it depends on how safe your mailbox is.</p>
      <form method=post><input type=hidden name=csrf value="{{csrf}}">
      <label>Email address<input type=email name=email value="{{email or ''}}" required autocomplete=email maxlength=254></label>
      <button name=action value=set_email>Send confirmation code</button></form>
      {% if email %}<form method=post><input type=hidden name=csrf value="{{csrf}}">
      <label>Code sent to {{email}}<input name=code inputmode=numeric autocomplete=one-time-code maxlength=6 required></label>
      <button name=action value=confirm_email>Confirm email</button></form>{% endif %}{% endif %}</div>
      <div class=card><h2>Rotate my encryption keys</h2><p>Creates a new master key and re-encrypts every file you have
      stored, including old versions and the recycle bin, with new file keys. Do this if you think a key or an old copy of
      your data may have leaked. Share links stop working and you get a new recovery key.</p>
      <form method=post><input type=hidden name=csrf value="{{csrf}}"><input type=text name=username value="{{u.username}}" autocomplete=username hidden>
      <label>Your password<input type=password name=password required autocomplete=current-password></label>
      <button name=action value=rotate_keys>Rotate keys now</button></form></div>
      <div class=card><h2>Change password</h2><form method=post><input type=hidden name=csrf value="{{csrf}}">
      <input type=text name=username value="{{u.username}}" autocomplete=username hidden>
      <label>Current password<input type=password name=old required autocomplete=current-password></label>
      <div class=grid><label>New password<input type=password name=new required minlength=12 autocomplete=new-password></label>
      <label>Confirm new password<input type=password name=confirm required autocomplete=new-password></label></div>
      <button name=action value=change_password>Change password</button></form></div>
      <div class=card><h2>Decoy files (tripwire)</h2><p>Decoys are fake files with tempting names such as <code>passwords.txt</code>.
      You never open them, so anyone who does is an intruder: the vault raises an alert and signs the account out. Decoys planted: {{ndecoy}}.</p>
      <form method=post><input type=hidden name=csrf value="{{csrf}}"><button name=action value=plant_decoys>Plant decoy files</button>
      {% if ndecoy %}<button name=action value=remove_decoys>Remove decoy files</button>{% endif %}</form></div>
      <div class=card><h2>Privacy and your data</h2><p>You accepted privacy notice version {{u.consent_ver or '-'}} on {{fmt(u.consent_at)}}.
      <a href="/privacy">Read the notice</a></p>
      <form class=in method=post action="/account/export"><input type=hidden name=csrf value="{{csrf}}"><button>Export my data</button></form>
      &nbsp; <a href="/account/delete">Delete my account...</a></div>
      <div class=card><h2>Recent activity</h2><p><a href="/security/log.csv">Download my log (CSV)</a> &middot;
      <a href="/security/log.json">Export as JSON</a></p><table>{% for e in events %}<tr><td>{{fmt(e.ts, True)}}</td><td>{{e.ip}}</td>
      <td><span class="sev {{e.severity}}">{{e.severity}}</span></td><td>{{e.event}}</td></tr>{% endfor %}</table></div>""",
                sessions=sessions, events=events, left=left, cur=g.sess["token_hash"], csrf=g.sess["csrf"], keys=keys,
                ndecoy=ndecoy, alerts=alerts, u=u, score=security_score(u), ck=cookie_info(), pk_lib=PASSKEYS, local=bool(pk_origin()), port=PORT,
                mail_on=bool(mail_cfg()), email=user_email(u, master_key()))


def log_rows(where="", args=()):
    return db().execute("SELECT a.id,a.ts,a.severity,a.event,a.ip,a.hash,a.user_id,u.username FROM audit a LEFT JOIN users u "
                        "ON u.id=a.user_id " + where + " ORDER BY a.id DESC LIMIT 5000", args).fetchall()  # nosec B608 - fixed fragments; values use ?


def export_log(rows, kind, name):
    recs = [{"id": r["id"], "time": datetime.fromtimestamp(r["ts"]).isoformat(timespec="seconds"), "severity": r["severity"],
             "user": r["username"], "ip": r["ip"], "event": r["event"], "chain_hash": r["hash"]} for r in rows]
    if kind == "json":
        body, mime = json.dumps(recs, indent=2), "application/json"
    else:
        import csv
        buf = io.StringIO()
        w = csv.DictWriter(buf, list(recs[0].keys()) if recs else ["id"])
        w.writeheader()
        w.writerows(recs)
        body, mime = "﻿" + buf.getvalue(), "text/csv"        # BOM so Excel opens it cleanly
    return send_file(io.BytesIO(body.encode()), mimetype=mime, as_attachment=True, download_name=f"{name}.{kind}")


@app.route("/security/log.<kind>")
@login_required()
def my_log(kind):
    if kind not in ("csv", "json"):
        abort(404)
    return export_log(log_rows("WHERE a.user_id=?", (g.user["id"],)), kind, "my-activity")


# ------------------------------------------------- data export and account erasure
@app.route("/account/export", methods=["POST"])
@login_required()
def account_export():
    r = need_fresh("/security")
    if r:
        return r
    u, uid, mk, d = g.user, g.user["id"], master_key(), db()
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("account.json", json.dumps({
            "username": u["username"], "role": u["role"], "created": fmt_ts(u["created"]),
            "mfa_enabled": bool(u["mfa_enabled"]), "privacy_notice_version": u["consent_ver"],
            "consent_given": fmt_ts(u["consent_at"]), "email": user_email(u, mk), "email_confirmed": bool(u["email_ok"]), "recovery_key_created": fmt_ts(u["rk_created"]),
            "passkeys": [{"name": k["name"], "added": fmt_ts(k["created"])} for k in
                         d.execute("SELECT * FROM passkeys WHERE user_id=?", (uid,))],
            "sessions": [{"ip": s["ip"], "browser": s["ua"], "started": fmt_ts(s["created"])} for s in
                         d.execute("SELECT * FROM sessions WHERE user_id=?", (uid,))]}, indent=2))
        z.writestr("activity-log.json", json.dumps(
            [{"time": fmt_ts(e["ts"], True), "ip": e["ip"], "severity": e["severity"], "event": e["event"]}
             for e in d.execute("SELECT * FROM audit WHERE user_id=? ORDER BY id", (uid,))], indent=2))
        z.writestr("alerts.json", json.dumps(
            [{"time": fmt_ts(a["ts"], True), "rule": a["rule"], "detail": a["detail"], "status": a["status"]}
             for a in d.execute("SELECT * FROM alerts WHERE user_id=? ORDER BY id", (uid,))], indent=2))
        index = []
        for f in d.execute("SELECT * FROM files WHERE user_id=? AND is_decoy=0 ORDER BY group_id, version", (uid,)).fetchall():
            name = fname(f, mk)
            where = ("recycle-bin/" if f["deleted_at"] else "files/") + f"v{f['version']}-{name}"
            index.append({"name": name, "version": f["version"], "size": f["size"], "sha256": f["sha256"],
                          "uploaded": fmt_ts(f["created"]), "in_recycle_bin": bool(f["deleted_at"]), "path": where})
            try:
                z.writestr(where, read_file(f, mk))
            except (InvalidTag, OSError):
                index[-1]["error"] = "failed integrity check, not exported"
        z.writestr("files.json", json.dumps(index, indent=2))
    audit("data_exported", uid)
    buf.seek(0)
    return send_file(buf, mimetype="application/zip", as_attachment=True, download_name=f"securevault-export-{u['username']}.zip")


@app.route("/account/delete", methods=["GET", "POST"])
@login_required()
def account_delete():
    u, uid, d = g.user, g.user["id"], db()
    others = d.execute("SELECT COUNT(*) FROM users WHERE deleted=0 AND id!=?", (uid,)).fetchone()[0]
    admins = d.execute("SELECT COUNT(*) FROM users WHERE deleted=0 AND role='admin' AND id!=?", (uid,)).fetchone()[0]
    blocked = u["role"] == "admin" and others and not admins
    if request.method == "POST":
        r = need_fresh("/account/delete")
        if r:
            return r
        if blocked:
            abort(400)
        if not pw_ok(u["pw_hash"], request.form.get("password", "")) or request.form.get("confirm", "") != u["username"]:
            audit("account_delete_fail", uid)
            flash("Password or username confirmation was not correct.")
            return redirect(url_for("account_delete"))
        for row in d.execute("SELECT id FROM files WHERE user_id=?", (uid,)).fetchall():
            purge_file(row["id"])                                        # overwrite and remove every encrypted file
        for t in ("sessions", "recovery_codes", "passkeys", "known_devices", "shares"):
            d.execute(f"DELETE FROM {t} WHERE user_id=?", (uid,))  # nosec B608 - table names come from a fixed tuple
        d.execute("DELETE FROM ids_events WHERE user_id=?", (uid,))
        d.execute("UPDATE alerts SET ip=NULL WHERE user_id=?", (uid,))
        # The row is scrubbed, not removed, so the numeric id is never reused and old log entries cannot be
        # attributed to a later account. Security logs stay until the retention period ends.
        d.execute("UPDATE users SET username=?, pw_hash='!', kdf_salt=x'', wrapped_mk=x'', totp_secret_enc=NULL, "
                  "sign_key_enc=NULL, sign_pub=NULL, email_enc=NULL, email_ok=0, email_tag=NULL, rk_wrapped_mk=NULL, rk_salt=NULL, rk_created=NULL, mfa_enabled=0, role='user', consent_at=NULL, deleted=1 WHERE id=?",
                  ("deleted-" + secrets.token_hex(6), uid))
        d.commit()
        audit("account_deleted", uid)
        return clear_cookie(make_response(page("""<div class="card auth"><h2>Account Deleted</h2>{{banner|safe}}
          <p>Your account, files, keys and sessions have been erased. Security log entries are no longer linked to your
          username and are deleted automatically after {{days}} days.</p><a href="/login">Back to log on</a></div>""",
                                               days=LOG_RETENTION_DAYS)))
    return page("""<a href="/security">&larr; Back</a><div class=card><h2>Delete my account</h2>
      {% if blocked %}<p>You are the only administrator. Promote another user to admin first, then delete your account.</p>
      {% else %}<p><b>This cannot be undone.</b> All your files (including the recycle bin and old versions), share links,
      passkeys and keys are erased. Use <i>Export my data</i> first if you want a copy.</p>
      <form method=post><input type=hidden name=csrf value="{{csrf}}">
      <label>Password<input type=password name=password required autocomplete=current-password></label>
      <label>Type your username (<b>{{name}}</b>) to confirm<input name=confirm required autocomplete=off></label>
      <button class=danger>Erase everything</button></form>{% endif %}</div>""",
                csrf=g.sess["csrf"], name=u["username"], blocked=blocked)


# ---------------------------------------------------------- authorization / RBAC
PERMISSIONS = {
    "user":  {"upload, download, share own files", "verify own files", "manage own sessions and passkeys",
              "export / delete own data"},
    "admin": {"upload, download, share own files", "verify own files", "manage own sessions and passkeys",
              "export / delete own data", "view all audit logs", "lock / unlock accounts", "revoke user sessions",
              "change roles", "handle alerts, bans and allowlist", "create backups"},
}
# Admins manage accounts but can NEVER read another user's files or file names: they are encrypted
# with keys only that user's password can unwrap (separation of duties).


def admin_required(fn):
    @functools.wraps(fn)
    @login_required()
    def wrapper(*a, **kw):
        if g.user["role"] != "admin":
            audit(f"access_denied:admin:{request.path}", g.user["id"])
            abort(403)
        return fn(*a, **kw)
    return wrapper


@app.route("/admin", methods=["GET", "POST"])
@admin_required
def admin():
    d = db()
    if request.method == "POST":
        r = need_fresh("/admin")
        if r:
            return r
        act = request.form.get("action")
        target = d.execute("SELECT * FROM users WHERE id=? AND deleted=0", (request.form.get("uid", ""),)).fetchone()
        if not target:
            abort(404)
        tid, who = target["id"], f"user#{target['id']}"
        if tid == g.user["id"] and act in ("lock", "demote"):
            flash("You cannot lock or demote your own account.")
        elif act == "lock":
            d.execute("UPDATE users SET locked_until=? WHERE id=?", (time.time() + 10 * 365 * 86400, tid))
            d.execute("DELETE FROM sessions WHERE user_id=?", (tid,))
            d.commit()
            audit(f"admin_lock:{who}", g.user["id"])
            flash(f"{target['username']} locked and signed out.")
        elif act == "unlock":
            d.execute("UPDATE users SET locked_until=0, failed=0 WHERE id=?", (tid,))
            d.commit()
            audit(f"admin_unlock:{who}", g.user["id"])
            flash(f"{target['username']} unlocked.")
        elif act == "revoke":
            d.execute("DELETE FROM sessions WHERE user_id=?", (tid,))
            d.commit()
            audit(f"admin_revoke:{who}", g.user["id"])
            flash(f"All sessions of {target['username']} revoked.")
        elif act in ("promote", "demote"):
            d.execute("UPDATE users SET role=? WHERE id=?", ("admin" if act == "promote" else "user", tid))
            d.commit()
            audit(f"role_change:{who}:{act}", g.user["id"])
            flash("Role updated.")
        return redirect(url_for("admin"))
    sev, q = request.args.get("severity", ""), request.args.get("q", "").strip()
    where, args = ["1=1"], []
    if sev in ("info", "warning", "alert", "blocked"):
        where.append("a.severity=?")
        args.append(sev)
    if q:
        where.append("(a.event LIKE ? OR u.username LIKE ? OR a.ip LIKE ?)")
        args += [f"%{q}%"] * 3
    rows = log_rows("WHERE " + " AND ".join(where), args)
    if request.args.get("export") in ("csv", "json"):
        audit("audit_log_exported", g.user["id"])
        return export_log(rows, request.args["export"], "vault-audit-log")
    users = d.execute("""SELECT u.*, (SELECT COUNT(*) FROM files f WHERE f.user_id=u.id AND f.is_decoy=0) nfiles,
        (SELECT COUNT(*) FROM sessions s WHERE s.user_id=u.id AND s.stage='full') nsess,
        (SELECT COUNT(*) FROM passkeys p WHERE p.user_id=u.id) nkeys,
        (SELECT COALESCE(SUM(size),0) FROM files f WHERE f.user_id=u.id AND f.is_decoy=0) used FROM users u WHERE u.deleted=0 ORDER BY u.id""").fetchall()
    counts = dict(d.execute("SELECT severity, COUNT(*) FROM audit WHERE ts>? GROUP BY severity", (time.time() - 86400,)).fetchall())
    nopen = d.execute("SELECT COUNT(*) FROM alerts WHERE status='open'").fetchone()[0]
    return page("""<a href="/dashboard">&larr; Back</a>
      <div class=card><h2>Last 24 hours</h2><p>{% for s in ['info','warning','alert','blocked'] %}
        <span class="sev {{s}}">{{s}}: {{counts.get(s,0)}}</span> {% endfor %} &nbsp; Open alerts: <b>{{nopen}}</b> &nbsp;
        <a href="/admin/ids">Intrusion detection, bans and allowlist &rarr;</a><br>
        <a href="/admin/phone">Open on your phone &rarr;</a>{% if demo_mode %} &middot; <a href="/admin/demo"><b>Demo data: load or reset &rarr;</b></a>{% endif %}</p>
        <p><a href="/admin/dashboard">Security dashboard &rarr;</a> &nbsp; <a href="/admin/policy">Security policy: sign-in hours,
        device limit, alert emails, scheduled backups, program integrity &rarr;</a> &nbsp; <a href="/reports">Reports &rarr;</a></p></div>
      <div class=card><h2>Users</h2><table><tr><th>User</th><th>Role</th><th>MFA</th><th>Passkeys</th><th>Files</th><th>Storage</th><th>Sessions</th><th>Status</th><th>Risk</th><th>Actions</th></tr>
      {% for u in users %}<tr><td>{{u.username}}</td><td>{{u.role}}</td><td>{{'yes' if u.mfa_enabled else 'no'}}</td><td>{{u.nkeys}}</td>
      <td>{{u.nfiles}}</td><td>{{ '%.1f'|format(u.used / 1048576) }} / {{quota}} MB</td><td>{{u.nsess}}</td><td>{{'locked' if u.locked_until > now else 'active'}}</td>
      <td><a href="/reports/risks#users" style="text-decoration:none" title="{{risk[u.id].score}} risk points - see why"><span class="sev {{risk[u.id].css}}">{{risk[u.id].level}}</span></a></td><td>
      {% for a in (['unlock'] if u.locked_until > now else ['lock']) + ['revoke', 'demote' if u.role=='admin' else 'promote'] %}
      <form class=in method=post><input type=hidden name=csrf value="{{csrf}}"><input type=hidden name=uid value="{{u.id}}">
      <button name=action value="{{a}}" class="sm {{'danger' if a in ('lock','revoke') else ''}}">{{a}}</button></form>
      {% endfor %}</td></tr>{% endfor %}</table></div>
      <div class=card><h2>Role permission matrix</h2><table><tr><th>Permission</th>{% for r in perms %}<th>{{r}}</th>{% endfor %}</tr>
      {% for p in allp %}<tr><td>{{p}}</td>{% for r in perms %}<td>{{'yes' if p in perms[r] else '-'}}</td>{% endfor %}</tr>{% endfor %}
      <tr><td>read other users' files or file names</td><td>-</td><td>- (cryptographically impossible)</td></tr></table></div>
      <div class=card><h2>Email for one-time codes</h2>
      <p>Status: <b>{{ 'set up, sending as ' ~ mail.sender if mail else 'not set up' }}</b>. Users can then add their own address on the Security page.</p>
      <form method=post action="/admin/mail"><input type=hidden name=csrf value="{{csrf}}">
      <div class=grid><label>Mail server<input name=host value="{{mail.host if mail else 'smtp.gmail.com'}}" required></label>
      <label>Port (587 or 465)<input type=number name=port value="{{mail.port if mail else 587}}" required></label>
      <label>Mail account (your address)<input type=email name=user value="{{mail.user if mail else ''}}" required autocomplete=off></label>
      <label>App password{{ ' (saved - leave empty to keep it)' if mail }}<input type=password name=password autocomplete=new-password
        {% if mail %}placeholder="&#9679;&#9679;&#9679;&#9679;&#9679;&#9679;&#9679;&#9679;&#9679;&#9679;&#9679;&#9679;&#9679;&#9679;&#9679;&#9679;  saved {{ mail_saved }}"{% else %}required{% endif %}></label></div>
      <button name=action value=save>Save</button></form>
      {% if mail %}<form method=post action="/admin/mail"><input type=hidden name=csrf value="{{csrf}}">
      <label>Send a test email to<input type=email name=to required></label><button name=action value=test>Send test</button></form>{% endif %}
      {% if mail %}<form method=post action="/admin/mail" style="margin-top:10px"><input type=hidden name=csrf value="{{csrf}}">
      <label><input type=checkbox name=really value=1 required>Yes, turn off email sending (users with email codes will need a recovery code to sign in)</label>
      <button name=action value=clear class="danger sm">Turn off email sending</button></form>{% endif %}
      <small>For Gmail: turn on 2-Step Verification, then create an "App password" in your Google account and paste it here.
      Your normal Gmail password will not work. The app password is stored encrypted and is never shown again.</small></div>
      <div class=card><h2>Encrypted backup</h2><p>Downloads the whole vault (database, encrypted files, pepper) as one file,
      encrypted with the passphrase you choose here (AES-256-GCM, Argon2id). Restore with <code>restore.bat</code>.</p>
      <form method=post action="/admin/backup"><input type=hidden name=csrf value="{{csrf}}">
      <div class=grid><label>Backup passphrase (12+ characters)<input type=password name=passphrase minlength=12 required autocomplete=new-password></label>
      <label>Repeat passphrase<input type=password name=confirm minlength=12 required autocomplete=new-password></label></div>
      <button>Create backup</button></form></div>
      <div class=card><h2>Security event log</h2><form method=get style="display:flex;gap:8px;flex-wrap:wrap;align-items:center">
      <select name=severity><option value="">All</option>{% for s in ['info','warning','alert','blocked'] %}
      <option {{'selected' if s==sev}}>{{s}}</option>{% endfor %}</select>
      <input name=q value="{{q}}" placeholder="Search event, user or address" style="flex:1;margin:0"><button>Filter</button>
      <button name=export value=csv>Download CSV</button><button name=export value=json>Export JSON</button></form>
      <table><tr><th>Time</th><th>Severity</th><th>User</th><th>Address</th><th>Event</th></tr>{% for e in rows[:200] %}
      <tr><td>{{fmt(e.ts, True)}}</td><td><span class="sev {{e.severity}}">{{e.severity}}</span></td>
      <td>{{e.username or ('-' if not e.user_id else 'user#' ~ e.user_id)}}</td><td>{{e.ip}}</td><td>{{e.event}}</td></tr>{% endfor %}</table></div>""",
                users=users, now=time.time(), csrf=g.sess["csrf"], rows=rows, risk={u["id"]: user_risk(d, u) for u in users}, sev=sev, q=q, counts=counts, nopen=nopen,
                perms=PERMISSIONS, allp=sorted(set().union(*PERMISSIONS.values())), mail=mail_cfg(), quota=QUOTA_MB,
                mail_saved=fmt_ts(float(get_setting("mail_pass_at") or 0)) if get_setting("mail_pass_at") else "")


@app.route("/admin/mail", methods=["POST"])
@admin_required
def admin_mail():
    r = need_fresh("/admin")
    if r:
        return r
    act = request.form.get("action")
    if act == "clear" and not request.form.get("really"):
        flash("Tick the box to confirm turning off email sending.")
    elif act == "clear":
        for k in ("mail_host", "mail_port", "mail_user", "mail_pass", "mail_from"):
            set_setting(k, "")
        flash("Email settings removed. Emailed codes are off.")
    elif act == "test":
        to = request.form.get("to", "").strip()
        err = "Enter a valid email address." if not EMAIL_RULE.match(to) else send_mail(
            to, "SecureVault test email", "This is a test from your SecureVault. Email sending works.\n")
        flash(err or f"Test email sent to {to}.")
    else:
        host, user, pw = (request.form.get(k, "").strip() for k in ("host", "user", "password"))
        try:
            port = int(request.form.get("port", "587"))
        except ValueError:
            port = 0
        if not re.fullmatch(r"[A-Za-z0-9.-]{3,200}", host) or port not in (465, 587) or not EMAIL_RULE.match(user) or not (pw or mail_cfg()):
            flash("Check the mail server name, the port (587 or 465), the account address and the app password.")
            return redirect(url_for("admin"))
        set_setting("mail_host", host)
        set_setting("mail_port", str(port))
        set_setting("mail_user", user)
        if pw:
            set_setting("mail_pass", base64.b64encode(aes_encrypt(_mail_key(), pw.replace(" ", "").encode(), b"mail")).decode())
            set_setting("mail_pass_at", str(time.time()))
        flash("Email settings saved. Use Send test to check them.")
    audit(f"mail_settings:{act}", g.user["id"])
    return redirect(url_for("admin"))


@app.route("/admin/ids", methods=["GET", "POST"])
@admin_required
def admin_ids():
    d, chain = db(), None
    if request.method == "POST":
        act = request.form.get("action")
        if act == "verify_log":
            chain = verify_chain()
            audit("audit_chain_verified" if chain[0] else "integrity_failure:audit_log", g.user["id"])
        else:
            r = need_fresh("/admin/ids")
            if r:
                return r
            if act in ("ack", "close"):
                a = d.execute("SELECT * FROM alerts WHERE id=?", (request.form.get("aid", ""),)).fetchone()
                if a:                                        # closing an alert also drops the full address it held
                    d.execute("UPDATE alerts SET status=?, handled_by=?, handled_at=?, ip=? WHERE id=?",
                              ("acknowledged" if act == "ack" else "closed", g.user["id"], time.time(),
                               a["ip"] if act == "ack" else mask_ip(a["ip"] or ""), a["id"]))
                    d.commit()
                    audit(f"alert_{act}:{a['id']}", g.user["id"])
            elif act == "unban":
                d.execute("DELETE FROM bans WHERE ip=?", (request.form.get("ip", ""),))
                d.commit()
                audit("admin_unban", g.user["id"])
            elif act == "ban":
                try:
                    ip = str(ipaddress.ip_address(request.form.get("ip", "").strip()))
                    hours = min(max(int(request.form.get("hours", 1)), 1), 720)
                except ValueError:
                    flash("Enter a valid IP address and a number of hours.")
                    return redirect(url_for("admin_ids"))
                audit(f"admin_ban:{mask_ip(ip)}", g.user["id"])
                flash("Address banned." if ban_ip(ip, "manual ban", hours * 3600) else "This laptop's own address cannot be banned.")
            elif act == "allowlist":
                ok, bad = [], []
                for part in request.form.get("allowlist", "").split():
                    try:
                        ok.append(str(ipaddress.ip_network(part, strict=False)))
                    except ValueError:
                        bad.append(part)
                if bad:
                    flash("Not valid addresses or networks: " + ", ".join(bad[:5]))
                else:
                    set_setting("allowlist", " ".join(ok))
                    audit("allowlist_changed", g.user["id"])
                    flash("Allowlist saved." if ok else "Allowlist cleared: any address may connect.")
            return redirect(url_for("admin_ids"))
    alerts = d.execute("SELECT a.*, u.username FROM alerts a LEFT JOIN users u ON u.id=a.user_id "
                       "ORDER BY (a.status='closed'), a.id DESC LIMIT 100").fetchall()
    bans = d.execute("SELECT * FROM bans WHERE until>? ORDER BY until DESC", (time.time(),)).fetchall()
    return page("""<a href="/admin">&larr; Back to admin console</a>
      <div class=card><h2>Alerts</h2>{% if alerts %}<table><tr><th>Time</th><th>Severity</th><th>Rule and detail</th><th>User</th><th>Status</th><th></th></tr>
      {% for a in alerts %}<tr><td>{{fmt(a.ts, True)}}</td><td><span class="sev {{a.severity}}">{{a.severity}}</span></td>
      <td><b>{{a.rule}}</b><br>{{a.detail}}</td><td>{{a.username or '-'}}</td><td>{{a.status}}</td><td>{% if a.status != 'closed' %}
      <form class=in method=post><input type=hidden name=csrf value="{{csrf}}"><input type=hidden name=aid value="{{a.id}}">
      {% if a.status == 'open' %}<button class=sm name=action value=ack>Acknowledge</button>{% endif %}
      <button class=sm name=action value=close>Close</button></form>{% endif %}</td></tr>{% endfor %}</table>
      {% else %}<p>No alerts.</p>{% endif %}</div>
      <div class=card><h2>Detection rules</h2><table><tr><th>Rule</th><th>Trigger</th><th>Automatic response</th></tr>
      <tr><td>Brute-force sign-in</td><td>6 failed sign-ins from one address in 5 minutes</td><td>Alert, address banned {{banmin}} min</td></tr>
      <tr><td>Credential stuffing</td><td>Failures against 3 different accounts from one address in 10 minutes</td><td>Alert, address banned</td></tr>
      <tr><td>Repeated MFA failures</td><td>Right password, wrong second step, 3 times in 5 minutes</td><td>Alert</td></tr>
      <tr><td>Sign-in from a new device</td><td>Browser or network not seen before for this account</td><td>Alert</td></tr>
      <tr><td>Recovery code used</td><td>A one-time recovery code replaced the authenticator</td><td>Alert</td></tr>
      <tr><td>Mass download</td><td>15 downloads by one account in 2 minutes</td><td>Alert</td></tr>
      <tr><td>Probing</td><td>4 blocked requests (forged forms, other users' files, bad share links, rejected uploads) in 5 minutes</td><td>Alert, address banned</td></tr>
      <tr><td>Decoy file opened</td><td>Any access to a decoy file</td><td>Alert, all sessions of the account ended</td></tr>
      <tr><td>File integrity failure</td><td>A stored file or the audit log fails verification</td><td>Alert, file withheld</td></tr></table>
      <small>This laptop's own address (127.0.0.1) is never banned, so you cannot lock yourself out. Bans apply to other devices when the vault runs with --lan.</small></div>
      <div class=card><h2>Banned addresses</h2>{% if bans %}<table><tr><th>Address</th><th>Reason</th><th>Until</th><th>Blocked requests</th><th></th></tr>
      {% for b in bans %}<tr><td>{{b.ip}}</td><td>{{b.reason}}</td><td>{{fmt(b.until)}}</td><td>{{b.hits}}</td><td>
      <form class=in method=post><input type=hidden name=csrf value="{{csrf}}"><input type=hidden name=ip value="{{b.ip}}">
      <button class=sm name=action value=unban>Unban</button></form></td></tr>{% endfor %}</table>{% else %}<p>No active bans.</p>{% endif %}
      <form method=post><input type=hidden name=csrf value="{{csrf}}"><div class=grid>
      <label>Ban an address<input name=ip placeholder="192.168.1.50" required></label>
      <label>For how many hours (1-720)<input type=number name=hours value=1 min=1 max=720 required></label></div>
      <button name=action value=ban>Ban address</button></form></div>
      <div class=card><h2>Allowlist (firewall)</h2><p>When this list is not empty, only these addresses or networks may connect
      (this laptop itself is always allowed). One per line, for example <code>192.168.1.0/24</code>.</p>
      <form method=post><input type=hidden name=csrf value="{{csrf}}"><textarea name=allowlist rows=3>{{allow}}</textarea>
      <button name=action value=allowlist>Save allowlist</button></form></div>
      <div class=card><h2>Audit log integrity</h2><p>Every log entry carries a keyed hash of the entry before it. If an entry is
      edited or removed, the chain breaks at that point.</p>
      {% if chain %}<p><span class="sev {{'ok' if chain[0] else 'alert'}}">{{'intact' if chain[0] else 'BROKEN'}}</span>
      {% if chain[0] %}All {{chain[1]}} entries verified.{% else %}The chain breaks at entry #{{chain[2]}} ({{chain[1]}} entries before it are intact).{% endif %}</p>{% endif %}
      <form method=post><input type=hidden name=csrf value="{{csrf}}"><button name=action value=verify_log>Verify log now</button></form>
      <small>Retention: log entries are deleted after {{logdays}} days, recycle bin after {{bindays}} days, full addresses in the detection buffer after 24 hours.</small></div>""",
                alerts=alerts, bans=bans, csrf=g.sess["csrf"], chain=chain, allow="\n".join(get_setting("allowlist", "").split()),
                banmin=BAN_SECONDS // 60, logdays=LOG_RETENTION_DAYS, bindays=BIN_RETENTION_DAYS)


# ---------------------------------------------------------------- encrypted backups
BACKUP_MAGIC, BACKUP_CHUNK = b"SVBAK1", 1024 * 1024


def backup_key(passphrase, salt):
    return hash_secret_raw(passphrase.encode(), salt, time_cost=3, memory_cost=64 * 1024, parallelism=2,
                           hash_len=32, type=Type.ID)


@app.route("/admin/backup", methods=["POST"])
@admin_required
def admin_backup():
    r = need_fresh("/admin")
    if r:
        return r
    pw = request.form.get("passphrase", "")
    if len(pw) < 12 or pw != request.form.get("confirm"):
        flash("The backup passphrase needs 12 or more characters and both entries must match.")
        return redirect(url_for("admin"))
    stem = os.path.join(TMP, uuid.uuid4().hex)
    snap = sqlite3.connect(stem + ".db")                 # consistent snapshot of the live database
    src = sqlite3.connect(DB)
    src.backup(snap)
    src.close()
    snap.execute("DELETE FROM sessions")
    snap.commit()
    snap.close()
    with zipfile.ZipFile(stem + ".zip", "w", zipfile.ZIP_STORED) as z:
        z.write(stem + ".db", "vault.db")
        z.write(PEPPER_FILE, ".pepper")
        for name in os.listdir(BLOBS):
            if re.fullmatch(r"[0-9a-f]{32}(-r[0-9a-f]{8})?", name):
                z.write(os.path.join(BLOBS, name), "blobs/" + name)
    wipe(stem + ".db")
    salt = secrets.token_bytes(16)
    key = AESGCM(backup_key(pw, salt))
    audit("backup_created", g.user["id"])

    def stream():
        try:
            yield BACKUP_MAGIC + salt
            with open(stem + ".zip", "rb") as f:
                i, chunk = 0, f.read(BACKUP_CHUNK)
                while True:
                    nxt = f.read(BACKUP_CHUNK)
                    nonce = secrets.token_bytes(12)        # the chunk number and a 'last chunk' flag are authenticated,
                    ct = key.encrypt(nonce, chunk, struct.pack(">QB", i, 0 if nxt else 1))   # so chunks cannot be cut or reordered
                    yield struct.pack(">I", len(ct)) + nonce + ct
                    if not nxt:
                        break
                    i, chunk = i + 1, nxt
        finally:
            wipe(stem + ".zip")
    return Response(stream(), mimetype="application/octet-stream", headers={
        "Content-Disposition": f"attachment; filename=securevault-{datetime.now():%Y%m%d-%H%M}.svbak"})


def restore_backup(path, passphrase):
    """Decrypt a .svbak file and replace the data folder with it. The old folder is kept beside it."""
    tmpzip = os.path.join(BASE, f".restore-{uuid.uuid4().hex}.zip")
    try:
        with open(path, "rb") as f, open(tmpzip, "wb") as out:
            if f.read(len(BACKUP_MAGIC)) != BACKUP_MAGIC:
                raise ValueError("This is not a SecureVault backup file.")
            key = AESGCM(backup_key(passphrase, f.read(16)))
            i, hdr, done = 0, f.read(4), False
            while hdr:
                if done or len(hdr) != 4:
                    raise ValueError("The backup file is damaged.")
                n = struct.unpack(">I", hdr)[0]
                nonce, ct = f.read(12), f.read(n)
                hdr = f.read(4)
                try:
                    out.write(key.decrypt(nonce, ct, struct.pack(">QB", i, 0 if hdr else 1)))
                except InvalidTag:
                    raise ValueError("Wrong passphrase, or the backup file is damaged.") from None
                done, i = not hdr, i + 1
            if not done:
                raise ValueError("The backup file is incomplete.")
        with zipfile.ZipFile(tmpzip) as z:
            names = z.namelist()
            if "vault.db" not in names or ".pepper" not in names or not all(
                    n in ("vault.db", ".pepper") or re.fullmatch(r"blobs/[0-9a-f]{32}(-r[0-9a-f]{8})?", n) for n in names):
                raise ValueError("The backup contents are not what a SecureVault backup holds.")
            old = None
            if os.path.isdir(DATA):
                old = DATA + ".before-restore-" + datetime.now().strftime("%Y%m%d-%H%M%S")
                os.rename(DATA, old)
            os.makedirs(os.path.join(DATA, "blobs"))
            os.makedirs(os.path.join(DATA, "tmp"))
            z.extractall(DATA)
            for n in ("cert.pem", "key.pem", "ca.pem"):        # keep the already-trusted HTTPS certificate
                if old and os.path.exists(os.path.join(old, n)):
                    shutil.copy2(os.path.join(old, n), os.path.join(DATA, n))
        return len(names) - 2, old
    finally:
        if os.path.exists(tmpzip):
            wipe(tmpzip)


# ------------------------------------------------------------------ error pages
@app.errorhandler(429)
def too_many(_):
    return page("<div class=card><h2>Too many attempts</h2><p>Please wait a few minutes.</p></div>"), 429


@app.errorhandler(413)
def too_big(_):
    return page("<div class=card><h2>File too large</h2><p>Limit is 100 MB.</p></div>"), 413


@app.errorhandler(403)
def forbidden(_):
    return page("<div class=card><h2>Not allowed</h2><p>This request was blocked and recorded.</p><a href='/'>Back</a></div>"), 403


@app.errorhandler(404)
def not_found(_):
    return page("<div class=card><h2>Not found</h2><p>There is nothing at this address.</p><a href='/'>Back</a></div>"), 404


# ------------------------------------------------------------- HTTPS certificate
def lan_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("10.255.255.255", 1))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except OSError:
        return None


def ensure_cert(lan=False):
    """Create (once) a certificate for localhost signed by a one-off local authority.

    The authority's private key is thrown away immediately, so trusting data/ca.pem on this laptop
    (trust-cert.bat) can never be used to impersonate any other site."""
    cert_p, key_p, ca_p = (os.path.join(CERT_DIR, n) for n in ("cert.pem", "key.pem", "ca.pem"))
    want = {"127.0.0.1", "::1"} | ({lan_ip()} if lan and lan_ip() else set())
    now = datetime.now(timezone.utc)
    if all(os.path.exists(p) for p in (cert_p, key_p, ca_p)):
        try:
            with open(cert_p, "rb") as f:
                c = x509.load_pem_x509_certificate(f.read())
            san = c.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            if c.not_valid_after_utc > now + timedelta(days=7) and want <= {str(i) for i in san.get_values_for_type(x509.IPAddress)}:
                return cert_p, key_p, False
        except Exception:  # nosec B110 - an unreadable certificate is simply replaced below
            pass
    ca_key, key = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"SecureVault local authority ({socket.gethostname()[:30]})")])
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key())
          .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(days=1))
          .not_valid_after(now + timedelta(days=398))
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
          .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
          .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
          .sign(ca_key, hashes.SHA256()))
    sans = [x509.DNSName("localhost")] + [x509.IPAddress(ipaddress.ip_address(i)) for i in sorted(want)]
    cert = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")]))
            .issuer_name(ca_name).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=397))
            .add_extension(x509.SubjectAlternativeName(sans), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
            .sign(ca_key, hashes.SHA256()))
    del ca_key                                               # never written anywhere
    pem = serialization.Encoding.PEM
    with open(ca_p, "wb") as f:
        f.write(ca.public_bytes(pem))
    with open(cert_p, "wb") as f:
        f.write(cert.public_bytes(pem) + ca.public_bytes(pem))
    with open(key_p, "wb") as f:
        f.write(key.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    os.chmod(key_p, 0o600)
    return cert_p, key_p, True




# =====================================================================================
#  Extra security tools: web firewall, honeypots, upload signatures, code integrity,
#  alert emails, DLP, watermarks, key rotation, scheduled backups, sign-in policy,
#  proof-of-work, security score, dashboard and reports
# =====================================================================================

def blob_path(f):
    """Where a file's ciphertext lives. Key rotation writes a new blob, so the name can carry a suffix."""
    return os.path.join(BLOBS, f["blob"] or f["id"])


# ---------------------------------------------------------------- web application firewall
WAF_RULES = [
    ("sqli", "SQL injection", re.compile(
        r"(?i)(\bunion\b\s+(all\s+)?select\b|\b(or|and)\b\s+['\"]?\w+['\"]?\s*=\s*['\"]?\w+['\"]?\s*(--|#|$)|'\s*(or|and)\s+'?\d|"
        r";\s*(drop|delete|insert|update|alter|truncate)\s+\w|\bsleep\s*\(\s*\d|\bbenchmark\s*\(|\binformation_schema\b|"
        r"\bxp_cmdshell\b|'\s*--)")),
    ("xss", "Cross-site scripting", re.compile(
        r"(?i)(<\s*script\b|javascript\s*:|\bon(error|load|click|mouseover|focus|toggle)\s*=|<\s*(iframe|object|embed|svg)\b|"
        r"document\.cookie|<\s*img\b[^>]*\bsrc\s*=)")),
    ("traversal", "Path traversal", re.compile(r"(?i)(\.\./|\.\.\\|%2e%2e|/etc/passwd|\\windows\\win\.ini|boot\.ini)")),
    ("cmdi", "Command injection", re.compile(
        r"(?i)(;|\||&&|`|\$\()\s*(cat|ls|dir|whoami|id|wget|curl|nc|ncat|bash|sh|cmd|powershell|ping|nslookup)\b")),
    ("ssti", "Template injection", re.compile(r"\{\{.*\}\}|\{%.*%\}|\$\{.*\}")),
]
WAF_SKIP_FIELDS = {"password", "confirm", "new", "old", "secret", "passphrase", "code", "rkey", "csrf", "allowlist",
                   "pow_ch", "pow_sol"}


def waf_inspect():
    """Returns (code, name, where) for the first rule a request matches, else None. Passwords are never inspected."""
    if re.fullmatch(r"/static/[A-Za-z0-9_-]+\.js", request.path):     # plain script files skip the checks
        return None
    from urllib.parse import unquote
    parts = [("path", unquote(unquote(request.path)))]
    for k, v in request.args.items(multi=True):
        parts.append(("query " + k, unquote(v)))
    if request.method == "POST" and request.mimetype in ("application/x-www-form-urlencoded", "multipart/form-data"):
        for k, v in request.form.items(multi=True):
            if k not in WAF_SKIP_FIELDS:
                parts.append(("field " + k, v))
    for where, text in parts:
        for code, name, rx in WAF_RULES:
            if rx.search(text or ""):
                return code, name, where
    return None


# ------------------------------------------------------------------------- honeypot pages
HONEYPOTS = {"/wp-admin", "/wp-login.php", "/xmlrpc.php", "/phpmyadmin", "/pma", "/.env", "/.git/config", "/admin.php",
             "/config.php", "/server-status", "/backup.zip", "/db.sql", "/shell.php", "/administrator", "/.aws/credentials"}


def is_honeypot(path):
    p = path.rstrip("/").lower() or "/"
    return p in HONEYPOTS or p.startswith(("/wp-admin/", "/phpmyadmin/", "/.git/"))


def extra_checks():
    """Called by the firewall for every request: honeypots first, then the web application firewall."""
    ip = client_ip()
    if is_honeypot(request.path):
        audit(f"honeypot:{request.path[:60]}")
        raise_alert("Honeypot page requested", "alert",
                    f"Something asked for {request.path[:60]}, a page that does not exist here and that only attack tools "
                    "look for. " + _respond(ip, "honeypot"), None, ip)
        return page("<div class=card><h2>Not found</h2><p>There is nothing at this address.</p></div>"), 404
    hit = waf_inspect()
    if hit:
        audit(f"waf_block:{hit[0]}:{hit[2][:30]}")
        return page("""<div class=card><h2>Request blocked</h2><p>The web application firewall stopped this request
          (rule: <b>{{rule}}</b>, in the {{where}}). It has been recorded.</p><a href="/">Back</a></div>""",
                    rule=hit[1], where=hit[2]), 403
    return None


# ------------------------------------------------------- signature rules for uploads (YARA-style)
UPLOAD_RULES = [   # (code, name, all of these patterns must match)
    ("ps_cradle", "PowerShell download cradle", [rb"(?i)powershell", rb"(?i)(downloadstring|downloadfile|invoke-webrequest|net\.webclient|start-bitstransfer)"]),
    ("ps_encoded", "Encoded PowerShell command", [rb"(?i)powershell[^\r\n]{0,60}\s-(e|enc|encodedcommand)\s+[A-Za-z0-9+/=]{40,}"]),
    ("webshell", "PHP web shell", [rb"(?i)<\?php", rb"(?i)(eval|assert|system|passthru|shell_exec|exec)\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)"]),
    ("vba_autorun", "Auto-running macro code", [rb"(?i)\b(AutoOpen|Document_Open|Workbook_Open|Auto_Open)\b", rb"(?i)(WScript\.Shell|Shell\s*\(|CreateObject\s*\()"]),
    ("dropper", "Script dropper (HTA / JScript / VBScript)", [rb"(?i)(ActiveXObject|WScript\.Shell|Scripting\.FileSystemObject)", rb"(?i)\.(run|exec|shellexecute)\s*\("]),
    ("lnk_cmd", "Hidden command launcher", [rb"(?i)cmd(\.exe)?\s+/c\s+start\s+/min", rb"(?i)(http|\\\\)"]),
]
_yara = {"rules": None, "loaded": False}


def _yara_rules():
    """Optional: real YARA rules from the rules folder, if the yara-python package is installed."""
    if not _yara["loaded"]:
        _yara["loaded"] = True
        try:
            import yara
            folder = os.path.join(BASE, "rules")
            files = {n: os.path.join(folder, n) for n in os.listdir(folder) if n.endswith((".yar", ".yara"))} if os.path.isdir(folder) else {}
            _yara["rules"] = yara.compile(filepaths=files) if files else None
        except Exception:
            _yara["rules"] = None
    return _yara["rules"]


def rule_scan(data):
    """Returns (code, name) of the first signature rule the upload matches, or None."""
    sample = data[:8 * 1024 * 1024]
    for code, name, pats in UPLOAD_RULES:
        if all(re.search(p, sample) for p in pats):
            return code, name
    rules = _yara_rules()
    if rules:
        try:
            m = rules.match(data=sample, timeout=10)
            if m:
                return "yara_" + re.sub(r"\W", "_", m[0].rule)[:30], "YARA rule " + m[0].rule
        except Exception:  # nosec B110 - a YARA timeout or error must not block the built-in checks
            pass
    return None


# ------------------------------------------------------------------- code integrity monitor
CODE_FILES = ["app.py", "requirements.txt", "start.bat", "trust-cert.bat", "restore.bat",
              "static/upload.js", "static/passkey.js", "static/pipeline.js", "static/app.js", "static/pow.js", "static/idle.js"]


def code_hashes():
    out = {}
    for rel in CODE_FILES:
        p = os.path.join(BASE, *rel.split("/"))
        try:
            with open(p, "rb") as f:
                out[rel] = hashlib.sha256(f.read()).hexdigest()
        except OSError:
            out[rel] = "missing"
    return out


def code_baseline():
    raw = get_setting("code_baseline")
    if not raw or not hmac.compare_digest(get_setting("code_baseline_mac"),
                                          hmac.new(PEPPER, raw.encode(), hashlib.sha256).hexdigest()):
        return None
    return json.loads(raw)


def set_code_baseline():
    raw = json.dumps(code_hashes(), sort_keys=True)
    set_setting("code_baseline", raw)
    set_setting("code_baseline_mac", hmac.new(PEPPER, raw.encode(), hashlib.sha256).hexdigest())


def code_changes():
    """Files that differ from the trusted baseline. The first run records the baseline."""
    base = code_baseline()
    if base is None:
        if get_setting("code_baseline"):                 # baseline exists but its keyed hash is wrong: it was edited
            return ["(the trusted list itself was altered)"]
        set_code_baseline()
        return []
    now = code_hashes()
    return sorted(k for k in set(base) | set(now) if base.get(k) != now.get(k))


def code_integrity_check():
    changed = code_changes()
    if changed:
        key = hashlib.sha256(",".join(changed).encode()).hexdigest()
        if get_setting("code_alerted") != key:
            set_setting("code_alerted", key)
            audit("integrity_failure:code:" + ",".join(changed)[:80])
            raise_alert("Program files changed", "alert",
                        "These files differ from the trusted version: " + ", ".join(changed) +
                        ". If you just installed an update, accept it on Admin console > Security policy.", None, None)
    return changed


# -------------------------------------------------------------------------- alert emails
def notify_alert(rule, severity, detail):
    """Email the alert address for every alert-level event (sent in the background, never slows a page)."""
    if severity != "alert":
        return
    to = get_setting("alert_email")
    if not to or not mail_cfg():
        return
    body = (f"SecureVault raised an alert at {fmt_ts(time.time(), True)}\n\nRule: {rule}\n\n{detail}\n\n"
            "Sign in and open Admin console > Alerts to acknowledge it.\n")

    def run():
        with app.app_context():
            send_mail(to, f"[SecureVault ALERT] {rule}", body)
    threading.Thread(target=run, daemon=True).start()


# ---------------------------------------------------------------- data loss prevention (DLP)
_VD = [[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 0, 6, 7, 8, 9, 5], [2, 3, 4, 0, 1, 7, 8, 9, 5, 6], [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
       [4, 0, 1, 2, 3, 9, 5, 6, 7, 8], [5, 9, 8, 7, 6, 0, 4, 3, 2, 1], [6, 5, 9, 8, 7, 1, 0, 4, 3, 2], [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
       [8, 7, 6, 5, 9, 3, 2, 1, 0, 4], [9, 8, 7, 6, 5, 4, 3, 2, 1, 0]]
_VP = [[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 5, 7, 6, 2, 8, 3, 0, 9, 4], [5, 8, 0, 3, 7, 9, 6, 1, 4, 2], [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
       [9, 4, 5, 3, 1, 2, 6, 8, 7, 0], [4, 2, 8, 6, 5, 7, 3, 9, 0, 1], [2, 7, 9, 3, 8, 0, 6, 4, 1, 5], [7, 0, 4, 6, 9, 1, 3, 2, 5, 8]]


def verhoeff_ok(num):
    c = 0
    for i, ch in enumerate(reversed(num)):
        c = _VD[c][_VP[i % 8][int(ch)]]
    return c == 0


def luhn_ok(num):
    total = 0
    for i, ch in enumerate(reversed(num)):
        d = int(ch)
        if i % 2:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
    return total % 10 == 0


TEXT_EXT = {"txt", "csv", "md", "json", "log", "xml", "html", "htm", "py", "ini", "cfg", "env", "tsv", "yaml", "yml", "sql", "js"}


def extract_text(name, data):
    ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    try:
        if ext in TEXT_EXT:
            return data[:20 * 1024 * 1024].decode("utf-8", "ignore")
        if ext in ("docx", "xlsx", "pptx") and data[:2] == b"PK":
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                out = []
                for n in z.namelist():
                    if n.endswith(".xml") and (n.startswith(("word/", "ppt/slides/")) or n == "xl/sharedStrings.xml" or n.startswith("xl/worksheets/")):
                        out.append(re.sub(r"<[^>]+>", " ", z.read(n)[:5 * 1024 * 1024].decode("utf-8", "ignore")))
                return " ".join(out)
        if ext == "pdf":
            from pypdf import PdfReader
            r = PdfReader(io.BytesIO(data))
            return " ".join((p.extract_text() or "") for p in r.pages[:200])
    except Exception:
        return ""
    return ""


def dlp_scan(name, data):
    """Labels for sensitive data found in a file, for example ['Aadhaar number x2', 'PAN x1']."""
    text = extract_text(name, data)
    if not text:
        return []
    found = []
    aad = {re.sub(r"\D", "", m) for m in re.findall(r"(?<!\d)[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}(?!\d)", text)}
    aad = [a for a in aad if verhoeff_ok(a)]
    if aad:
        found.append(f"Aadhaar number x{len(aad)}")
    pan = set(re.findall(r"\b[A-Z]{3}[PCHFATBLJG][A-Z]\d{4}[A-Z]\b", text))
    if pan:
        found.append(f"PAN x{len(pan)}")
    cards = {re.sub(r"\D", "", m) for m in re.findall(r"(?<!\d)[3-6]\d{3}(?:[ -]?\d{4}){2}[ -]?\d{1,7}(?!\d)", text)}
    cards = [c for c in cards if 13 <= len(c) <= 19 and luhn_ok(c)]
    if cards:
        found.append(f"Payment card number x{len(cards)}")
    if re.search(r"\b[A-Z]{4}0[A-Z0-9]{6}\b", text) and re.search(r"(?i)\b(a/?c|account)\s*(no|number)?\b", text):
        found.append("Bank account details")
    if re.search(r"(?i)\b(password|passwd|pwd|secret|api[_ -]?key)\s*[:=]\s*\S{4,}", text):
        found.append("Passwords or keys")
    return found


def dlp_labels(f, mk):
    if not f["dlp_enc"]:
        return []
    try:
        return json.loads(aes_decrypt(mk, f["dlp_enc"], b"dlp|" + f["id"].encode()))
    except Exception:
        return []


def set_dlp(fid, mk, labels):
    db().execute("UPDATE files SET dlp_enc=? WHERE id=?",
                 (aes_encrypt(mk, json.dumps(labels).encode(), b"dlp|" + fid.encode()) if labels else None, fid))
    db().commit()


# ------------------------------------------------------------------------ watermarked copies
WATERMARK_EXT = ("pdf", "png", "jpg", "jpeg")


def watermark(name, data, stamp):
    ext = name.rsplit(".", 1)[-1].lower()
    if ext in ("png", "jpg", "jpeg"):
        from PIL import Image, ImageDraw, ImageFont
        img = Image.open(io.BytesIO(data))
        img.load()
        base = img.convert("RGBA")
        w, h = base.size
        size = max(14, min(w, h) // 22)
        try:
            font = ImageFont.truetype("arial.ttf", size)
        except Exception:
            try:
                font = ImageFont.load_default(size=size)
            except TypeError:
                font = ImageFont.load_default()
        side = int((w * w + h * h) ** 0.5) + size * 4
        layer = Image.new("RGBA", (side, side), (0, 0, 0, 0))
        dr = ImageDraw.Draw(layer)
        step_y, text = size * 5, ("   " + stamp + "   ") * 6
        for y in range(0, side, step_y):
            dr.text((-(y % (size * 9)), y), text, font=font, fill=(255, 255, 255, 110), stroke_width=max(1, size // 14),
                    stroke_fill=(0, 0, 0, 110))
        layer = layer.rotate(30, resample=Image.BICUBIC)
        left, top = (side - w) // 2, (side - h) // 2
        out_img = Image.alpha_composite(base, layer.crop((left, top, left + w, top + h)))
        buf = io.BytesIO()
        if ext == "png":
            out_img.save(buf, "PNG")
        else:
            out_img.convert("RGB").save(buf, "JPEG", quality=92)
        return buf.getvalue()
    from pypdf import PdfReader, PdfWriter
    from reportlab.pdfgen import canvas
    reader = PdfReader(io.BytesIO(data))
    if reader.is_encrypted:
        raise ValueError("This PDF is password-protected, so it cannot be watermarked.")
    writer = PdfWriter()
    for pg in reader.pages:
        w, h = float(pg.mediabox.width), float(pg.mediabox.height)
        ob = io.BytesIO()
        c = canvas.Canvas(ob, pagesize=(w, h))
        c.setFillColorRGB(0.5, 0.5, 0.5)
        c.setFillAlpha(0.22)
        c.setFont("Helvetica-Bold", 16)
        c.translate(w / 2, h / 2)
        c.rotate(30)
        span = int(max(w, h) * 1.5)
        for y in range(-span, span, 90):
            c.drawCentredString(0, y, ("     " + stamp + "     ") * 3)
        c.save()
        ob.seek(0)
        pg.merge_page(PdfReader(ob).pages[0])
        writer.add_page(pg)
    out = io.BytesIO()
    writer.write(out)
    return out.getvalue()


@app.route("/download/<fid>/watermark")
@login_required()
def download_watermarked(fid):
    f = owned_file(fid)
    if f["is_decoy"]:
        return trip_decoy(f, "watermark")
    mk = master_key()
    name = fname(f, mk)
    if not name.lower().endswith(WATERMARK_EXT):
        flash("Watermarked copies work for PDF, PNG and JPG files.")
        return redirect(url_for("dashboard"))
    try:
        data = read_file(f, mk)
    except (InvalidTag, OSError):
        audit(f"integrity_failure:{fid}", g.user["id"])
        abort(500)
    stamp = f"{g.user['username']} - {datetime.now():%Y-%m-%d %H:%M} - SecureVault"
    try:
        marked = watermark(name, data, stamp)
    except ImportError:
        flash("Watermarking needs the Pillow, pypdf and reportlab packages. Run start.bat again to install them.")
        return redirect(url_for("dashboard"))
    except Exception as e:
        flash(str(e) if isinstance(e, ValueError) else "This file could not be watermarked.")
        return redirect(url_for("dashboard"))
    audit(f"download:{fid}:watermarked", g.user["id"])
    stem, _, ext = name.rpartition(".")
    return send_file(io.BytesIO(marked), download_name=f"{stem}-watermarked.{ext}", as_attachment=True)


# ------------------------------------------------------------------------------ key rotation
def rotate_keys_view():
    """New master key and new per-file keys; every file re-encrypted. Atomic: new blobs first, one DB transaction, then cleanup."""
    u, uid, d = g.user, g.user["id"], db()
    if not pw_ok(u["pw_hash"], request.form.get("password", "")):
        audit("reauth_fail", uid)
        flash("Password is not correct. Nothing was changed.")
        return redirect(url_for("security"))
    old, new = master_key(), secrets.token_bytes(32)
    rows = d.execute("SELECT * FROM files WHERE user_id=?", (uid,)).fetchall()
    staged, written = [], []
    try:
        for f in rows:
            fid = f["id"]
            fkey = aes_decrypt(old, f["wrapped_key"], fid.encode())
            with open(blob_path(f), "rb") as h:
                data = blob_decrypt(f["cipher"], fkey, h.read(), fid.encode())
            nk, nb = secrets.token_bytes(32), f"{fid}-r{secrets.token_hex(4)}"
            with open(os.path.join(BLOBS, nb), "wb") as h:
                h.write(blob_encrypt(f["cipher"], nk, data, fid.encode()))   # keep the algorithm the owner chose
            written.append(nb)
            nm = fname(f, old)
            dlp = aes_decrypt(old, f["dlp_enc"], b"dlp|" + fid.encode()) if f["dlp_enc"] else None
            staged.append((aes_encrypt(new, nk, fid.encode()), nb, aes_encrypt(new, nm.encode(), b"name|" + fid.encode()),
                           name_tag(new, nm), aes_encrypt(new, dlp, b"dlp|" + fid.encode()) if dlp else None, fid))
    except (InvalidTag, OSError):
        for nb in written:
            wipe(os.path.join(BLOBS, nb))
        flash("A file failed its integrity check, so nothing was changed. Run Verify on your files to find it.")
        return redirect(url_for("security"))

    def rewrap(blob, aad):
        return aes_encrypt(new, aes_decrypt(old, blob, aad), aad) if blob else None
    salt = secrets.token_bytes(16)
    nshares = d.execute("SELECT COUNT(*) FROM shares WHERE user_id=?", (uid,)).fetchone()[0]
    with d:                                                   # one transaction: all of it or none of it
        d.executemany("UPDATE files SET wrapped_key=?, blob=?, name_enc=?, name='', name_tag=?, dlp_enc=? WHERE id=?", staged)
        d.execute("UPDATE users SET kdf_salt=?, wrapped_mk=?, totp_secret_enc=?, email_enc=?, sign_key_enc=?, "
                  "rk_wrapped_mk=NULL, rk_salt=NULL, rk_created=NULL WHERE id=?",
                  (salt, aes_encrypt(derive_kek(request.form["password"], salt), new, b"mk"),
                   rewrap(u["totp_secret_enc"], b"totp"), rewrap(u["email_enc"], b"email"), rewrap(u["sign_key_enc"], b"sign"), uid))
        d.execute("DELETE FROM shares WHERE user_id=?", (uid,))
        d.execute("DELETE FROM sessions WHERE user_id=? AND token_hash!=?", (uid, g.sess["token_hash"]))
        d.execute("UPDATE sessions SET mk_enc=? WHERE token_hash=?", (aes_encrypt(session_key(g.token), new), g.sess["token_hash"]))
    for f in rows:                                            # old ciphertext is now useless; overwrite and remove it
        wipe(blob_path(f))
    rkey = new_recovery_key(uid, new)
    audit(f"keys_rotated:{len(rows)}", uid)
    return page("""<a href="/security">&larr; Back</a><div class=card><h2>Encryption keys rotated</h2>
      <p>A new master key was created and all {{n}} stored file(s), including old versions and the recycle bin, were
      re-encrypted with new file keys. The old keys no longer open anything.</p>
      <ul><li>Other sessions were signed out.</li><li>{{shares}} share link(s) stopped working; create new ones if needed.</li>
      <li>Your old recovery key no longer works.</li></ul>""" + RK_BOX + "</div>", n=len(rows), shares=nshares, rkey=rkey)


# --------------------------------------------------------------------- scheduled backups
def _backup_secret_key():
    return hmac.new(PEPPER, b"backup-passphrase", hashlib.sha256).digest()


def build_backup(out_path, passphrase):
    """Same encrypted format as Admin console > Encrypted backup, written straight to a file."""
    stem = os.path.join(TMP, uuid.uuid4().hex)
    try:
        snap, src = sqlite3.connect(stem + ".db"), sqlite3.connect(DB)
        src.backup(snap)
        src.close()
        snap.execute("DELETE FROM sessions")
        snap.commit()
        snap.close()
        with zipfile.ZipFile(stem + ".zip", "w", zipfile.ZIP_STORED) as z:
            z.write(stem + ".db", "vault.db")
            z.write(PEPPER_FILE, ".pepper")
            for name in os.listdir(BLOBS):
                if re.fullmatch(r"[0-9a-f]{32}(-r[0-9a-f]{8})?", name):
                    z.write(os.path.join(BLOBS, name), "blobs/" + name)
        salt = secrets.token_bytes(16)
        key = AESGCM(backup_key(passphrase, salt))
        part = out_path + ".part"
        with open(stem + ".zip", "rb") as f, open(part, "wb") as out:
            out.write(BACKUP_MAGIC + salt)
            i, chunk = 0, f.read(BACKUP_CHUNK)
            while True:
                nxt = f.read(BACKUP_CHUNK)
                nonce = secrets.token_bytes(12)
                ct = key.encrypt(nonce, chunk, struct.pack(">QB", i, 0 if nxt else 1))
                out.write(struct.pack(">I", len(ct)) + nonce + ct)
                if not nxt:
                    break
                i, chunk = i + 1, nxt
        os.replace(part, out_path)
    finally:
        wipe(stem + ".db")
        wipe(stem + ".zip")


def run_scheduled_backup(force=False):
    """Returns a status line. Runs when due (or when forced) and keeps only the newest N backups."""
    folder, every = get_setting("backup_dir"), int(get_setting("backup_hours") or 0)
    if not folder or not every or not get_setting("backup_pass"):
        return "Scheduled backups are not set up."
    last = float(get_setting("backup_last") or 0)
    if not force and time.time() - last < every * 3600:
        return "Not due yet."
    try:
        pw = aes_decrypt(_backup_secret_key(), base64.b64decode(get_setting("backup_pass")), b"backup").decode()
        if not os.path.isdir(folder):
            raise OSError(f"the folder {folder} is not available (is the drive plugged in?)")
        path = os.path.join(folder, f"securevault-{datetime.now():%Y%m%d-%H%M%S}.svbak")
        build_backup(path, pw)
        keep = max(1, int(get_setting("backup_keep") or 7))
        old = sorted(n for n in os.listdir(folder) if re.fullmatch(r"securevault-\d{8}-\d{6}\.svbak", n))
        for n in old[:-keep]:
            os.remove(os.path.join(folder, n))
        status = f"OK: {os.path.basename(path)} ({os.path.getsize(path) // 1024} KB)"
        audit("backup_auto:ok")
    except Exception as e:
        status = f"FAILED: {e}"
        audit("backup_auto:failed")
        raise_alert("Scheduled backup failed", "alert", str(e)[:200], None, None)
    set_setting("backup_last", str(time.time()))
    set_setting("backup_status", f"{fmt_ts(time.time())} - {status}")
    return status


def start_background_jobs():
    """Hourly: retention, code integrity check and scheduled backups. Runs inside the server process."""
    def loop():
        while True:
            try:
                with app.test_request_context("/", environ_base={"REMOTE_ADDR": "127.0.0.1"}):
                    maintenance(force=True)
                    code_integrity_check()
                    run_scheduled_backup()
            except Exception as e:
                print(f"  [background check] {type(e).__name__}: {e}", flush=True)
            time.sleep(600)
    threading.Thread(target=loop, daemon=True).start()


# ------------------------------------------------------------------- sign-in policy
def login_hours():
    """(start, end) minutes after midnight, or None when sign-in is allowed at any time."""
    m = re.fullmatch(r"(\d\d):(\d\d)-(\d\d):(\d\d)", get_setting("login_hours") or "")
    if not m:
        return None
    a, b, c, e = map(int, m.groups())
    return a * 60 + b, c * 60 + e


def outside_hours(user):
    hrs = login_hours()
    if not hrs or user["role"] == "admin":                    # administrators are never locked out by the clock
        return False
    now = datetime.now().hour * 60 + datetime.now().minute
    start, end = hrs
    return not (start <= now < end if start <= end else now >= start or now < end)


def enforce_session_limit(uid, keep_token_hash):
    n = int(get_setting("max_sessions") or 0)
    if n > 0:
        extra = db().execute("SELECT token_hash FROM sessions WHERE user_id=? AND stage='full' AND token_hash!=? "
                             "ORDER BY last_seen DESC LIMIT -1 OFFSET ?", (uid, keep_token_hash, n - 1)).fetchall()
        for r in extra:
            db().execute("DELETE FROM sessions WHERE token_hash=?", (r["token_hash"],))
        if extra:
            db().commit()
            audit(f"session_limit:{len(extra)}", uid)


# ------------------------------------------------------------- proof-of-work slow-down puzzle
POW_BITS = 16                                                  # about 65,000 hashes: a second or two in a browser


def pow_needed():
    return db().execute("SELECT COUNT(*) FROM ids_events WHERE kind='login_fail' AND ip=? AND ts>?",
                        (client_ip(), time.time() - 900)).fetchone()[0] >= 3


def pow_challenge():
    ts, nonce = int(time.time()), secrets.token_hex(8)
    sig = hmac.new(PEPPER, f"pow|{ts}|{nonce}|{client_ip()}".encode(), hashlib.sha256).hexdigest()[:24]
    return f"{ts}.{nonce}.{sig}"


def pow_verify(ch, sol):
    try:
        ts, nonce, sig = ch.split(".")
        good = hmac.new(PEPPER, f"pow|{ts}|{nonce}|{client_ip()}".encode(), hashlib.sha256).hexdigest()[:24]
        if not hmac.compare_digest(sig, good) or time.time() - int(ts) > 300 or len(sol) > 20:
            return False
        h = hashlib.sha256(f"{ch}:{sol}".encode()).digest()
        if int.from_bytes(h[:4], "big") >> (32 - POW_BITS):
            return False
        if db().execute("SELECT 1 FROM ratelimit WHERE key=?", ("pow:" + ch,)).fetchone():
            return False                                     # each puzzle works once
        db().execute("INSERT INTO ratelimit VALUES(?,?)", ("pow:" + ch, time.time()))
        db().commit()
        return True
    except Exception:
        return False


# ----------------------------------------------------------------------- security score
def security_score(u):
    uid, d = u["id"], db()
    has_pk = d.execute("SELECT 1 FROM passkeys WHERE user_id=?", (uid,)).fetchone()
    codes = d.execute("SELECT COUNT(*) FROM recovery_codes WHERE user_id=? AND used=0", (uid,)).fetchone()[0]
    decoys = d.execute("SELECT COUNT(*) FROM files WHERE user_id=? AND is_decoy=1", (uid,)).fetchone()[0]
    open_al = d.execute("SELECT COUNT(*) FROM alerts WHERE user_id=? AND status='open'", (uid,)).fetchone()[0]
    sess = d.execute("SELECT COUNT(*) FROM sessions WHERE user_id=? AND stage='full'", (uid,)).fetchone()[0]
    items = [
        ("Phishing-proof sign-in (passkey)", 20, bool(has_pk), "/security", "Add a passkey"),
        ("Authenticator app", 15, bool(u["totp_secret_enc"]), "/security", "Uses emailed codes only"),
        ("Recovery key created", 20, bool(u["rk_created"]), "/security#recovery-key", "Create a recovery key"),
        ("Email address confirmed", 10, bool(u["email_ok"]), "/security", "Confirm an email address"),
        ("At least 3 recovery codes left", 10, codes >= 3, "/security", "Generate new recovery codes"),
        ("Decoy files planted", 10, decoys > 0, "/security", "Plant decoy files"),
        ("No open alerts on the account", 10, open_al == 0, "/security", "Review the alerts at the top of this page"),
        ("Signed in on 2 devices or fewer", 5, sess <= 2, "/security", "Sign out other sessions"),
    ]
    if u["role"] == "admin":
        items.append(("Automatic backups switched on", 10, bool(get_setting("backup_dir") and get_setting("backup_pass")),
                      "/admin/policy", "Set up scheduled backups"))
    total = sum(i[1] for i in items)
    return round(100 * sum(i[1] for i in items if i[2]) / total), items


SCORE_CARD = """<div class=card><h2>Account security score</h2>
  <div style="display:flex;align-items:center;gap:14px"><div style="font:bold 34px Tahoma">{{score[0]}}<small>/100</small></div>
  <div style="flex:1;height:18px;background:#fff;border:2px solid;border-color:#808080 #fff #fff #808080">
  <div style="height:100%;width:{{score[0]}}%;background:{{ '#1d6b2c' if score[0] >= 80 else '#8a5a00' if score[0] >= 50 else '#a01818' }}"></div></div></div>
  <table>{% for it in score[1] %}<tr><td>{{ '&#9989;'|safe if it[2] else '&#10060;'|safe }}</td><td>{{it[0]}}</td><td>{{it[1]}} pts</td>
  <td>{% if not it[2] %}<a href="{{it[3]}}">{{it[4]}}</a>{% endif %}</td></tr>{% endfor %}</table></div>"""


# ----------------------------------------------------------------- admin: security policy page
@app.route("/admin/policy", methods=["GET", "POST"])
@admin_required
def admin_policy():
    if request.method == "POST":
        r = need_fresh("/admin/policy")
        if r:
            return r
        act = request.form.get("action")
        if act == "signin":
            hrs, mx = request.form.get("hours", "").strip(), request.form.get("max_sessions", "").strip()
            if hrs and not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d-([01]\d|2[0-3]):[0-5]\d", hrs):
                flash("Write sign-in hours like 06:00-23:00, or leave the box empty.")
            elif mx and not (mx.isdigit() and 1 <= int(mx) <= 20):
                flash("Maximum sessions must be a number from 1 to 20, or empty.")
            else:
                set_setting("login_hours", hrs)
                set_setting("max_sessions", mx)
                audit("policy_changed:signin", g.user["id"])
                flash("Sign-in policy saved.")
        elif act == "alerts":
            to = request.form.get("alert_email", "").strip()
            if to and not EMAIL_RULE.match(to):
                flash("Enter a valid email address, or leave it empty to stop alert emails.")
            else:
                set_setting("alert_email", to)
                audit("policy_changed:alert_email", g.user["id"])
                flash("Alert emails will go to " + to if to else "Alert emails switched off.")
        elif act == "backup":
            folder, pw = request.form.get("folder", "").strip(), request.form.get("passphrase", "")
            hours, keep = request.form.get("hours", "24"), request.form.get("keep", "7")
            if not folder:
                for k in ("backup_dir", "backup_pass", "backup_hours"):
                    set_setting(k, "")
                flash("Scheduled backups switched off.")
            elif not os.path.isabs(folder) or not os.path.isdir(folder):
                flash("That folder does not exist. Plug in the drive and give the full path, for example E:\\VaultBackups")
            elif os.path.abspath(folder).lower().startswith(os.path.abspath(DATA).lower()):
                flash("Choose a folder outside the vault's data folder, ideally on a USB or other drive.")
            elif not hours.isdigit() or not 1 <= int(hours) <= 168 or not keep.isdigit() or not 1 <= int(keep) <= 60:
                flash("Backups can run every 1 to 168 hours and keep 1 to 60 copies.")
            elif not pw and not get_setting("backup_pass"):
                flash("Choose a backup passphrase (12+ characters). You will need it to restore.")
            elif pw and (len(pw) < 12 or pw != request.form.get("confirm")):
                flash("The passphrase needs 12 or more characters and both entries must match.")
            else:
                set_setting("backup_dir", folder)
                set_setting("backup_hours", hours)
                set_setting("backup_keep", keep)
                if pw:
                    set_setting("backup_pass", base64.b64encode(aes_encrypt(_backup_secret_key(), pw.encode(), b"backup")).decode())
                audit("policy_changed:backup", g.user["id"])
                flash("Scheduled backups saved. Status: " + run_scheduled_backup(force=True))
        elif act == "backup_now":
            flash("Backup: " + run_scheduled_backup(force=True))
        elif act == "accept_code":
            set_code_baseline()
            set_setting("code_alerted", "")
            audit("code_baseline_accepted", g.user["id"])
            flash("The current program files are now the trusted version.")
        return redirect(url_for("admin_policy"))
    changed = code_changes()
    return page("""<a href="/admin">&larr; Back to admin console</a>
      <div class=card><h2>Program integrity</h2>
      {% if changed %}<p><span class="sev alert">CHANGED</span> These files differ from the trusted version: <b>{{changed|join(', ')}}</b>.
      If you just installed an update, accept it. If not, someone may have tampered with the vault.</p>
      <form method=post><input type=hidden name=csrf value="{{csrf}}"><button name=action value=accept_code>Accept the current files as trusted</button></form>
      {% else %}<p><span class="sev ok">OK</span> All {{nfiles}} program files match the trusted version (SHA-256, checked hourly).</p>{% endif %}</div>
      <div class=card><h2>Sign-in policy</h2><form method=post><input type=hidden name=csrf value="{{csrf}}">
      <div class=grid><label>Allowed sign-in hours for users (empty = any time)<input name=hours value="{{hours}}" placeholder="06:00-23:00"></label>
      <label>Maximum devices signed in at once per user (empty = no limit)<input name=max_sessions value="{{maxs}}" placeholder="2"></label></div>
      <button name=action value=signin>Save sign-in policy</button>
      <p class=muted>Administrators can always sign in, so this can never lock you out. When the device limit is reached, the
      device that was used least recently is signed out.</p></form></div>
      <div class=card><h2>Alert emails</h2><form method=post><input type=hidden name=csrf value="{{csrf}}">
      <label>Send an email for every alert-level event to<input type=email name=alert_email value="{{alert_email}}" placeholder="you@example.com"></label>
      <button name=action value=alerts>Save</button>{% if not mail_on %} <span class=muted>Email sending is not set up yet
      (Admin console &rarr; Email for one-time codes).</span>{% endif %}</form></div>
      <div class=card><h2>Scheduled backups</h2><p>Status: <b>{{status or 'never run'}}</b></p>
      <form method=post><input type=hidden name=csrf value="{{csrf}}">
      <label>Backup folder (best on a USB drive you unplug)<input name=folder value="{{folder}}" placeholder="E:\\VaultBackups"></label>
      <div class=grid><label>Every how many hours<input type=number name=hours value="{{bhours or 24}}" min=1 max=168></label>
      <label>Copies to keep<input type=number name=keep value="{{keep or 7}}" min=1 max=60></label>
      <label>Backup passphrase{{ ' (saved - leave empty to keep it)' if has_pw }}<input type=password name=passphrase autocomplete=new-password></label>
      <label>Repeat passphrase<input type=password name=confirm autocomplete=new-password></label></div>
      <button name=action value=backup>Save and back up now</button> {% if folder %}<button name=action value=backup_now>Back up now</button>{% endif %}
      <p class=muted>Backups use the same encryption as the manual backup and restore with restore.bat and the passphrase.
      The passphrase is kept encrypted on this laptop so backups can run unattended: a stolen USB drive alone cannot be opened.
      Leave the folder empty and save to switch scheduled backups off.</p></form></div>""",
                changed=changed, nfiles=len(CODE_FILES), csrf=g.sess["csrf"], hours=get_setting("login_hours"),
                maxs=get_setting("max_sessions"), alert_email=get_setting("alert_email"), mail_on=bool(mail_cfg()),
                status=get_setting("backup_status"), folder=get_setting("backup_dir"), bhours=get_setting("backup_hours"),
                keep=get_setting("backup_keep"), has_pw=bool(get_setting("backup_pass")))


# ------------------------------------------------------------------ admin: security dashboard
def svg_bars(series, labels, colors, height=150):
    """Stacked bar chart as inline SVG (no scripts needed)."""
    n, w = len(labels), 640
    bw = (w - 40) / max(n, 1)
    totals = [sum(s[i] for s in series.values()) for i in range(n)]
    top = max(totals + [1])
    out = [f'<svg viewBox="0 0 {w} {height + 30}" style="width:100%;background:#fff;border:2px solid;border-color:#808080 #fff #fff #808080" role=img>']
    for frac in (0.5, 1.0):
        y = height - frac * (height - 10)
        out.append(f'<line x1=36 x2={w} y1={y:.0f} y2={y:.0f} stroke="#e0e0e0"/><text x=2 y={y + 4:.0f} font-size=10>{int(top * frac)}</text>')
    for i in range(n):
        y = height
        for key, vals in series.items():
            hgt = vals[i] / top * (height - 10)
            if hgt:
                out.append(f'<rect x={40 + i * bw + 2:.1f} y={y - hgt:.1f} width={bw - 4:.1f} height={hgt:.1f} fill="{colors[key]}"><title>{key}: {vals[i]}</title></rect>')
            y -= hgt
        if n <= 14 or i % 2 == 0:
            out.append(f'<text x={40 + i * bw + bw / 2:.1f} y={height + 16} font-size=10 text-anchor=middle>{labels[i]}</text>')
    out.append("</svg>")
    return "".join(out)


@app.route("/admin/dashboard")
@admin_required
def admin_dashboard():
    d, days = db(), 14
    start = datetime.now().replace(hour=0, minute=0, second=0, microsecond=0) - timedelta(days=days - 1)
    labels = [(start + timedelta(days=i)).strftime("%d %b") for i in range(days)]
    sev = {k: [0] * days for k in ("info", "warning", "alert", "blocked")}
    for r in d.execute("SELECT ts, severity FROM audit WHERE ts>=?", (start.timestamp(),)):
        i = int((r["ts"] - start.timestamp()) // 86400)
        if 0 <= i < days and r["severity"] in sev:
            sev[r["severity"]][i] += 1
    colors = {"info": "#1f3a8f", "warning": "#b07a10", "alert": "#a01818", "blocked": "#5a2a8a"}
    chart = svg_bars(sev, labels, colors)
    fails = {"failed sign-ins": [0] * days}
    for r in d.execute("SELECT ts FROM audit WHERE ts>=? AND (event LIKE 'login_fail%' OR event LIKE 'mfa_fail%' OR event LIKE 'recovery_fail%')",
                       (start.timestamp(),)):
        i = int((r["ts"] - start.timestamp()) // 86400)
        if 0 <= i < days:
            fails["failed sign-ins"][i] += 1
    chart2 = svg_bars(fails, labels, {"failed sign-ins": "#a01818"}, 110)
    since = time.time() - days * 86400

    def top(sql_, args=()):
        return d.execute(sql_, args).fetchall()
    waf = top("SELECT substr(event, 11, instr(substr(event, 11), ':') - 1) k, COUNT(*) n FROM audit WHERE event LIKE 'waf_block:%' AND ts>? GROUP BY k ORDER BY n DESC", (since,))
    honey = top("SELECT substr(event, 10) k, COUNT(*) n FROM audit WHERE event LIKE 'honeypot:%' AND ts>? GROUP BY k ORDER BY n DESC LIMIT 8", (since,))
    rules = top("SELECT rule k, COUNT(*) n FROM alerts WHERE ts>? GROUP BY rule ORDER BY n DESC", (since,))
    srcs = top("SELECT ip k, COUNT(*) n FROM audit WHERE severity IN ('blocked','alert','warning') AND ts>? GROUP BY ip ORDER BY n DESC LIMIT 8", (since,))
    rejected = top("SELECT substr(event, 17) k, COUNT(*) n FROM audit WHERE event LIKE 'upload_rejected:%' AND ts>? GROUP BY k ORDER BY n DESC", (since,))
    kpi = {"Open alerts": d.execute("SELECT COUNT(*) FROM alerts WHERE status='open'").fetchone()[0],
           "Banned addresses": d.execute("SELECT COUNT(*) FROM bans WHERE until>?", (time.time(),)).fetchone()[0],
           "Blocked requests (14 days)": sum(sev["blocked"]), "Alert events (14 days)": sum(sev["alert"]),
           "Active sessions": d.execute("SELECT COUNT(*) FROM sessions WHERE stage='full'").fetchone()[0],
           "Users": d.execute("SELECT COUNT(*) FROM users WHERE deleted=0").fetchone()[0]}
    return page("""<a href="/admin">&larr; Back to admin console</a>
      <div class=card><h2>Security dashboard (last 14 days)</h2><div class=grid style="grid-template-columns:repeat(3,1fr)">
      {% for k, v in kpi.items() %}<div style="background:#fff;border:2px solid;border-color:#808080 #fff #fff #808080;padding:8px;margin:4px 0">
      <div class=muted>{{k}}</div><div style="font:bold 24px Tahoma">{{v}}</div></div>{% endfor %}</div></div>
      <div class=card><h2>Security events per day</h2>{{chart|safe}}<p class=muted>{% for k, c in colors.items() %}
      <span style="display:inline-block;width:10px;height:10px;background:{{c}}"></span> {{k}} &nbsp; {% endfor %}</p></div>
      <div class=card><h2>Failed sign-ins per day</h2>{{chart2|safe}}</div>
      <div class=grid>{% for title, rows in tables %}<div class=card><h2>{{title}}</h2>{% if rows %}<table>
      {% for r in rows %}<tr><td>{{r.k}}</td><td style="text-align:right">{{r.n}}</td></tr>{% endfor %}</table>
      {% else %}<p class=muted>None.</p>{% endif %}</div>{% endfor %}</div>""",
                kpi=kpi, chart=chart, chart2=chart2, colors=colors,
                tables=[("Alerts by rule", rules), ("Firewall blocks by rule", waf), ("Honeypot pages requested", honey),
                        ("Rejected uploads by reason", rejected), ("Busiest suspicious sources", srcs)])


# =====================================================================================
#  Reports: STRIDE threat model, risk register, compliance mapping, scan results
# =====================================================================================
STRIDE = [
    ("S", "Spoofing", "Someone signs in as you: stolen or guessed password, phishing page, replayed code, stolen session cookie.",
     "Argon2id passwords with breach and weak-password checks; mandatory second factor; passkeys bound to the site address; "
     "one-use authenticator codes; lockout, rate limits and proof-of-work puzzle; random session tokens stored only as hashes; "
     "__Host-, HttpOnly, Secure, SameSite=Strict cookies; new-device alerts."),
    ("T", "Tampering", "Files, the database, the audit log or the program itself are changed on disk or in transit.",
     "TLS 1.2+; AES-256-GCM authenticated encryption; SHA-256 digests and ECDSA signatures (Verify); hash-chained audit log; "
     "program integrity monitor; CSRF tokens; web application firewall; version history."),
    ("R", "Repudiation", "Someone denies having uploaded, downloaded, shared or deleted a file.",
     "Every action is in the hash-chained audit log with time, account and address; uploads are signed with the owner's key; "
     "watermarked copies carry the downloader's name; logs kept 365 days."),
    ("I", "Information disclosure", "Files or personal data are read by someone who should not see them.",
     "Per-file keys wrapped by a key only the password or recovery key unlocks; encrypted file names and email addresses; "
     "admins cannot decrypt; ownership checks; DLP labels; password-protected share links for sensitive files; masked addresses in logs."),
    ("D", "Denial of service", "The vault or the files become unusable: request floods, huge uploads, ransomware, disk loss.",
     "Rate limits, bans and allowlist; 100 MB upload cap and zip-bomb check; recycle bin and versions; encrypted manual and "
     "scheduled backups to an unplugged drive; restore tool."),
    ("E", "Elevation of privilege", "A normal user gains admin powers or reaches another user's data.",
     "Role checks on every admin page; separation of duties (admins cannot read files); re-confirmation for sensitive actions; "
     "parameterised SQL; firewall rules for injection; upload inspection, signature rules and Defender scan."),
]

# (id, risk, likelihood, impact, controls, residual likelihood, residual impact)
RISKS = [
    ("R1", "Password guessing / brute force on sign-in", 4, 4, "Lockout, rate limits, bans, proof-of-work, Argon2id, MFA", 1, 4),
    ("R2", "Phished or reused password", 4, 5, "Mandatory MFA, passkeys, breach check, new-device and MFA-failure alerts", 2, 4),
    ("R3", "Ransomware encrypts the laptop's files", 3, 5, "Versions, recycle bin, integrity alerts, scheduled offline backups", 2, 3),
    ("R4", "Laptop stolen or disk copied", 3, 5, "Everything encrypted; keys need the password; names and emails encrypted", 1, 3),
    ("R5", "Malware uploaded and shared", 3, 4, "Type checks, signature rules, Defender scan, macro and zip-bomb checks", 1, 3),
    ("R6", "Web attacks (SQL injection, XSS, CSRF)", 3, 4, "Parameterised SQL, auto-escaping templates, CSP, CSRF tokens, firewall rules", 1, 3),
    ("R7", "Insider admin reads users' files", 2, 5, "Separation of duties: admins hold no keys; audit log; DLP labels", 1, 2),
    ("R8", "Sensitive personal data leaks via sharing", 3, 4, "DLP labels, password-only links for sensitive files, expiry and download limits", 2, 3),
    ("R9", "Forgotten password locks the owner out", 3, 4, "Recovery key + second factor reset, recovery codes", 1, 3),
    ("R10", "Logs edited to hide an attack", 2, 4, "Hash-chained log, verify button, exports, alert emails", 1, 2),
    ("R11", "Program files tampered with", 2, 5, "SHA-256 integrity monitor with keyed baseline, hourly checks, alerts", 1, 3),
    ("R12", "Email account hijack used for codes", 2, 4, "Email codes optional and labelled weaker; passkey or app recommended", 2, 3),
    ("R13", "Vulnerable third-party library", 3, 3, "pip-audit and SBOM via security-scan.bat; pinned minimum versions", 2, 2),
]

COMPLIANCE = [
    ("DPDP Act 2023, s.5-6: notice and consent", "Privacy notice shown at sign-up; consent recorded with notice version; asked again when the notice changes.", "Met"),
    ("DPDP Act 2023, s.8(5) and Rule 6: reasonable security safeguards (encryption, access control, logs, backups)",
     "AES-256-GCM, MFA, role checks, hash-chained audit log, encrypted backups, monitoring and alerts.", "Met"),
    ("DPDP Act 2023, s.8(6) and Rule 7: breach intimation (Board within 72 hours, affected people without delay)",
     "Alerts, alert emails and exportable logs give the facts needed. The notification itself is a manual step for the operator.", "Partly"),
    ("DPDP Rules 2025, Rule 8(3): keep logs for at least one year, then erase",
     "Audit log kept 365 days, then deleted automatically (also covers CERT-In's 180 days).", "Met"),
    ("DPDP Act 2023, s.8(7): erase data when the purpose is served", "Delete my account erases files, keys and contact details; recycle bin emptied after 30 days.", "Met"),
    ("DPDP Act 2023, s.11-12: access, correction and erasure", "Export my data (ZIP), change password and re-upload files, Delete my account.", "Met"),
    ("DPDP Act 2023, s.13: grievance redressal", "Privacy notice names the administrator as the contact. No ticketing system.", "Partly"),
    ("IT Act 2000, s.43A and SPDI Rules 2011: reasonable security practices for sensitive data",
     "Documented controls on these pages; passwords and financial details are only ever stored hashed or encrypted.", "Met"),
    ("IT Act 2000, s.72A: no disclosure of personal information without consent", "Administrators cannot decrypt files; nothing is shared with third parties.", "Met"),
    ("CERT-In Directions 2022: report incidents within 6 hours", "Alert emails reach the administrator within minutes; reporting to CERT-In is manual.", "Partly"),
    ("CERT-In Directions 2022: keep ICT logs for 180 days", "Logs kept 365 days on this laptop (in India).", "Met"),
    ("CERT-In Directions 2022: synchronise clocks to NIC/NPL time servers",
     "Uses the Windows clock. Point Windows Time at an NIC or NPL NTP server to comply fully.", "Partly"),
]

OWASP = [
    ("A01 Broken Access Control", "Ownership check on every file request, role checks, separation of duties"),
    ("A02 Cryptographic Failures", "TLS 1.2+, AES-256-GCM, Argon2id, ECDSA, keys never stored in clear"),
    ("A03 Injection", "Parameterised SQL everywhere, auto-escaped templates, firewall rules"),
    ("A04 Insecure Design", "Threat model and risk register on these pages; zero-knowledge key design"),
    ("A05 Security Misconfiguration", "Security headers, CSP, no debug mode, local-only by default"),
    ("A06 Vulnerable Components", "pip-audit and SBOM via security-scan.bat"),
    ("A07 Identification and Authentication Failures", "MFA, passkeys, lockout, breach check, session expiry"),
    ("A08 Software and Data Integrity Failures", "Program integrity monitor, signed uploads, authenticated backups"),
    ("A09 Logging and Monitoring Failures", "Hash-chained audit log, intrusion detection, alerts and alert emails"),
    ("A10 Server-Side Request Forgery", "The vault never fetches user-supplied addresses"),
]

REPORTS_DIR = os.path.join(BASE, "reports")
SCAN_FILES = [("bandit.txt", "Bandit: Python code security checks"), ("semgrep.txt", "Semgrep: code pattern scan (OWASP rules)"),
              ("pip-audit.txt", "pip-audit: known vulnerabilities in libraries"), ("sbom.json", "SBOM: software bill of materials (CycloneDX)")]

REPORT_NAV = """<a href="/dashboard">&larr; Back</a><nav style="margin-top:10px"><b>Reports:</b>
  <a href="/reports/threats">Threat model (STRIDE)</a><a href="/reports/risks">Risk register</a>
  <a href="/reports/compliance">Compliance</a><a href="/reports/scans">Scan results</a><button type=button class=sm data-print style="margin-left:auto">&#128424; Print / Save as PDF</button></nav>"""



# ------------------------------------------------------------------ threat model charts (server-drawn SVG)
STRIDE_COLORS = {"S": "#c0392b", "T": "#d35400", "R": "#8e44ad", "I": "#2471a3", "D": "#b7950b", "E": "#1e8449"}
RISK_STRIDE = {"R1": "S", "R2": "S", "R12": "S", "R5": "T", "R11": "T", "R10": "R", "R4": "I", "R7": "I", "R8": "I",
               "R3": "D", "R9": "D", "R6": "E", "R13": "E"}
LAYERS = ["HTTPS (TLS 1.2+)", "Firewall, WAF and bans", "Sign-in and MFA", "Sessions and CSRF", "Encryption and keys",
          "Upload inspection", "Audit log and alerts", "Backups and versions"]
LAYER_MAP = {  # which defence layers act against each STRIDE threat (from the controls column)
    "S": {0, 1, 2, 3, 6}, "T": {0, 1, 3, 4, 6, 7}, "R": {2, 4, 6},
    "I": {0, 2, 4, 6}, "D": {1, 5, 6, 7}, "E": {1, 2, 3, 4, 5},
}


def _e(t):
    import html as _html
    return _html.escape(str(t), quote=True)


def stride_controls_svg():
    rows = [(s[0], s[1], len([c for c in s[3].split(";") if c.strip()])) for s in STRIDE]
    mx = max(r[2] for r in rows)
    W, top, bh, gap, lx = 560, 14, 26, 12, 190
    H = top + len(rows) * (bh + gap) + 24
    out = [f'<svg viewBox="0 0 {W} {H}" width="100%" style="max-width:{W}px" role="img" aria-label="Number of controls for each STRIDE threat">']
    for i, (k, name, n) in enumerate(rows):
        y = top + i * (bh + gap)
        w = (W - lx - 50) * n / mx
        out.append(f'<text x="{lx - 10}" y="{y + bh * 0.68:.1f}" text-anchor="end" font-size="13" font-weight="bold" fill="#000">{_e(k)}  {_e(name)}</text>')
        out.append(f'<rect x="{lx}" y="{y}" width="{w:.1f}" height="{bh}" fill="{STRIDE_COLORS[k]}" stroke="#000" stroke-width="1"></rect>')
        out.append(f'<text x="{lx + w + 8:.1f}" y="{y + bh * 0.68:.1f}" font-size="13" font-weight="bold" fill="#000">{n}</text>')
    out.append(f'<text x="{lx}" y="{H - 4}" font-size="11" fill="#555">number of separate controls</text></svg>')
    return "".join(out)


def stride_risk_svg():
    agg = {s[0]: [0, 0, 0] for s in STRIDE}
    for r in RISKS:
        a = agg[RISK_STRIDE[r[0]]]
        a[0] += r[2] * r[3]
        a[1] += r[5] * r[6]
        a[2] += 1
    mx = max(a[0] for a in agg.values())
    W, top, bh, grp, lx = 560, 30, 14, 46, 190
    H = top + len(STRIDE) * grp + 10
    out = [f'<svg viewBox="0 0 {W} {H}" width="100%" style="max-width:{W}px" role="img" aria-label="Risk score before and after controls for each STRIDE threat">',
           '<rect x="190" y="4" width="14" height="12" fill="#c0392b" stroke="#000"></rect><text x="210" y="14" font-size="12">before controls</text>',
           '<rect x="320" y="4" width="14" height="12" fill="#27ae60" stroke="#000"></rect><text x="340" y="14" font-size="12">after controls</text>']
    for i, s in enumerate(STRIDE):
        k = s[0]
        inh, res, cnt = agg[k]
        y = top + i * grp
        out.append(f'<text x="{lx - 10}" y="{y + 13}" text-anchor="end" font-size="13" font-weight="bold">{_e(k)}  {_e(s[1])}</text>')
        out.append(f'<text x="{lx - 10}" y="{y + 28}" text-anchor="end" font-size="11" fill="#555">{cnt} risk{"s" if cnt != 1 else ""}</text>')
        wi = (W - lx - 90) * inh / mx
        wr = (W - lx - 90) * res / mx
        out.append(f'<rect x="{lx}" y="{y}" width="{wi:.1f}" height="{bh}" fill="#c0392b" stroke="#000" stroke-width="1"></rect>')
        out.append(f'<text x="{lx + wi + 6:.1f}" y="{y + 11}" font-size="12">{inh}</text>')
        out.append(f'<rect x="{lx}" y="{y + bh + 2}" width="{wr:.1f}" height="{bh}" fill="#27ae60" stroke="#000" stroke-width="1"></rect>')
        cut = round(100 * (inh - res) / inh) if inh else 0
        out.append(f'<text x="{lx + wr + 6:.1f}" y="{y + bh + 13}" font-size="12">{res}  <tspan font-weight="bold" fill="#1e7b34">(-{cut}%)</tspan></text>')
    out.append('</svg>')
    return "".join(out)


def stride_matrix_svg():
    cw, ch, lx, top = 46, 30, 200, 120
    W = lx + cw * len(STRIDE) + 60
    H = top + ch * len(LAYERS) + 34
    out = [f'<svg viewBox="0 0 {W} {H}" width="100%" style="max-width:{W}px" role="img" aria-label="Which defence layers act against each STRIDE threat">']
    for j, s in enumerate(STRIDE):
        cx = lx + j * cw + cw / 2
        out.append(f'<text x="{cx:.1f}" y="{top - 10}" text-anchor="start" font-size="12" font-weight="bold" fill="{STRIDE_COLORS[s[0]]}" '
                   f'transform="rotate(-50 {cx:.1f} {top - 10})">{_e(s[0])} {_e(s[1])}</text>')
    out.append(f'<text x="{lx + cw * len(STRIDE) + 10}" y="{top - 10}" font-size="11" fill="#555">total</text>')
    for i, layer in enumerate(LAYERS):
        y = top + i * ch
        out.append(f'<text x="{lx - 8}" y="{y + ch * 0.65:.1f}" text-anchor="end" font-size="12">{_e(layer)}</text>')
        tot = 0
        for j, s in enumerate(STRIDE):
            on = i in LAYER_MAP[s[0]]
            tot += on
            fill = STRIDE_COLORS[s[0]] if on else "#ffffff"
            out.append(f'<rect x="{lx + j * cw}" y="{y}" width="{cw}" height="{ch}" fill="{fill}" stroke="#808080" stroke-width="1"></rect>')
            if on:
                out.append(f'<text x="{lx + j * cw + cw / 2:.1f}" y="{y + ch * 0.68:.1f}" text-anchor="middle" font-size="14" font-weight="bold" fill="#fff">&#10003;</text>')
        out.append(f'<text x="{lx + cw * len(STRIDE) + 14}" y="{y + ch * 0.65:.1f}" font-size="12" font-weight="bold">{tot}</text>')
    yb = top + ch * len(LAYERS) + 18
    for j, s in enumerate(STRIDE):
        out.append(f'<text x="{lx + j * cw + cw / 2:.1f}" y="{yb}" text-anchor="middle" font-size="12" font-weight="bold">{len(LAYER_MAP[s[0]])}</text>')
    out.append(f'<text x="{lx - 8}" y="{yb}" text-anchor="end" font-size="11" fill="#555">layers per threat</text></svg>')
    return "".join(out)


def stride_donut_svg():
    inh = sum(r[2] * r[3] for r in RISKS)
    res = sum(r[5] * r[6] for r in RISKS)
    import math
    cut = (inh - res) / inh
    R, cx, cy, sw = 80, 110, 110, 34
    circ = 2 * math.pi * R
    out = ['<svg viewBox="0 0 470 230" width="100%" style="max-width:470px" role="img" aria-label="Share of total risk removed by controls">',
           f'<circle cx="{cx}" cy="{cy}" r="{R}" fill="none" stroke="#c0392b" stroke-width="{sw}"></circle>',
           f'<circle cx="{cx}" cy="{cy}" r="{R}" fill="none" stroke="#27ae60" stroke-width="{sw}" '
           f'stroke-dasharray="{circ * cut:.1f} {circ:.1f}" transform="rotate(-90 {cx} {cy})"></circle>',
           f'<text x="{cx}" y="{cy + 4}" text-anchor="middle" font-size="30" font-weight="bold" fill="#1e7b34">{round(cut * 100)}%</text>',
           f'<text x="{cx}" y="{cy + 24}" text-anchor="middle" font-size="12" fill="#333">risk removed</text>',
           '<rect x="240" y="60" width="16" height="16" fill="#27ae60" stroke="#000"></rect>',
           f'<text x="264" y="73" font-size="13">Removed by controls: <tspan font-weight="bold">{inh - res}</tspan></text>',
           '<rect x="240" y="92" width="16" height="16" fill="#c0392b" stroke="#000"></rect>',
           f'<text x="264" y="105" font-size="13">Still left (residual): <tspan font-weight="bold">{res}</tspan></text>',
           f'<text x="240" y="140" font-size="12" fill="#555">Total score of all {len(RISKS)} risks</text>',
           f'<text x="240" y="157" font-size="12" fill="#555">with no controls: {inh}</text>',
           '</svg>']
    return "".join(out)


LEVEL_COLORS = [("High", "#c0392b", 15), ("Medium", "#e6a817", 8), ("Low", "#27ae60", 0)]


def risk_level_name(score):
    return "High" if score >= 15 else "Medium" if score >= 8 else "Low"


def risk_pie_svg(scores, label):
    """Pie of how many risks are High (15+), Medium (8-14) and Low (<8)."""
    levels = [risk_level_name(s) for s in scores]
    return level_pie_svg({n: levels.count(n) for n, _, _ in LEVEL_COLORS}, label, "risks")


def level_pie_svg(by_level, label, noun):
    """Pie of counts per level {"High": n, "Medium": n, "Low": n}. Quoted attributes only."""
    import math
    counts = [(n, c, by_level.get(n, 0)) for n, c, _ in LEVEL_COLORS]
    total = sum(k for _, _, k in counts) or 1
    cx, cy, R = 100, 100, 88
    out = [f'<svg viewBox="0 0 330 210" width="100%" style="max-width:330px" role="img" aria-label="{_e(label)}">']
    a0 = -math.pi / 2
    for name, col, k in counts:
        if not k:
            continue
        if k == total:
            out.append(f'<circle cx="{cx}" cy="{cy}" r="{R}" fill="{col}" stroke="#000" stroke-width="1.5"></circle>')
            mid = a0 + math.pi
        else:
            a1 = a0 + 2 * math.pi * k / total
            x0, y0 = cx + R * math.cos(a0), cy + R * math.sin(a0)
            x1, y1 = cx + R * math.cos(a1), cy + R * math.sin(a1)
            big = 1 if a1 - a0 > math.pi else 0
            out.append(f'<path d="M{cx} {cy} L{x0:.2f} {y0:.2f} A{R} {R} 0 {big} 1 {x1:.2f} {y1:.2f} Z" fill="{col}" stroke="#000" stroke-width="1.5"></path>')
            mid = (a0 + a1) / 2
            a0 = a1
        tx, ty = cx + R * 0.58 * math.cos(mid), cy + R * 0.58 * math.sin(mid)
        out.append(f'<text x="{tx:.1f}" y="{ty + 6:.1f}" text-anchor="middle" font-size="18" font-weight="bold" fill="#fff">{k}</text>')
    for i, (name, col, k) in enumerate(counts):
        y = 50 + i * 34
        out.append(f'<rect x="212" y="{y}" width="18" height="18" fill="{col}" stroke="#000"></rect>')
        out.append(f'<text x="238" y="{y + 14}" font-size="14">{name}: <tspan font-weight="bold">{k}</tspan></text>')
    out.append(f'<text x="212" y="{50 + 3 * 34 + 10}" font-size="11" fill="#555">of {sum(k for _, _, k in counts)} {_e(noun)}</text></svg>')
    return "".join(out)


# ------------------------------------------------------------------ user risk scoring
# Each user gets points for weak settings and for warning signs in the last 30 days of the audit log.
# Only account settings and security events are used: never file names or contents (admins cannot read those).
USER_RISK_DAYS = 30
USER_RISK_LEVELS = (("High", 7, "alert"), ("Medium", 3, "warning"), ("Low", 0, "ok"))
USER_RISK_ACTION = {"High": "Revoke sessions, lock if needed, contact the user and check the event log",
                    "Medium": "Ask the user to fix the items listed", "Low": "No action needed"}


def user_risk(d, u, now=None):
    """Returns dict(score, level, css, reasons=[(points, why, how to fix)], action) for one user row."""
    now = now or time.time()
    uid, reasons = u["id"], []

    def add(points, why, fix):
        reasons.append((points, why, fix))

    ev = [r["event"] for r in d.execute("SELECT event FROM audit WHERE user_id=? AND ts>?",
                                        (uid, now - USER_RISK_DAYS * 86400))]
    n = lambda *prefixes: sum(1 for e in ev if e.split(":")[0] in prefixes)
    nkeys = d.execute("SELECT COUNT(*) FROM passkeys WHERE user_id=?", (uid,)).fetchone()[0]
    codes = d.execute("SELECT COUNT(*) FROM recovery_codes WHERE user_id=? AND used=0", (uid,)).fetchone()[0]

    # how strong the account's sign-in is
    if not u["totp_secret_enc"] and not nkeys:
        add(3, "Second factor is email codes only", "Add an authenticator app or a passkey on the Security page")
    if not u["rk_wrapped_mk"] and not codes:
        add(1, "No recovery key and no recovery codes left", "Create a recovery key or new recovery codes on the Security page")
    if u["role"] == "admin":
        add(2, "Administrator account: more damage if taken over", "Use a passkey; keep a separate everyday account")
    # someone attacking the account
    k = n("login_fail", "login_fail_locked", "login_while_locked")
    if k:
        add(3 if k >= 5 else 1, f"{k} failed sign-in{'s' if k > 1 else ''} on this account", "Change your password if these were not you")
    if (u["locked_until"] or 0) > now:
        add(2, "Account is locked", "Ask the administrator to unlock it after checking the log")
    k = n("mfa_fail", "totp_replay", "mfa_rate_limited")
    if k:
        add(4 if k >= 3 else 2, f"{k} wrong second-factor code{'s' if k > 1 else ''}: the password may be known",
            "Change your password now")
    k = n("recovery_code_used")
    if k:
        add(1, f"Recovery code used {k} time{'s' if k > 1 else ''}", "If this was not you, change your password; then create new codes")
    if n("login_outside_hours"):
        add(2, "Sign-in tried outside the allowed hours", "If this was not you, change your password")
    if n("decoy_opened"):
        add(5, "A decoy file was opened: strong sign of misuse", "Sign out everywhere and change your password now")
    k = sum(1 for e in ev if e.startswith("share_denied:wrong_password"))
    if k >= 3:
        add(1, f"{k} wrong passwords tried on this user's share links", "Revoke the share links")
    # risky behaviour from the account itself
    k = n("access_denied")
    if k:
        add(4 if k >= 3 else 2, f"{k} attempt{'s' if k > 1 else ''} to open files or pages not allowed",
            "Open only your own files; if this was not you, change your password")
    k = n("upload_rejected")
    if k:
        add(4 if k >= 3 else 2, f"{k} dangerous upload{'s' if k > 1 else ''} blocked (malware or disguised files)",
            "Scan your computer for malware before uploading again")
    if n("csrf_failure") >= 3:
        add(1, "Repeated forged-request (CSRF) blocks", "Check your browser for unknown extensions")
    # data exposure
    k = d.execute("SELECT COUNT(*) FROM files WHERE user_id=? AND is_decoy=0 AND deleted_at IS NULL AND dlp_enc IS NOT NULL",
                  (uid,)).fetchone()[0]
    if k:
        add(1, f"Stores {k} file{'s' if k > 1 else ''} with sensitive personal data (Aadhaar, PAN or card numbers)",
            "Delete the ones you no longer need")
    k = d.execute("SELECT COUNT(*) FROM shares WHERE user_id=? AND has_pw=0 AND (expires IS NULL OR expires>?) "
                  "AND (max_dl IS NULL OR downloads<max_dl)", (uid, now)).fetchone()[0]
    if k:
        add(1, f"{k} active share link{'s' if k > 1 else ''} without a password", "Add a password or revoke the links")
    last = d.execute("SELECT MAX(ts) FROM audit WHERE user_id=? AND event LIKE 'login_success%'", (uid,)).fetchone()[0]
    if (u["created"] or now) < now - 90 * 86400 and (last or 0) < now - 90 * 86400:
        add(1, "Not signed in for over 90 days", "Delete the account if it is no longer used")

    score = sum(r[0] for r in reasons)
    level, _, css = next(lv for lv in USER_RISK_LEVELS if score >= lv[1])
    reasons.sort(key=lambda r: -r[0])
    return {"score": score, "level": level, "css": css, "reasons": reasons, "action": USER_RISK_ACTION[level]}


def users_by_risk(d):
    rows = []
    for u in d.execute("SELECT * FROM users WHERE deleted=0").fetchall():
        rows.append(dict(user_risk(d, u), id=u["id"], username=u["username"], role=u["role"]))
    rows.sort(key=lambda r: (-r["score"], r["username"]))
    return rows


def trust_boundary_svg():
    box = lambda x, y, w, h, t, sub, fill: (
        f'<rect x="{x}" y="{y}" width="{w}" height="{h}" fill="{fill}" stroke="#000" stroke-width="1.5"></rect>'
        f'<text x="{x + w / 2}" y="{y + 22}" text-anchor="middle" font-size="13" font-weight="bold">{_e(t)}</text>'
        f'<text x="{x + w / 2}" y="{y + 40}" text-anchor="middle" font-size="11" fill="#333">{_e(sub)}</text>')
    zone = lambda x, y, w, h, t: (
        f'<rect x="{x}" y="{y}" width="{w}" height="{h}" fill="none" stroke="#c0392b" stroke-width="2" stroke-dasharray="7 5"></rect>'
        f'<text x="{x + 6}" y="{y + 15}" font-size="11" font-weight="bold" fill="#c0392b">{_e(t)}</text>')
    arrow = lambda x1, y1, x2, y2, t, ty: (
        f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="#000080" stroke-width="2" marker-end="url(#tb-a)" marker-start="url(#tb-a)"></line>'
        f'<text x="{(x1 + x2) / 2}" y="{ty}" text-anchor="middle" font-size="11" fill="#000080" font-weight="bold">{_e(t)}</text>')
    parts = ['<svg viewBox="0 0 760 330" width="100%" style="max-width:760px" role="img" aria-label="Trust boundaries of SecureVault">',
             '<defs><marker id="tb-a" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">'
             '<path d="M0 0 L10 5 L0 10 z" fill="#000080"></path></marker></defs>',
             zone(10, 20, 170, 160, "UNTRUSTED: internet"),
             zone(220, 20, 320, 290, "TRUSTED: SecureVault server"),
             zone(580, 20, 170, 160, "OUTSIDE SERVICES"),
             box(30, 60, 130, 60, "User's browser", "user or attacker", "#fde2e2"),
             box(250, 55, 260, 70, "Firewall + WAF + sessions", "every request checked", "#d4d0c8"),
             box(250, 155, 120, 60, "Users", "own their keys", "#e3f2e1"),
             box(390, 155, 120, 60, "Administrators", "hold no keys", "#fdf1d6"),
             box(250, 240, 260, 55, "Disk: files, database, logs", "encrypted or hashed", "#dfe8f5"),
             box(600, 45, 130, 50, "Mail server", "codes and alerts", "#eee"),
             box(600, 110, 130, 50, "Breach check", "5 hash characters", "#eee"),
             arrow(162, 90, 248, 90, "HTTPS only", 82),
             arrow(512, 70, 598, 70, "TLS", 62),
             arrow(512, 115, 598, 132, "k-anonymity", 150),
             '<line x1="380" y1="127" x2="380" y2="236" stroke="#000080" stroke-width="2" marker-end="url(#tb-a)"></line>',
             '</svg>']
    return "".join(parts)


@app.route("/reports")
@login_required()
def reports():
    return redirect(url_for("report_threats"))


@app.route("/reports/threats")
@login_required()
def report_threats():
    return page(REPORT_NAV + """<div class=card><h2>Threat model (STRIDE)</h2>
      <p>STRIDE lists six kinds of threat. For each, this is what could go wrong for SecureVault and which controls stop it.</p>
      <table><tr><th></th><th>Threat</th><th>What could happen</th><th>Controls in SecureVault</th></tr>
      {% for s in stride %}<tr><td><b style="font-size:20px">{{s[0]}}</b></td><td><b>{{s[1]}}</b></td><td>{{s[2]}}</td><td>{{s[3]}}</td></tr>{% endfor %}
      </table></div>
      <div class=card><h2>Threat model in charts</h2>
      <div style="display:flex;flex-wrap:wrap;gap:18px">
        <div style="flex:1 1 440px;min-width:300px"><h3>Controls in place for each threat</h3>{{ c_controls|safe }}
          <p class=muted>Spoofing and tampering have the most controls (8 each): signing in is the front door, and stored files must never change unnoticed.</p></div>
        <div style="flex:1 1 440px;min-width:300px"><h3>Risk score before and after controls</h3>{{ c_risk|safe }}
          <p class=muted>Sum of likelihood &times; impact for the risk-register entries under each threat (see Risk register).</p></div>
      </div>
      <div style="display:flex;flex-wrap:wrap;gap:18px;margin-top:10px">
        <div style="flex:1 1 440px;min-width:300px"><h3>Which defence layer stops which threat</h3>{{ c_matrix|safe }}
          <p class=muted>Every threat is covered by at least three layers, so one failed control does not open the vault.</p></div>
        <div style="flex:1 1 440px;min-width:300px"><h3>Share of risk removed</h3>{{ c_donut|safe }}</div>
      </div></div>
      <div class=card><h2>Trust boundaries</h2>{{ c_trust|safe }}<table>
      <tr><td><b>Browser &harr; server</b></td><td>Crossed over HTTPS only. Every request passes the firewall, ban list, web application firewall and session checks.</td></tr>
      <tr><td><b>Server &harr; disk</b></td><td>Everything written is encrypted or hashed; the disk is treated as readable by an attacker.</td></tr>
      <tr><td><b>User &harr; administrator</b></td><td>Administrators manage accounts but hold no keys, so they cannot read users' files.</td></tr>
      <tr><td><b>Vault &harr; outside services</b></td><td>Only the mail server (codes and alerts) and the breach-check service (5 hash characters) are contacted.</td></tr>
      </table></div>""", stride=STRIDE, c_controls=stride_controls_svg(), c_risk=stride_risk_svg(),
                c_matrix=stride_matrix_svg(), c_donut=stride_donut_svg(), c_trust=trust_boundary_svg())


@app.route("/reports/risks")
@login_required()
def report_risks():
    def level(s):
        return "alert" if s >= 15 else "warning" if s >= 8 else "ok"
    grid = {(l, i): [] for l in range(1, 6) for i in range(1, 6)}
    for r in RISKS:
        grid[(r[5], r[6])].append(r[0])
    pies = (risk_pie_svg([r[2] * r[3] for r in RISKS], "Risks by level before controls"),
            risk_pie_svg([r[5] * r[6] for r in RISKS], "Risks by level after controls"))
    is_admin = g.user["role"] == "admin"
    if is_admin:
        urisk = users_by_risk(db())
        upie = level_pie_svg({lv[0]: sum(1 for r in urisk if r["level"] == lv[0]) for lv in USER_RISK_LEVELS},
                             "Users by risk level", "users" if len(urisk) != 1 else "user")
    else:
        urisk, upie = [dict(user_risk(db(), g.user), username=g.user["username"])], ""
    return page(REPORT_NAV + """<div class=card><h2>Risks by level: High, Medium, Low</h2>
      <div style="display:flex;flex-wrap:wrap;gap:24px">
        <div style="flex:1 1 300px"><h3>Before controls (inherent)</h3>{{ pies[0]|safe }}</div>
        <div style="flex:1 1 300px"><h3>After SecureVault's controls (residual)</h3>{{ pies[1]|safe }}</div>
      </div><p class=muted>High = score 15 or more, Medium = 8 to 14, Low = below 8 (score = likelihood &times; impact).</p></div>
      {% if is_admin %}<div class=card id=users><h2>Users by risk level: who is risky and who is not</h2>
      <div style="display:flex;flex-wrap:wrap;gap:24px;align-items:center">
        <div style="flex:0 1 330px">{{ upie|safe }}</div>
        <div style="flex:1 1 300px"><p>Each user gets points for weak sign-in settings and for warning signs in the last
        {{days}} days: failed sign-ins, wrong second-factor codes, blocked uploads, attempts to open things they are not allowed to.</p>
        <p><span class="sev alert">High</span> 7 or more points &nbsp; <span class="sev warning">Medium</span> 3 to 6 &nbsp;
        <span class="sev ok">Low</span> 0 to 2</p>
        <p class=muted>Only account settings and security events are used. Admins never see file names or contents.</p></div></div>
      <table><tr><th>User</th><th>Risk</th><th>Points</th><th>Why</th><th>What to do</th></tr>
      {% for r in urisk %}<tr><td><b>{{r.username}}</b>{% if r.role == 'admin' %} <small>(admin)</small>{% endif %}</td>
      <td><span class="sev {{r.css}}">{{r.level}}</span></td><td style="text-align:center">{{r.score}}</td>
      <td>{% for p, why, fix in r.reasons %}+{{p}} {{why}}<br>{% else %}<span class=muted>Nothing found</span>{% endfor %}</td>
      <td>{{r.action}}</td></tr>{% endfor %}</table></div>
      {% else %}{% set r = urisk[0] %}<div class=card id=users><h2>Your account risk: <span class="sev {{r.css}}">{{r.level}}</span></h2>
      {% if r.reasons %}<table><tr><th>Points</th><th>Why</th><th>How to lower it</th></tr>
      {% for p, why, fix in r.reasons %}<tr><td style="text-align:center">+{{p}}</td><td>{{why}}</td><td>{{fix}}</td></tr>{% endfor %}</table>
      {% else %}<p>Nothing risky found on your account in the last {{days}} days.</p>{% endif %}
      <p class=muted>High = 7 or more points, Medium = 3 to 6, Low = 0 to 2. Administrators see this for every account.</p></div>{% endif %}
      <div class=card><h2>Risk register</h2>
      <p>Score = likelihood &times; impact, each from 1 (low) to 5 (high). <b>Inherent</b> is the risk with no controls;
      <b>residual</b> is what is left with SecureVault's controls in place. 15+ high, 8-14 medium, below 8 low.</p>
      <table><tr><th>ID</th><th>Risk</th><th>Inherent L&times;I</th><th>Controls</th><th>Residual L&times;I</th></tr>
      {% for r in risks %}<tr><td>{{r[0]}}</td><td>{{r[1]}}</td>
      <td><span class="sev {{level(r[2]*r[3])}}">{{r[2]}}&times;{{r[3]}} = {{r[2]*r[3]}}</span></td><td>{{r[4]}}</td>
      <td><span class="sev {{level(r[5]*r[6])}}">{{r[5]}}&times;{{r[6]}} = {{r[5]*r[6]}}</span></td></tr>{% endfor %}</table></div>
      <div class=card><h2>Residual risk heat map</h2><table style="width:auto">
      <tr><th>Likelihood &darr; / Impact &rarr;</th>{% for i in range(1, 6) %}<th style="text-align:center">{{i}}</th>{% endfor %}</tr>
      {% for l in range(5, 0, -1) %}<tr><th style="text-align:center">{{l}}</th>{% for i in range(1, 6) %}
      <td style="width:70px;height:40px;text-align:center;background:{{ '#e9a0a0' if l*i >= 15 else '#f0d79a' if l*i >= 8 else '#bfe3b8' }}">
      {{ grid[(l, i)]|join(' ') }}</td>{% endfor %}</tr>{% endfor %}</table>
      <p class=muted>After controls, no risk is high. The only medium one left is R2 (phished or reused password), followed by
      R3, R8 and R12. All of these depend on people: reusing passwords, opening attachments, sharing files and how safe the
      email account is. That is where training matters most.</p></div>""",
                risks=RISKS, grid=grid, level=level, pies=pies,
                is_admin=is_admin, urisk=urisk, upie=upie, days=USER_RISK_DAYS)


def compliance_svg():
    import math
    met = sum(1 for c in COMPLIANCE if c[2] == "Met")
    part = len(COMPLIANCE) - met
    R, cx, cy, sw = 70, 95, 95, 30
    circ = 2 * math.pi * R
    out = ['<svg viewBox="0 0 560 200" width="100%" style="max-width:560px" role="img" aria-label="Compliance score">',
           f'<circle cx="{cx}" cy="{cy}" r="{R}" fill="none" stroke="#e6a817" stroke-width="{sw}"></circle>',
           f'<circle cx="{cx}" cy="{cy}" r="{R}" fill="none" stroke="#27ae60" stroke-width="{sw}" '
           f'stroke-dasharray="{circ * met / len(COMPLIANCE):.1f} {circ:.1f}" transform="rotate(-90 {cx} {cy})"></circle>',
           f'<text x="{cx}" y="{cy + 6}" text-anchor="middle" font-size="26" font-weight="bold" fill="#1e7b34">{round(100 * met / len(COMPLIANCE))}%</text>',
           f'<text x="{cx}" y="{cy + 24}" text-anchor="middle" font-size="11">met</text>']
    laws = [("DPDP Act and Rules", "DPDP"), ("IT Act 2000", "IT Act"), ("CERT-In 2022", "CERT-In")]
    for i, (name, key) in enumerate(laws):
        items = [c for c in COMPLIANCE if c[0].startswith(key)]
        m = sum(1 for c in items if c[2] == "Met")
        y, unit = 40 + i * 50, 30
        out.append(f'<text x="210" y="{y - 6}" font-size="12" font-weight="bold">{_e(name)}: {m} of {len(items)} met</text>')
        out.append(f'<rect x="210" y="{y}" width="{m * unit}" height="18" fill="#27ae60" stroke="#000"></rect>')
        if len(items) - m:
            out.append(f'<rect x="{210 + m * unit}" y="{y}" width="{(len(items) - m) * unit}" height="18" fill="#e6a817" stroke="#000"></rect>')
    out.append('<rect x="210" y="178" width="14" height="12" fill="#27ae60" stroke="#000"></rect><text x="230" y="188" font-size="11">Met</text>'
               '<rect x="280" y="178" width="14" height="12" fill="#e6a817" stroke="#000"></rect><text x="300" y="188" font-size="11">Partly</text>')
    out.append(f'<text x="370" y="188" font-size="11" fill="#555">{met} met, {part} partly, of {len(COMPLIANCE)}</text></svg>')
    return "".join(out)


@app.route("/reports/compliance")
@login_required()
def report_compliance():
    return page(REPORT_NAV + """<div class=card><h2>Compliance mapping (India)</h2>
      <p>How SecureVault's features line up with the Digital Personal Data Protection Act 2023 and Rules 2025, the IT Act 2000,
      and CERT-In's 2022 Directions. This is a study aid, not legal advice. Most DPDP Rules obligations (Rules 3 and 5-16) apply
      from 13 May 2027, 18 months after the Rules were notified on 13 November 2025.</p>
      <h3>Compliance score</h3>{{ score|safe }}
      <p class=muted>The items marked Partly need a manual step by the operator (reporting to CERT-In or the Board, a grievance desk, clock sync).</p>
      <table><tr><th>Requirement</th><th>How SecureVault meets it</th><th>Status</th></tr>
      {% for c in comp %}<tr><td>{{c[0]}}</td><td>{{c[1]}}</td><td><span class="sev {{ 'ok' if c[2] == 'Met' else 'warning' }}">{{c[2]}}</span></td></tr>{% endfor %}
      </table></div>
      <div class=card><h2>OWASP Top 10 (2021)</h2><table>{% for o in owasp %}<tr><td><b>{{o[0]}}</b></td><td>{{o[1]}}</td></tr>{% endfor %}</table></div>""",
                comp=COMPLIANCE, owasp=OWASP, score=compliance_svg())


@app.route("/reports/scans")
@login_required()
def report_scans():
    found = []
    for fn, title in SCAN_FILES:
        p = os.path.join(REPORTS_DIR, fn)
        if os.path.isfile(p):
            with open(p, encoding="utf-8", errors="replace") as f:
                txt = f.read()
            if fn.endswith(".json"):
                try:
                    comps = json.loads(txt).get("components", [])
                    txt = f"{len(comps)} components:\n" + "\n".join(f"  {c.get('name')} {c.get('version')}" for c in comps)
                except Exception:  # nosec B110 - if the SBOM cannot be summarised, it is shown as plain text
                    pass
            found.append((title, fmt_ts(os.path.getmtime(p)), txt[:40000]))
    return page(REPORT_NAV + """<div class=card><h2>Security scan results</h2>
      <p>These reports come from <code>security-scan.bat</code>, which runs four free tools against this vault's own code.
      Run it again after any change; this page shows the latest results from the <code>reports</code> folder.</p></div>
      {% for t in found %}<div class=card><h2>{{t[0]}}</h2><p class=muted>Generated {{t[1]}}</p>
      <pre style="max-height:320px;overflow:auto;white-space:pre-wrap">{{t[2]}}</pre></div>
      {% else %}<div class=card><p>No scan reports yet. Double-click <code>security-scan.bat</code> in the SecureVault folder.</p></div>{% endfor %}
      <div class=card><h2>Testing the running vault with OWASP ZAP or Burp Suite</h2><ol>
      <li>Start the vault, sign in once in your browser, and run <code>trust-cert.bat</code> so the certificate is trusted.</li>
      <li><b>OWASP ZAP</b> (free, automatic): Automated Scan &rarr; URL <code>https://localhost:8443</code> &rarr; Attack.
      For pages behind sign-in, use Manual Explore with ZAP's browser, sign in, then run Active Scan on the site.</li>
      <li><b>Burp Suite Community</b> (manual): open Burp's browser, sign in and click through every page so they appear in
      Target &rarr; Site map. Use Repeater to change requests by hand (another user's file ID, a removed CSRF token, a
      <code>' OR 1=1--</code> in a field) and Intruder for slow guessing. The automatic scanner needs Burp Professional.</li>
      <li>Expect to see: 403 "Request blocked" for injection attempts, 404 for other users' files, bans after repeated
      probing, and every attempt listed under Admin console &rarr; Alerts and Security dashboard.</li>
      <li>Only test your own vault, on your own laptop or network.</li></ol></div>""", found=found)


# =====================================================================================
#  Storage quota (200 MB per user) and the storage pie chart
# =====================================================================================
QUOTA_MB = 200
QUOTA = QUOTA_MB * 1024 * 1024                      # counts every stored copy: current files, old versions, recycle bin

FILE_KINDS = [   # (kind, colour, extensions)
    ("Documents", "#2f6fdf", {"pdf", "doc", "docx", "odt", "rtf", "txt", "md", "ppt", "pptx", "odp", "xls", "xlsx", "ods", "csv", "tex"}),
    ("Images", "#e0457b", {"png", "jpg", "jpeg", "gif", "bmp", "webp", "svg", "heic", "tif", "tiff", "ico"}),
    ("Audio & video", "#9b59d0", {"mp3", "wav", "m4a", "aac", "flac", "ogg", "mp4", "mkv", "mov", "avi", "webm"}),
    ("Archives", "#f39c12", {"zip", "rar", "7z", "gz", "tar", "bz2", "xz"}),
    ("Code & data", "#16a085", {"py", "js", "html", "htm", "css", "java", "c", "cpp", "h", "json", "xml", "sql", "ipynb", "yaml", "yml", "sh"}),
    ("Other", "#8a8f99", set()),
]
FREE_COLOUR = "#dfe7d8"


def file_kind(name):
    ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    for kind, colour, exts in FILE_KINDS:
        if ext in exts:
            return kind, colour
    return FILE_KINDS[-1][0], FILE_KINDS[-1][1]


def human(n):
    n = float(n)
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024


def storage_used(uid):
    return db().execute("SELECT COALESCE(SUM(size),0) FROM files WHERE user_id=? AND is_decoy=0", (uid,)).fetchone()[0]


def storage_breakdown(uid, mk):
    by_kind, extra = {}, 0
    for f in db().execute("SELECT * FROM files WHERE user_id=? AND is_decoy=0", (uid,)).fetchall():
        kind, _ = file_kind(fname(f, mk))
        by_kind[kind] = by_kind.get(kind, 0) + f["size"]
    for r in db().execute("SELECT group_id, MAX(version) v FROM files WHERE user_id=? AND is_decoy=0 GROUP BY group_id", (uid,)).fetchall():
        extra += db().execute("SELECT COALESCE(SUM(size),0) FROM files WHERE user_id=? AND group_id=? AND (version<? OR deleted_at IS NOT NULL)",
                              (uid, r["group_id"], r["v"])).fetchone()[0]
    return by_kind, extra


def storage_card(uid, mk):
    """Donut chart (inline SVG, no scripts) of what fills the user's 200 MB, with the space left in the middle."""
    import math
    by_kind, extra = storage_breakdown(uid, mk)
    used = sum(by_kind.values())
    free = max(QUOTA - used, 0)
    pct = min(100.0, used * 100 / QUOTA)
    r, cx, cy, width = 70, 100, 100, 30
    circ = 2 * math.pi * r
    segs, offset = [], 0.0
    slices = [(k, c, by_kind[k]) for k, c, _ in FILE_KINDS if by_kind.get(k)] + [("Free space", FREE_COLOUR, free)]
    for kind, colour, size in slices:
        length = circ * size / QUOTA if QUOTA else 0
        if kind != "Free space" and 0 < length < 2:
            length = 2                                      # keep tiny slices visible
        if length <= 0:
            continue
        segs.append(f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="none" stroke="{colour}" stroke-width="{width}" '
                    f'stroke-dasharray="{length:.2f} {circ - length:.2f}" stroke-dashoffset="{-offset:.2f}" '
                    f'transform="rotate(-90 {cx} {cy})"><title>{kind}: {human(size)}</title></circle>')
        offset += length
    state = "#1d6b2c" if pct < 75 else "#c27c0e" if pct < 90 else "#b3261e"
    font = 'font-family="Tahoma,Verdana,sans-serif"'
    svg = (f'<svg viewBox="0 0 200 200" width="210" height="210" role="img" aria-label="{human(free)} of {QUOTA_MB} MB free">'
           f'<circle cx="{cx}" cy="{cy}" r="{r + width / 2 + 3}" fill="#ffffff" stroke="#808080" />'
           f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="none" stroke="{FREE_COLOUR}" stroke-width="{width}" />' + "".join(segs) +
           f'<circle cx="{cx}" cy="{cy}" r="{r - width / 2 - 1}" fill="#ffffff" />'
           f'<text x="{cx}" y="{cy - 8}" text-anchor="middle" {font} font-size="22" font-weight="bold" fill="{state}">{human(free)}</text>'
           f'<text x="{cx}" y="{cy + 12}" text-anchor="middle" {font} font-size="11" fill="#333333">left of {QUOTA_MB} MB</text>'
           f'<text x="{cx}" y="{cy + 28}" text-anchor="middle" {font} font-size="10" fill="#666666">{pct:.1f}% used</text></svg>')
    legend = [(k, c, s, s * 100 / QUOTA) for k, c, s in slices]
    return {"svg": svg, "legend": legend, "used": used, "free": free, "pct": pct, "state": state, "extra": extra}


STORAGE_HTML = """<div class="card storage"><h2>&#128190; Storage</h2>
  <div class=storage-row><div class=donut>{{st.svg|safe}}</div><div class=legend>
  {% for k, c, s, p in st.legend %}<div class=lg-row><span class=chip style="background:{{c}}"></span>
  <span class=lg-name>{{k}}</span><span class=lg-size>{{human(s)}}</span><span class=lg-pct>{{ '%.1f'|format(p) }}%</span></div>{% endfor %}
  <div class=meter><div style="width:{{ '%.1f'|format(st.pct) }}%;background:{{st.state}}"></div></div>
  <p class=muted>{{human(st.used)}} of {{quota}} MB used{% if st.extra %}, including {{human(st.extra)}} in old versions and the recycle bin{% endif %}.{% if st.pct >= 90 %} <b style="color:#b3261e">Almost full:</b> empty the recycle bin or delete old
  versions to free space.{% endif %}</p></div></div></div>"""

STORAGE_CSS = """<style>
.dash-grid{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1.25fr);gap:0 14px;align-items:stretch}
.dash-grid>.card{margin:14px 0}
.storage-row{display:flex;gap:16px;align-items:center;flex-wrap:wrap}
.donut svg{display:block;filter:drop-shadow(2px 2px 0 rgba(0,0,0,.25))}
.legend{flex:1;min-width:200px}
.lg-row{display:flex;align-items:center;gap:8px;padding:4px 6px;margin:2px 0;background:#fff;border:1px solid #c0c0c0}
.lg-row .chip{width:14px;height:14px;border:1px solid #000;flex:none}
.lg-name{flex:1}.lg-size{font-weight:bold}.lg-pct{width:52px;text-align:right;color:#404040}
.meter{height:12px;margin:10px 0 4px;background:#fff;border:2px solid;border-color:#808080 #fff #fff #808080}
.meter div{height:100%;background-image:repeating-linear-gradient(90deg,rgba(255,255,255,.25) 0 8px,transparent 8px 10px)}
.upl-drop{border:2px dashed #3a6ea5;background:#eef3fb;padding:16px;text-align:center;margin-bottom:8px}
.upl-drop .big{font-size:34px;line-height:1}
.algo{display:inline-block;margin-left:6px;padding:0 5px;font-size:10px;color:#0a246a;background:#e6eefb;border:1px solid #9db3d9;vertical-align:middle}
.cipher-help{font-size:11px;color:#333;background:#fff;border:1px solid #c0c0c0;padding:6px 8px;margin:2px 0 10px}
.cipher-help div{margin:2px 0}
.ftype{display:inline-block;min-width:38px;padding:1px 4px;margin-right:6px;font:bold 10px Tahoma,sans-serif;color:#fff;
  text-align:center;text-transform:uppercase;border:1px solid #000;vertical-align:middle}
@media(max-width:820px){.dash-grid{grid-template-columns:1fr}}
</style>"""


# =====================================================================================
#  Session cookie panel and idle keep-alive
# =====================================================================================
@app.route("/session/ping", methods=["POST"])
@login_required()
def session_ping():
    """Called by idle.js while you are active, so the server's 10-minute idle timer restarts (login_required already did)."""
    return jsonify(ok=True, idle_seconds=SESSION_IDLE)


def cookie_info():
    s, now = g.sess, time.time()
    return {"name": COOKIE, "created": fmt_ts(s["created"], True), "last": fmt_ts(s["last_seen"], True),
            "idle_at": fmt_ts(s["last_seen"] + SESSION_IDLE, True), "abs_at": fmt_ts(s["created"] + SESSION_ABSOLUTE, True),
            "hash": s["token_hash"][:16], "idle_min": SESSION_IDLE // 60, "abs_h": SESSION_ABSOLUTE // 3600,
            "age_min": int((now - s["created"]) // 60)}


COOKIE_CARD = """<div class=card><h2>&#127850; Session cookie</h2>
  <p>While you are signed in, your browser holds one cookie. It is the only thing that proves this browser is signed in.</p>
  <table>
  <tr><th style="width:190px">Name</th><td><code>{{ck.name}}</code></td></tr>
  <tr><th>Value</th><td>A random 256-bit token (43 characters). The server keeps only its SHA-256 hash, starting
    <code>{{ck.hash}}...</code>, so a copy of the database cannot be used to sign in.</td></tr>
  <tr><th>HttpOnly</th><td>&#9989; Page scripts cannot read it, so cross-site scripting cannot steal it.</td></tr>
  <tr><th>Secure</th><td>&#9989; Sent over HTTPS only, never in plain text.</td></tr>
  <tr><th>SameSite=Strict</th><td>&#9989; Never sent with requests that start on another site (stops CSRF).</td></tr>
  <tr><th>__Host- prefix</th><td>&#9989; Must be Secure, Path=/ and have no Domain, so other sites and subdomains cannot plant or overwrite it.</td></tr>
  <tr><th>Rotated</th><td>&#9989; Replaced with a new token after the password step and after the second step (stops session fixation).</td></tr>
  <tr><th>Signed in</th><td>{{ck.created}} ({{ck.age_min}} min ago)</td></tr>
  <tr><th>Idle sign-out</th><td>After <b>{{ck.idle_min}} minutes</b> without activity: next at {{ck.idle_at}} unless you keep using
    the vault. A warning appears one minute before, with a countdown in the bottom-right corner.</td></tr>
  <tr><th>Maximum length</th><td>{{ck.abs_h}} hours however active you are, then sign in again (at {{ck.abs_at}}).</td></tr>
  </table></div>"""


# =====================================================================================
#  Choice of file-encryption algorithm (all authenticated encryption, 256-bit keys)
# =====================================================================================
from cryptography.hazmat.primitives.ciphers import aead as _aead

CIPHERS = {   # id: (display name, class, short label, one-line description)
    "aes-gcm": ("AES-256-GCM", _aead.AESGCM, "GCM",
                "The standard choice: fast on any modern CPU, used by TLS 1.3, Signal and disk encryption."),
    "chacha20": ("ChaCha20-Poly1305", _aead.ChaCha20Poly1305, "ChaCha",
                 "Fast even without AES hardware; used by TLS 1.3, WireGuard and SSH."),
    "aes-gcm-siv": ("AES-256-GCM-SIV", getattr(_aead, "AESGCMSIV", None), "SIV",
                    "Like GCM but stays safe even if a nonce were ever repeated (nonce-misuse resistant)."),
    "aes-ocb3": ("AES-256-OCB3", getattr(_aead, "AESOCB3", None), "OCB",
                 "Encrypts and authenticates in a single pass, so it is very fast."),
}
DEFAULT_CIPHER = "aes-gcm"


def _cipher_works(cls):
    try:
        cls(secrets.token_bytes(32)).encrypt(secrets.token_bytes(12), b"test", b"aad")
        return True
    except Exception:
        return False


AVAILABLE_CIPHERS = [c for c, v in CIPHERS.items() if v[1] is not None and _cipher_works(v[1])]


def cipher_name(cid):
    return CIPHERS.get(cid or DEFAULT_CIPHER, CIPHERS[DEFAULT_CIPHER])[0]


def blob_encrypt(cid, key, data, aad):
    cls = CIPHERS[cid or DEFAULT_CIPHER][1]
    nonce = secrets.token_bytes(12)
    return nonce + cls(key).encrypt(nonce, data, aad)


def blob_decrypt(cid, key, blob, aad):
    """Raises InvalidTag if the stored file was altered, whichever algorithm encrypted it."""
    cls = CIPHERS.get(cid or DEFAULT_CIPHER, CIPHERS[DEFAULT_CIPHER])[1]
    return cls(key).decrypt(blob[:12], blob[12:], aad)


CIPHER_SELECT = """<label>Encryption algorithm
  <select name=cipher id=cipher-pick style="width:100%;margin:4px 0 4px">{% for c in ciphers %}
  <option value="{{c}}"{% if c == default_cipher %} selected{% endif %}>{{ cipher_info[c][0] }}{% if c == default_cipher %} (recommended){% endif %}</option>{% endfor %}
  </select></label>
  <div class=cipher-help>{% for c in ciphers %}<div><b>{{ cipher_info[c][0] }}:</b> {{ cipher_info[c][3] }}</div>{% endfor %}
  <div class=muted>Every option uses a fresh 256-bit key per file and detects any change to the stored file.</div></div>"""

# =====================================================================================
#  Demo sandbox (start-demo.bat) and phone access (start-wifi.bat)
# =====================================================================================
# The demo runs on a separate data folder (data-demo), so loading or resetting it can never touch the real vault.
# Simulated attackers use 203.0.113.0/24 (TEST-NET-3, RFC 5737): addresses reserved for documentation, never real people.
DEMO_USERS = ("priya", "rahul", "old-intern", "mallory")
DEMO_IP = {"stuffing": "203.0.113.77", "probe": "203.0.113.99", "mallory": "203.0.113.66", "office": "198.51.100.20"}
DEMO_AADHAAR = "4991 1866 5246"      # a made-up number that passes the Verhoeff check (for the DLP demo only)


@app.context_processor
def _demo_ctx():
    return {"demo_mode": DEMO}


def _from(ip, path="/", fn=None, *a, method="GET", **kw):
    """Run fn as if a request for `path` came from `ip`, so the real firewall, IDS and audit code see that address."""
    with app.test_request_context(path, method=method, environ_base={"REMOTE_ADDR": ip, "HTTP_USER_AGENT": "Demo attack tool/1.0"}):
        return fn(*a, **kw)


def _demo_account(name, totp=True, email=None, age_days=0):
    pw = secrets.token_urlsafe(18)                        # nobody signs in as the demo users; the password is thrown away
    salt, mk = secrets.token_bytes(16), secrets.token_bytes(32)
    sk, pub = new_signing_key(mk)
    d = db()
    d.execute("INSERT INTO users(username,pw_hash,kdf_salt,wrapped_mk,created,role,sign_key_enc,sign_pub,consent_at,consent_ver) "
              "VALUES(?,?,?,?,?,?,?,?,?,?)", (name, ph.hash(pw), salt, aes_encrypt(derive_kek(pw, salt), mk, b"mk"),
                                              time.time() - age_days * 86400, "user", sk, pub, time.time(), PRIVACY_VERSION))
    uid = d.execute("SELECT id FROM users WHERE username=?", (name,)).fetchone()[0]
    if totp:
        d.execute("UPDATE users SET totp_secret_enc=?, mfa_enabled=1 WHERE id=?",
                  (aes_encrypt(mk, pyotp.random_base32().encode(), b"totp"), uid))
    else:                                                 # second step by email codes only
        d.execute("UPDATE users SET mfa_enabled=1, email_enc=?, email_tag=?, email_ok=1 WHERE id=?",
                  (aes_encrypt(mk, email.encode(), b"email"), email_tag(email), uid))
    d.commit()
    if age_days < 90:
        new_recovery_codes(uid)
    return d.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone(), mk


def _demo_file(user, mk, name, text):
    data = text.encode()
    fid, _ = store_file(user, mk, name, data)
    labels = dlp_scan(name, data)
    if labels:
        set_dlp(fid, mk, labels)
        audit(f"dlp_flagged:{fid}", user["id"])
    return fid


def _demo_share(user, mk, fid, hours=168):
    """A share link without a password (the kind the user-risk score flags), made exactly like the Share page does."""
    f = db().execute("SELECT * FROM files WHERE id=?", (fid,)).fetchone()
    token, salt = secrets.token_urlsafe(32), secrets.token_bytes(16)
    key = share_key(token, "", salt)
    fkey = aes_decrypt(mk, f["wrapped_key"], fid.encode())
    db().execute("INSERT INTO shares(id,file_id,user_id,wrapped_key,name_enc,salt,has_pw,expires,max_dl,created) "
                 "VALUES(?,?,?,?,?,?,?,?,?,?)",
                 (sha(token), fid, user["id"], aes_encrypt(key, fkey, b"share-key"), aes_encrypt(key, fname(f, mk).encode(), b"share-name"),
                  salt, 0, time.time() + hours * 3600, None, time.time()))
    db().commit()
    return token


def demo_load():
    d = db()
    if d.execute(f"SELECT 1 FROM users WHERE username IN ({','.join('?' * len(DEMO_USERS))})", DEMO_USERS).fetchone():  # nosec B608 - placeholders only
        return False
    priya, mk_p = _demo_account("priya")
    rahul, mk_r = _demo_account("rahul", totp=False, email="rahul@example.com")
    _demo_account("old-intern", age_days=120)
    mallory, mk_m = _demo_account("mallory")
    # files (encrypted exactly like real uploads)
    _demo_file(priya, mk_p, "Lecture-notes-unit1.txt", "Unit 1: CIA triad, threats, vulnerabilities and controls.\n")
    _demo_file(priya, mk_p, "Project-plan.md", "# SecureVault project plan\n- Week 1: design\n- Week 2: build\n- Week 3: test\n")
    _demo_file(priya, mk_p, "Budget-2026.csv", "item,amount\nlaptop,55000\ncloud,1200\n")
    _demo_file(rahul, mk_r, "Aadhaar-copy.txt", f"Name: Rahul Kumar\nAadhaar: {DEMO_AADHAAR}\n(demo data, not a real number)\n")
    tt = _demo_file(rahul, mk_r, "Timetable.txt", "Mon 9:00 System Security\nTue 11:00 Web Application Security\n")
    _demo_share(rahul, mk_r, tt)
    _demo_file(mallory, mk_m, "notes.txt", "nothing to see here\n")
    # 1. credential stuffing: one address tries a leaked password list against several accounts (recorded like the real sign-in page)
    for victim in (priya["id"], rahul["id"]):
        _from(DEMO_IP["stuffing"], "/login", audit, "login_fail", victim, extra=str(victim))
    for guess in ("admin", "root"):
        _from(DEMO_IP["stuffing"], "/login", audit, "login_fail_unknown", extra="u:" + sha(guess)[:16])
    # 2. probing: honeypot pages and web-application-firewall blocks, through the real firewall code
    for path in ("/wp-login.php", "/.env", "/phpmyadmin/index.php"):
        _from(DEMO_IP["probe"], path, extra_checks)
    for q in ("/dashboard?q=%27%20OR%201%3D1%20--", "/dashboard?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", "/download/..%2F..%2Fdata%2Fvault.db"):
        _from(DEMO_IP["probe"], q, extra_checks)
    # 3. mallory: someone with her leaked password fails the second step, then guesses until the account locks and the address is banned
    for i in range(3):
        _from(DEMO_IP["mallory"], "/mfa", audit, "mfa_fail", mallory["id"])
    for i in range(LOCKOUT_THRESHOLD):
        _from(DEMO_IP["mallory"], "/login", audit, "login_fail", mallory["id"], extra=str(mallory["id"]))
    d.execute("UPDATE users SET failed=?, locked_until=? WHERE id=?", (LOCKOUT_THRESHOLD, time.time() + LOCKOUT_SECONDS, mallory["id"]))
    d.commit()
    _from(DEMO_IP["mallory"], "/login", audit, "login_fail_locked", mallory["id"], extra=str(mallory["id"]))
    for path in ("/admin", "/admin/users", "/reports/../admin"):
        _from(DEMO_IP["office"], path, audit, f"access_denied:admin:{path}", mallory["id"])
    for reason in ("executable", "eicar", "macro"):
        _from(DEMO_IP["office"], "/upload", audit, f"upload_rejected:{reason}", mallory["id"])
    # 4. rahul mistypes his password twice
    for i in range(2):
        _from(DEMO_IP["office"], "/login", audit, "login_fail", rahul["id"], extra=str(rahul["id"]))
    audit("demo_loaded", g.user["id"])
    return True


def demo_reset(keep_uid):
    """Wipe everything in the demo sandbox except the signed-in admin's own account and files."""
    d = db()
    for (fid,) in d.execute("SELECT id FROM files WHERE user_id!=?", (keep_uid,)).fetchall():
        purge_file(fid)
    for t in ("shares", "passkeys", "recovery_codes", "known_devices", "sessions"):
        d.execute(f"DELETE FROM {t} WHERE user_id!=?", (keep_uid,))  # nosec B608 - fixed table names
    d.execute("DELETE FROM users WHERE id!=?", (keep_uid,))
    d.execute("UPDATE users SET failed=0, locked_until=0 WHERE id=?", (keep_uid,))
    for t in ("ids_events", "bans", "alerts", "ratelimit", "audit"):
        d.execute(f"DELETE FROM {t}")  # nosec B608 - fixed table names
    d.commit()
    set_setting("audit_anchor", "demo-reset-" + secrets.token_hex(8))   # the log starts a fresh, valid chain
    audit("demo_reset", keep_uid)


@app.route("/admin/demo", methods=["GET", "POST"])
@admin_required
def admin_demo():
    if not DEMO:
        abort(404)
    if request.method == "POST":
        act = request.form.get("action")
        if act == "load":
            flash("Demo data loaded: 4 users, 6 files and a series of simulated attacks." if demo_load()
                  else "The demo data is already loaded. Reset first to load it again.")
        elif act == "reset":
            demo_reset(g.user["id"])
            flash("Demo reset: everything except your own account and files was removed.")
        return redirect(url_for("admin_demo"))
    d = db()
    n = {k: d.execute(q).fetchone()[0] for k, q in (("users", "SELECT COUNT(*) FROM users WHERE deleted=0"),
                                                   ("files", "SELECT COUNT(*) FROM files WHERE deleted_at IS NULL"),
                                                   ("alerts", "SELECT COUNT(*) FROM alerts WHERE status='open'"),
                                                   ("bans", "SELECT COUNT(*) FROM bans WHERE until>strftime('%s','now')"),
                                                   ("events", "SELECT COUNT(*) FROM audit"))}
    return page("""<a href="/admin">&larr; Admin console</a><div class=card><h2>Demo data</h2>
      <p>This is the <b>practice copy</b> of SecureVault (folder <code>data-demo</code>). Your real vault in the <code>data</code>
      folder is never touched: load and reset as often as you like.</p>
      <table><tr><th>Users</th><th>Files</th><th>Open alerts</th><th>Banned addresses</th><th>Log entries</th></tr>
      <tr><td>{{n.users}}</td><td>{{n.files}}</td><td>{{n.alerts}}</td><td>{{n.bans}}</td><td>{{n.events}}</td></tr></table>
      <h3>Load demo data</h3><ul><li><b>priya</b>: careful user with three files (Low risk)</li>
      <li><b>rahul</b>: email codes only, an Aadhaar copy (DLP), a public share link, two typos (Medium)</li>
      <li><b>old-intern</b>: not signed in for 120 days, no recovery codes (Low)</li>
      <li><b>mallory</b>: password guessed until locked, wrong MFA codes, tries admin pages, uploads malware (High)</li>
      <li>Attacks from documentation-only addresses (203.0.113.x): credential stuffing, honeypot pages,
      SQL injection, XSS and path traversal. The real firewall and intrusion detection handle them: alerts open and addresses are banned.</li></ul>
      <form method=post class=in><input type=hidden name=csrf value="{{csrf}}"><input type=hidden name=action value=load>
      <button>Load demo data</button></form>
      <form method=post class=in><input type=hidden name=csrf value="{{csrf}}"><input type=hidden name=action value=reset>
      <button class=danger>Reset demo</button></form>
      <p class=muted>Reset keeps only your own admin account and its files, and starts a fresh audit log.</p></div>""",
                n=n, csrf=g.sess["csrf"])


# ------------------------------------------------------------------ phone access (Wi-Fi mode)
def _qr(text):
    buf = io.BytesIO()
    qrcode.make(text, image_factory=qrcode.image.svg.SvgPathImage).save(buf)
    return "data:image/svg+xml;base64," + base64.b64encode(buf.getvalue()).decode()


@app.route("/ca.crt")
def ca_cert():
    """The local authority's public certificate, so a phone can trust this laptop's HTTPS. Public by design."""
    p = os.path.join(CERT_DIR, "ca.pem")
    if not os.path.exists(p):
        abort(404)
    with open(p, "rb") as f:
        der = x509.load_pem_x509_certificate(f.read()).public_bytes(serialization.Encoding.DER)
    resp = make_response(der)
    resp.headers["Content-Type"] = "application/x-x509-ca-cert"
    resp.headers["Content-Disposition"] = 'attachment; filename="SecureVault-CA.crt"'
    return resp


@app.route("/admin/phone")
@admin_required
def admin_phone():
    lan, ip = bool(app.config.get("LAN")), lan_ip()
    url = f"https://{ip}:{PORT}" if ip else ""
    return page("""<a href="/admin">&larr; Admin console</a><div class=card><h2>Open SecureVault on your phone</h2>
      {% if not lan %}<p><b>Wi-Fi mode is off.</b> SecureVault only accepts connections from this laptop.</p>
      <p>To use it from a phone or another laptop on the same Wi-Fi: close SecureVault and start it with <b>start-wifi.bat</b>
      (or <b>start-demo.bat --lan</b> for the demo). When Windows Firewall asks, allow Python on <b>private networks</b> only.</p>
      {% elif not url %}<p>Wi-Fi mode is on, but this laptop has no network address right now. Connect to Wi-Fi and reload.</p>
      {% else %}<div style="display:flex;flex-wrap:wrap;gap:24px">
        <div style="text-align:center"><h3>1. Trust the certificate (once)</h3><img src="{{qr_ca}}" width=170 height=170 alt="QR code for the certificate">
          <p><a href="/ca.crt">{{url}}/ca.crt</a></p></div>
        <div style="text-align:center"><h3>2. Open the vault</h3><img src="{{qr_url}}" width=170 height=170 alt="QR code for the vault address">
          <p><b>{{url}}</b></p></div></div>
      <h3>Trusting the certificate on the phone</h3><ul>
      <li><b>Android:</b> download it, then Settings &rarr; Security &rarr; Encryption &amp; credentials &rarr; Install a certificate &rarr; CA certificate.</li>
      <li><b>iPhone:</b> open the link in Safari, Settings &rarr; Profile Downloaded &rarr; Install, then Settings &rarr; General &rarr;
      About &rarr; Certificate Trust Settings &rarr; turn on SecureVault.</li>
      <li>Skipping this works too: the phone shows a warning you can click through.</li>
      <li>On the phone, sign in with your password and authenticator code. Passkeys only work on this laptop
      (https://localhost), because browsers do not allow passkeys on a bare network address.</li></ul>
      <h3>Keep it safe</h3><ul><li>Use Wi-Fi mode only on networks you trust (home, or for the demo). Every device on the
      network can reach the sign-in page.</li><li>Limit who can connect with the <a href="/admin/ids">allowlist</a>,
      for example only your phone's address.</li><li>Password, second factor, bans and the firewall apply to the phone exactly as to the laptop.</li>
      <li>If the laptop's Wi-Fi address changes, a new certificate is made: run trust-cert.bat again.</li></ul>{% endif %}</div>""",
                lan=lan, url=url, qr_url=_qr(url) if url else "", qr_ca=_qr(url + "/ca.crt") if url else "")
init_db()

if __name__ == "__main__":
    if "--restore" in sys.argv:
        src = sys.argv[sys.argv.index("--restore") + 1] if len(sys.argv) > sys.argv.index("--restore") + 1 else ""
        if not os.path.isfile(src):
            sys.exit("Usage: python app.py --restore <backup.svbak>   (stop the vault first)")
        try:
            n, old = restore_backup(src, os.environ.get("SV_BACKUP_PASSPHRASE") or getpass.getpass("Backup passphrase: "))
        except ValueError as e:
            sys.exit(f"Restore failed: {e}")
        print(f"Restored the database and {n} encrypted file(s).")
        if old:
            print(f"Your previous data folder was kept as: {old}")
        sys.exit(0)
    lan = "--lan" in sys.argv
    app.config["LAN"] = lan
    host = "0.0.0.0" if lan else "127.0.0.1"  # nosec B104 - all interfaces only when started with --lan
    cert_file, key_file, fresh = ensure_cert(lan)
    if DEMO:
        print("\n  DEMO MODE: using the data-demo folder. Your real vault (data folder) is not touched.")
        print("  Register an account (the first one is the admin), then Admin console > Demo data > Load demo data.")
    print(f"\n  SecureVault is running at https://localhost:{PORT}" + (f"  and  https://{lan_ip()}:{PORT}" if lan and lan_ip() else ""))
    if lan:
        print("  Wi-Fi mode: other devices on this network can open the address above.\n"
              "  If Windows Firewall asks, allow Python on PRIVATE networks only. Admin console > Open on your phone shows QR codes.")
    if fresh:
        print("  A new HTTPS certificate was created. Run trust-cert.bat once so the browser trusts it\n"
              "  (needed for passkeys, and it removes the certificate warning).")
    print("  Press Ctrl+C to stop.\n", flush=True)
    try:
        from cheroot.ssl.builtin import BuiltinSSLAdapter
        from cheroot.wsgi import Server
    except ImportError:                                       # fall back to Flask's built-in server
        app.run(host=host, port=PORT, ssl_context=(cert_file, key_file), debug=False)
        sys.exit(0)
    with app.test_request_context("/", environ_base={"REMOTE_ADDR": "127.0.0.1"}):
        changed = code_integrity_check()
    if changed:
        print("  WARNING: program files differ from the trusted version: " + ", ".join(changed))
        print("  If you just updated the vault, accept the change on Admin console > Security policy.\n")
    start_background_jobs()
    server = Server((host, PORT), app, numthreads=8)
    server.ssl_adapter = BuiltinSSLAdapter(cert_file, key_file)
    try:
        server.ssl_adapter.context.minimum_version = ssl.TLSVersion.TLSv1_2
    except Exception as e:
        print(f"  WARNING: could not enforce TLS 1.2 as the minimum ({e}).")
    _cheroot_log = server.error_log

    def quiet_log(msg="", level=20, traceback=False):         # a browser that has not trusted the certificate yet
        if "TLS connection" not in msg:                       # aborts the handshake; that is not worth a console line
            _cheroot_log(msg, level, traceback)
    server.error_log = quiet_log
    try:
        server.start()
    except KeyboardInterrupt:
        server.stop()
