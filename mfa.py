from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
import argparse
import os
import sqlite3
import time
import base64
import hashlib
import hmac
import secrets
import struct
import json

ph = PasswordHasher()

def cmd_init():
    os.makedirs("data", exist_ok=True)
    con = sqlite3.connect("data/mfa.db")
    con.execute("""
        CREATE TABLE IF NOT EXISTS users (
            email TEXT PRIMARY KEY,
            pw_hash TEXT NOT NULL,
            mfa_provider TEXT,
            totp_secret TEXT,
            phone TEXT,
            failed INTEGER DEFAULT 0,
            locked_until REAL DEFAULT 0
        )
    """)
    con.execute("""
        CREATE TABLE IF NOT EXISTS backup_codes(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT,
            salt TEXT,
            code_hash TEXT,
            used INTEGER DEFAULT 0
        )
    """)
    con.execute("""
        CREATE TABLE IF NOT EXISTS otp(
            email TEXT PRIMARY KEY,
            code_hash TEXT,
            expires REAL
        )
    """)
    con.commit()
    con.close()
    print("OK: db ready")

def cmd_register(email, password):
    email = email.lower()
    if len(password) < 8:
        print("ERR: password too short (min 8 chars)")
        return
    con = sqlite3.connect("data/mfa.db")
    try:
        con.execute("INSERT INTO users(email, pw_hash) VALUES (?, ?)",
                    (email, ph.hash(password)))
        con.commit()
        print("OK: account created")
    except sqlite3.IntegrityError:
        print("ERR: user already exists")
    finally:
        con.close()

MAX_FAILS = 5
LOCK_SECONDS = 5 * 60

def fail(con, email, failed, what):
    failed += 1
    if failed >= MAX_FAILS:
        con.execute("UPDATE users SET failed = 0, locked_until = ? WHERE email = ?",
                    (time.time() + LOCK_SECONDS, email))
        print(f"ERR: {what}. Account locked for 5 min")
    else:
        con.execute("UPDATE users SET failed = ? WHERE email = ?", (failed, email))
        print(f"ERR: {what} ({MAX_FAILS - failed} tries left)")
    con.commit()
    con.close()

def use_backup_code(con, email, code):
    raw = code.replace("-", "").strip().upper()
    rows = con.execute(
        "SELECT id, salt, code_hash FROM backup_codes WHERE email = ? AND used = 0",
        (email,)
    ).fetchall()
    for row_id, salt, code_hash in rows:
        test_hash = hashlib.sha256((salt + raw).encode()).hexdigest()
        if hmac.compare_digest(test_hash, code_hash):
            con.execute("UPDATE backup_codes SET used = 1 WHERE id = ?", (row_id,))
            con.commit()
            return True
    return False

def cmd_login(email, password, code, backup):    
    email = email.lower()
    con = sqlite3.connect("data/mfa.db")
    row = con.execute(
        "SELECT pw_hash, failed, locked_until, mfa_provider, totp_secret, phone "
        "FROM users WHERE email = ?", (email,)
    ).fetchone()

    if row is None:
        print("ERR: invalid credentials")
        con.close()
        return

    pw_hash, failed, locked_until, provider, totp_secret, phone = row

    remaining = int(locked_until - time.time())
    if remaining > 0:
        print(f"ERR: account locked, try again in {remaining}s")
        con.close()
        return

    try:
        ph.verify(pw_hash, password)
    except VerifyMismatchError:
        fail(con, email, failed, "bad password")
        return

    if provider:
        if backup is not None:
            if not use_backup_code(con, email, backup):
                fail(con, email, failed, "bad backup code")
                return
            print("INFO: backup code accepted")
        else:
            if provider in ("email", "sms") and code is None:
                issue_otp(con, email, provider, phone)
            if code is None:
                code = input("MFA code: ")
            code = code.strip()
            if provider == "totp":
                ok = totp_verify(totp_secret, code)
            else:
                ok = check_otp(con, email, code)
            if not ok:
                fail(con, email, failed, "bad or expired code")
                return

    con.execute("UPDATE users SET failed = 0, locked_until = 0 WHERE email = ?", (email,))
    con.commit()
    con.close()
    with open("data/session.json", "w") as f:
        json.dump({"email": email, "ts": time.time()}, f)
    print("OK: logged in")

TOTP_STEP = 30
TOTP_DIGITS = 6

def new_totp_secret():
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")

def totp_code(secret, step):
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    mac = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    offset = mac[-1] & 0x0F
    num = struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(num % 10**TOTP_DIGITS).zfill(TOTP_DIGITS)

def totp_now(secret):
    return totp_code(secret, int(time.time() // TOTP_STEP))

def totp_verify(secret, code):
    now = int(time.time() // TOTP_STEP)
    for step in (now - 1, now, now + 1):
        if hmac.compare_digest(totp_code(secret, step), code):
            return True
    return False

BACKUP_COUNT = 8
BACKUP_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

def make_backup_codes(con, email):
    con.execute("DELETE FROM backup_codes WHERE email = ?", (email,))
    codes = []
    for _ in range(BACKUP_COUNT):
        raw = "".join(secrets.choice(BACKUP_ALPHABET) for _ in range(10))
        salt = secrets.token_hex(8)
        code_hash = hashlib.sha256((salt + raw).encode()).hexdigest()
        con.execute("INSERT INTO backup_codes(email, salt, code_hash) VALUES (?, ?, ?)",
                    (email, salt, code_hash))
        codes.append(raw[:5] + "-" + raw[5:])
    con.commit()
    return codes

OTP_TTL = 90

def issue_otp(con, email, provider, phone=None):
    code = f"{secrets.randbelow(10**6):06d}"
    code_hash = hashlib.sha256(code.encode()).hexdigest()
    con.execute("REPLACE INTO otp(email, code_hash, expires) VALUES (?, ?, ?)",
                (email, code_hash, time.time() + OTP_TTL))
    con.commit()
    if provider == "email":
        print(f"[SIMULATED E-MAIL to {email}] Your code: {code} (valid {OTP_TTL}s)")
    else:
        print(f"[SIMULATED SMS to {phone}] Your code: {code} (valid {OTP_TTL}s)")

def check_otp(con, email, code):
    row = con.execute("SELECT code_hash, expires FROM otp WHERE email = ?",
                      (email,)).fetchone()
    if row is None or time.time() > row[1]:
        return False
    test_hash = hashlib.sha256(code.encode()).hexdigest()
    if hmac.compare_digest(row[0], test_hash):
        con.execute("DELETE FROM otp WHERE email = ?", (email,))
        con.commit()
        return True
    return False

def cmd_mfa_on_totp(email, password, code):
    email = email.lower()
    con = sqlite3.connect("data/mfa.db")
    row = con.execute("SELECT pw_hash, mfa_provider FROM users WHERE email = ?",
                      (email,)).fetchone()
    if row is None:
        print("ERR: invalid credentials")
        con.close()
        return
    try:
        ph.verify(row[0], password)
    except VerifyMismatchError:
        print("ERR: bad password")
        con.close()
        return
    if row[1]:
        print(f"ERR: MFA already enabled ({row[1]})")
        con.close()
        return

    secret = new_totp_secret()
    print("Secret (enter it manually in Google Authenticator / Authy):", secret)
    print(f"otpauth://totp/MFA-Lab:{email}?secret={secret}&issuer=MFA-Lab")

    if code is None:
        code = input("Enter 6-digit code from the app: ")
    if not totp_verify(secret, code.strip()):
        print("ERR: wrong code, MFA not enabled")
        con.close()
        return

    con.execute("UPDATE users SET mfa_provider = 'totp', totp_secret = ? WHERE email = ?",
                (secret, email))
    con.commit()
    codes = make_backup_codes(con, email)
    con.close()
    print("OK: MFA enabled (totp)")
    print("BACKUP CODES (save them now, each works once, shown only this time):")
    for c in codes:
        print("  " + c)

def cmd_logout():
    if os.path.exists("data/session.json"):
        os.remove("data/session.json")
        print("OK: logged out")
    else:
        print("INFO: no active session")

def cmd_status(email):
    email = email.lower()
    con = sqlite3.connect("data/mfa.db")
    row = con.execute("SELECT mfa_provider, failed, locked_until FROM users WHERE email = ?",
                      (email,)).fetchone()
    if row is None:
        print("ERR: no such user")
        con.close()
        return
    left = con.execute("SELECT COUNT(*) FROM backup_codes WHERE email = ? AND used = 0",
                       (email,)).fetchone()[0]
    con.close()

    provider, failed, locked_until = row
    remaining = int(locked_until - time.time())
    session = None
    if os.path.exists("data/session.json"):
        session = json.load(open("data/session.json"))["email"]

    print("email:        ", email)
    print("MFA:          ", provider or "off")
    print("backup codes: ", left, "unused")
    print("failed tries: ", f"{failed}/{MAX_FAILS}")
    print("locked:       ", f"yes, {remaining}s left" if remaining > 0 else "no")
    print("session:      ", "active" if session == email else "none")

def cmd_mfa_on_otp(email, password, provider, phone):
    email = email.lower()
    con = sqlite3.connect("data/mfa.db")
    row = con.execute("SELECT pw_hash, mfa_provider FROM users WHERE email = ?",
                      (email,)).fetchone()
    if row is None:
        print("ERR: invalid credentials")
        con.close()
        return
    try:
        ph.verify(row[0], password)
    except VerifyMismatchError:
        print("ERR: bad password")
        con.close()
        return
    if row[1]:
        print(f"ERR: MFA already enabled ({row[1]})")
        con.close()
        return

    if provider == "sms":
        if phone is None:
            phone = input("Phone number: ").strip()
        if not phone.lstrip("+").isdigit() or len(phone.lstrip("+")) < 9:
            print("ERR: invalid phone number")
            con.close()
            return

    issue_otp(con, email, provider, phone)
    code = input("Enter the code you received: ")
    if not check_otp(con, email, code.strip()):
        print("ERR: wrong or expired code, MFA not enabled")
        con.close()
        return

    con.execute("UPDATE users SET mfa_provider = ?, phone = ? WHERE email = ?",
                (provider, phone, email))
    con.commit()
    codes = make_backup_codes(con, email)
    con.close()
    print(f"OK: MFA enabled ({provider})")
    print("BACKUP CODES (save them now, each works once, shown only this time):")
    for c in codes:
        print("  " + c)

parser = argparse.ArgumentParser()
sub = parser.add_subparsers(dest="cmd")

sub.add_parser("init")
st = sub.add_parser("status")
st.add_argument("--email", required=True)
sub.add_parser("logout")

reg = sub.add_parser("register")
reg.add_argument("--email", required=True)
reg.add_argument("--password", required=True)

log = sub.add_parser("login")
log.add_argument("--email", required=True)
log.add_argument("--password", required=True)
log.add_argument("--code")
log.add_argument("--backup")

mfa = sub.add_parser("mfa")
mfa_sub = mfa.add_subparsers(dest="action")
on = mfa_sub.add_parser("on")
on.add_argument("--email", required=True)
on.add_argument("--provider", required=True, choices=["totp", "email", "sms"] )
on.add_argument("--password", required=True)
on.add_argument("--code")
on.add_argument("--phone")

args = parser.parse_args()

if args.cmd == "init":
    cmd_init()
elif args.cmd == "status":
    cmd_status(args.email)
elif args.cmd == "logout":
    cmd_logout()
elif args.cmd == "register":
    cmd_register(args.email, args.password)
elif args.cmd == "login":
    cmd_login(args.email, args.password, args.code, args.backup)
elif args.cmd == "mfa" and args.action == "on":
    if args.provider == "totp":
        cmd_mfa_on_totp(args.email, args.password, args.code)
    else:
        cmd_mfa_on_otp(args.email, args.password, args.provider, args.phone)