"""Test a dedicated FTP account confined to the public HL Awards site root.
No credential, applicant record, file content, or listing is written to logs.
The only write is an unpredictable short-lived text file owned by this test.
"""
import ftplib
import hashlib
import io
import json
import os
import re
import secrets
import ssl
import sys
import urllib.error
import urllib.request

HOST = "server35.hosting.reg.ru"
BASE = "https://hlawards.com/"
MAX_READ = 2_000_000

def public_read(path):
    req = urllib.request.Request(BASE + path, headers={"Cache-Control": "no-cache", "User-Agent": "HL-Awards owner transfer verifier"})
    with urllib.request.urlopen(req, timeout=20) as res:
        if res.geturl().split("/")[2] != "hlawards.com":
            raise ValueError("unexpected public host")
        data = res.read(MAX_READ + 1)
        if len(data) > MAX_READ:
            raise ValueError("public file too large")
        return data

def ftp_read(ftp, path):
    out = io.BytesIO()
    def append(chunk):
        if out.tell() + len(chunk) > MAX_READ:
            raise ValueError("remote file too large")
        out.write(chunk)
    ftp.retrbinary("RETR " + path, append)
    return out.getvalue()

def parse_config(raw):
    cfg = json.loads(raw)
    if not isinstance(cfg, dict) or set(cfg) != {"user", "password"}:
        raise ValueError("expected credential object")
    if not isinstance(cfg["user"], str) or not re.fullmatch(r"u[0-9]+_[A-Za-z0-9_-]+", cfg["user"]):
        raise ValueError("dedicated FTP user required")
    if not isinstance(cfg["password"], str) or not cfg["password"] or any(c in cfg["password"] for c in "\r\n"):
        raise ValueError("invalid credential")
    return cfg

def verify_transfer(ftp, request=public_read, nonce=None):
    live = request("?hl_owner_check=1")
    index = ftp_read(ftp, "index.html")
    if hashlib.sha256(live).digest() != hashlib.sha256(index).digest():
        raise ValueError("FTP root or live content differs; no write performed")
    print("READ_AND_SITE_ROOT_VERIFIED")
    nonce = nonce or secrets.token_hex(18)
    if not re.fullmatch(r"[a-z0-9]{12,64}", nonce):
        raise ValueError("invalid nonce")
    name = "hl-connectivity-" + nonce + ".txt"
    payload = ("hlawards-connectivity " + nonce + "\n").encode("ascii")
    # Unique name with no pre-existing file; never overwrite another file.
    try:
        ftp.size(name)
    except ftplib.error_perm as e:
        if not str(e).startswith("550"):
            raise
    else:
        raise ValueError("test file already exists")
    attempted = False
    try:
        attempted = True
        ftp.storbinary("STOR " + name, io.BytesIO(payload))
        if ftp_read(ftp, name) != payload or request(name + "?v=" + nonce) != payload:
            raise ValueError("test bytes differ")
        print("WRITE_AND_PUBLIC_HTTPS_VERIFIED")
    finally:
        if attempted:
            try:
                ftp.delete(name)
            except ftplib.error_perm as e:
                if not str(e).startswith("550"):
                    raise
    # Confirm that the temporary probe no longer exists on the server.
    try:
        ftp.size(name)
    except ftplib.error_perm as e:
        if not str(e).startswith("550"):
            raise
    else:
        raise ValueError("temporary test file still exists")
    print("TEST_FILE_REMOVED")

def self_test():
    class Fake:
        def __init__(self):
            self.files = {"index.html": b"<html>test</html>"}
        def retrbinary(self, command, append):
            append(self.files[command[5:]])
        def size(self, name):
            if name not in self.files:
                raise ftplib.error_perm("550 File unavailable")
            return len(self.files[name])
        def storbinary(self, command, f):
            self.files[command[5:]] = f.read()
        def delete(self, name):
            del self.files[name]
    f = Fake()
    def get_public(path):
        path = path.split("?")[0] or "index.html"
        return f.files[path]
    verify_transfer(f, get_public, "test0123456789")
    assert set(f.files) == {"index.html"}
    f = Fake()
    try:
        verify_transfer(f, lambda p: b"wrong", "test0123456789")
    except ValueError:
        pass
    else:
        raise AssertionError("incorrect root should block any write")
    assert set(f.files) == {"index.html"}
    f = Fake()
    def failed_public(path):
        return f.files["index.html"] if path.startswith("?") else b"wrong"
    try:
        verify_transfer(f, failed_public, "test0123456789")
    except ValueError:
        pass
    else:
        raise AssertionError("public verification failure should stop")
    assert set(f.files) == {"index.html"}
    try:
        parse_config('{"user":"u1234567","password":"example"}')
    except ValueError:
        pass
    else:
        raise AssertionError("primary account must not be used")
    print("SELF_TEST_PASS: success, wrong root rejection, failed verification cleanup, dedicated credential requirement")

def main():
    if "--self-test" in sys.argv:
        self_test()
        return 0
    raw = os.environ.get("HL_FTPS_CREDENTIALS", "")
    if not raw:
        print("AUTHORIZATION_MISSING: dedicated hosting credential not configured")
        return 3
    try:
        cfg = parse_config(raw)
        ftp = ftplib.FTP_TLS(context=ssl.create_default_context(), timeout=20)
        try:
            ftp.connect(HOST, 21)
            ftp.auth()
            ftp.login(cfg["user"], cfg["password"])
            ftp.prot_p()
            ftp.set_pasv(True)
            ftp.cwd("/")
            ftp.voidcmd("TYPE I")
            verify_transfer(ftp)
        finally:
            ftp.close()
    except Exception as exc:
        # Do not log raw errors: server responses can contain credential details.
        print("CONNECTION_OR_VERIFICATION_FAILED:", type(exc).__name__)
        return 1
    return 0

if __name__ == "__main__":
    sys.exit(main())
