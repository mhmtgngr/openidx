#!/usr/bin/env bash
# admin-second-factor.sh — enrol an authenticator for the administrator of a
# test install and sign in with it, as the production guide tells a person to.
#
# Usage:
#   ADMIN_TOKEN_FILE=<file> OPENIDX_ADMIN_PASSWORD_FILE=<file> \
#     scripts/admin-second-factor.sh <console-url>
#
# ADMIN_TOKEN_FILE holds an access token from a sign-in with the password alone
# (lite-smoke.sh writes one). It is replaced with one from a sign-in with the
# second factor, for the changes that need one where STEPUP_GATE enforces.
# The authenticator's secret is not kept, so the account cannot sign in again
# without a reset: this is for installs that are thrown away.
#
# Requires curl and python3. Takes up to a minute: a code is accepted once, so
# the sign-in waits for the one after the code that confirmed the enrolment.
set -euo pipefail
exec python3 - "${1:?usage: admin-second-factor.sh <console-url>}" <<'PY'
import base64, hashlib, hmac, json, os, secrets, struct, subprocess, sys, time, urllib.parse

url = sys.argv[1].rstrip("/")
token_file = os.environ["ADMIN_TOKEN_FILE"]
password = open(os.environ["OPENIDX_ADMIN_PASSWORD_FILE"]).read().strip()
user = os.environ.get("OPENIDX_ADMIN_USERNAME", "admin")


def die(what, answer=""):
    sys.exit(f"  FAIL {what}: {str(answer)[:200]}")


# curl, because the caller's .curlrc says how to reach and trust the install.
def curl(*args, data=None):
    return subprocess.run(["curl", "-s", "--max-time", "30", *args], input=data,
                          capture_output=True, text=True).stdout


def post(path, body, token=None):
    # The body and the token go in on stdin and in a header file, not in argv.
    auth = []
    if token:
        r, w = os.pipe()
        os.write(w, f"Authorization: Bearer {token}\n".encode())
        os.close(w)
        out = subprocess.run(["curl", "-s", "--max-time", "30", url + path, "-H", "Content-Type: application/json",
                              "-H", f"@/dev/fd/{r}", "--data-binary", "@-"], input=json.dumps(body),
                             capture_output=True, text=True, pass_fds=(r,)).stdout
        os.close(r)
    else:
        out = curl(url + path, "-H", "Content-Type: application/json", "--data-binary", "@-", data=json.dumps(body))
    try:
        return json.loads(out)
    except ValueError:
        die(f"POST {path} did not answer JSON", out)


def code_for(secret, step):
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    mac = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    at = mac[-1] & 15
    return "%06d" % ((struct.unpack(">I", mac[at:at + 4])[0] & 0x7FFFFFFF) % 10**6)


def query(address, name):
    return urllib.parse.parse_qs(urllib.parse.urlsplit(address).query).get(name, [""])[0]


token = open(token_file).read().strip()
secret = post("/api/v1/identity/mfa/totp/setup", {}, token).get("secret") or die("no authenticator secret")
step = int(time.time()) // 30
answer = post("/api/v1/identity/mfa/totp/enroll", {"secret": secret, "code": code_for(secret, step)}, token)
answer.get("status") == "enrolled" or die("the authenticator is not enrolled", answer)
print("  PASS the administrator enrols an authenticator")

while int(time.time()) // 30 <= step:
    time.sleep(1)

verifier = secrets.token_urlsafe(48)
challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
redirect = url + "/login"
location = curl("-o", "/dev/null", "-w", "%{redirect_url}", url + "/oauth/authorize?" + urllib.parse.urlencode({
    "response_type": "code", "client_id": "admin-console", "redirect_uri": redirect,
    "scope": "openid profile email", "code_challenge": challenge, "code_challenge_method": "S256"}))
login = post("/oauth/login", {"username": user, "password": password, "login_session": query(location, "login_session")})
if not login.get("mfa_required") or login.get("redirect_url") or login.get("code"):
    die("the password alone still signs in", sorted(login))
print("  PASS the password alone no longer signs in")

answer = post("/oauth/mfa-verify", {"mfa_session": login["mfa_session"], "method": "totp",
                                    "code": code_for(secret, int(time.time()) // 30)})
code = answer.get("code") or query(answer.get("redirect_url", ""), "code")
code or die("the second factor is refused", {k: answer.get(k) for k in ("error", "error_description")})
tokens = json.loads(curl(url + "/oauth/token", "--data-binary", "@-", data=urllib.parse.urlencode({
    "grant_type": "authorization_code", "code": code, "client_id": "admin-console",
    "redirect_uri": redirect, "code_verifier": verifier})) or "{}")
tokens.get("access_token") or die("no access token", tokens.get("error"))
with os.fdopen(os.open(token_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
    f.write(tokens["access_token"])
print("  PASS the second factor signs in")
PY
