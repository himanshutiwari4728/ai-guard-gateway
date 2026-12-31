"""Password + one-time code login, short-lived signed tokens, roles.
Add a user:  python auth.py add asha user      (role: user or reviewer)
"""
import base64, hashlib, hmac, json, os, secrets, struct, sys, time

USERS_FILE = os.environ.get("USERS_FILE", "users.json")
ROLE_TOOLS = {"user": {"search", "send_email"}, "reviewer": set()}
failures, last_code = {}, {}


def load_users():
    try:
        with open(USERS_FILE) as f:
            return json.load(f)
    except FileNotFoundError:
        return {}


def hash_password(password, salt):
    return hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=2**14, r=8, p=1).hex()


def totp(secret, step):
    digest = hmac.new(base64.b32decode(secret), struct.pack(">Q", step), "sha1").digest()
    start = digest[-1] & 15
    number = struct.unpack(">I", digest[start:start + 4])[0] & 0x7FFFFFFF
    return f"{number % 1_000_000:06d}"


def sign(data):
    key = os.environ["AUTH_SECRET"]
    if len(key) < 32:
        raise RuntimeError("AUTH_SECRET must be at least 32 characters")
    return hmac.new(key.encode(), data.encode(), "sha256").hexdigest()


def login(name, password, code):
    count, since = failures.get(name, (0, time.time()))
    if time.time() - since > 900:
        count, since = 0, time.time()
    if count >= 5:
        return None  # locked for up to 15 minutes
    user = load_users().get(name)
    step = int(time.time() // 30)
    ok = (user is not None
          and hmac.compare_digest(hash_password(password, user["salt"]).encode(), user["hash"].encode())
          and hmac.compare_digest(totp(user["totp"], step).encode(), code.encode())
          and last_code.get(name) != step)  # a code works only once
    if not ok:
        failures[name] = (count + 1, since)
        return None
    last_code[name] = step
    failures.pop(name, None)
    body = base64.urlsafe_b64encode(json.dumps(
        {"user": name, "exp": time.time() + 900}).encode()).decode()
    return f"{body}.{sign(body)}"


def verify(token):
    try:
        body, signature = token.split(".")
        if not hmac.compare_digest(signature.encode(), sign(body).encode()):
            return None
        data = json.loads(base64.urlsafe_b64decode(body))
    except ValueError:
        return None
    user = load_users().get(data["user"])
    if not user or data["exp"] < time.time():
        return None
    return {"user": data["user"], "role": user["role"], "tools": ROLE_TOOLS[user["role"]]}


if __name__ == "__main__" and sys.argv[1:2] == ["add"]:
    name, role = sys.argv[2], sys.argv[3]
    assert role in ROLE_TOOLS, "role must be user or reviewer"
    users, salt = load_users(), secrets.token_hex(16)
    seed = base64.b32encode(secrets.token_bytes(20)).decode()
    password = input("New password: ")
    assert len(password) >= 12, "use at least 12 characters"
    users[name] = {"salt": salt, "hash": hash_password(password, salt), "totp": seed, "role": role}
    with open(USERS_FILE, "w") as f:
        json.dump(users, f)
    print("Add this key to an authenticator app:", seed)
