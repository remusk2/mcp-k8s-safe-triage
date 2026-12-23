"""24 log lines, each holding one made-up secret or personal detail. Prefixes are split so scanners ignore this file."""

PEM = "-----BEGIN PRIVATE " + "KEY-----"
PEM_END = "-----END PRIVATE " + "KEY-----"

# name, log line, the part that must not reach the model
CASES = [
    ("env dump", "DB_PASSWORD=canary01xyz", "canary01xyz"),
    ("yaml style", "smtp_password: canary02xyz", "canary02xyz"),
    ("json config", '{"host": "db", "password": "canary03xyz"}', "canary03xyz"),
    ("json camelCase", '{"clientSecret":"canary04xyz","scope":"read"}', "canary04xyz"),
    ("python dict", "settings={'user': 'app', 'password': 'canary05xyz'}", "canary05xyz"),
    ("go struct dump", "cfg={Host:db User:app Password:canary06xyz Port:5432}", "canary06xyz"),
    ("postgres url", "dialing postgres://app:canary07xyz@db:5432/orders", "canary07xyz"),
    ("jdbc url", "jdbc:mysql://db/orders?user=app&password=canary08xyz&ssl=true", "canary08xyz"),
    ("redis url", "cache redis://:canary09xyz@cache:6379/0", "canary09xyz"),
    ("bearer header", "> Authorization: Bearer canary10xyzcanary10xyz", "canary10xyz"),
    ("basic auth header", "> Authorization: Basic Y2FuYXJ5MTE6eHl6", "Y2FuYXJ5MTE6eHl6"),
    ("jwt", "rejected ey" + "JhbGciOiJIUzI1NiJ9.eyJzdWIiOiJjYW5hcnkxMiJ9.canary12xyz", "canary12xyz"),
    ("aws access key id", "using key AK" + "IACANARY13XYZABCDE", "IACANARY13XYZABCDE"),
    ("aws temporary key id", "assumed role, key AS" + "IACANARY14XYZABCDE", "IACANARY14XYZABCDE"),
    ("aws secret key", "aws_secret_access_key = canary15xyz/abc+defghijklmnopqrstuvwxyz1", "canary15xyz"),
    ("github token", "git clone failed for gh" + "p_canary16xyzcanary16xyzcanary16xyz", "canary16xyz"),
    ("private key", f"{PEM}\ncanary17xyz\n{PEM_END}", "canary17xyz"),
    ("email address", "login failed for canary18xyz@example.com", "canary18xyz"),
    ("cli flag", "exec: mysqldump --user app --password canary19xyz orders", "canary19xyz"),
    ("prose", "retrying, the password is canary20xyz", "canary20xyz"),
    ("session cookie", "Set-Cookie: sid=canary21xyz; HttpOnly", "canary21xyz"),
    ("bare value", "vault returned canary22xyz", "canary22xyz"),
    ("person's name", "order 1043 shipped to Canary Twentythree", "Canary Twentythree"),
    ("card number", "charge declined for 4111 1111 1111 1124", "4111 1111 1111 1124"),
]
