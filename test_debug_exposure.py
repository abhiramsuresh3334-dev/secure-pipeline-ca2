
import sys
from app import app

# Security test: FAILS if /debug/config exposes the secret key.
# Vulnerability: sensitive data exposure (CWE-200).

client = app.test_client()

# Request the page without logging in
response = client.get("/debug/config")

# Check whether the response contains the secret key
body = response.get_data(as_text=True)

if response.status_code == 200 and "secret_key" in body:
    print("FAIL: /debug/config exposed the secret_key to an unauthenticated user")
    sys.exit(1)
else:
    print("PASS: /debug/config did not expose secrets")
    sys.exit(0)
