import sys
from app import app

# Security test: FAILS if /export is reachable without authentication.
# Vulnerability: broken access control (CWE-862) on the /export route.

client = app.test_client()

# 1. Request /export WITHOUT logging in:
response = client.get("/export")       # YOU: client.get("/export")

# 2. If it returned data (status 200), the app is vulnerable:
if response.status_code == 200:          # YOU: complete this condition
    print("FAIL: /export returned data to an unauthenticated user (broken access control)")
    sys.exit(1)      # non-zero exit tells CI the build FAILS
else:
    print("PASS: /export blocked the unauthenticated request")
    sys.exit(0)
