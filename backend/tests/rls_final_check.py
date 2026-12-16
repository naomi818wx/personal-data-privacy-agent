
import os
from pathlib import Path

from dotenv import load_dotenv
from supabase import create_client


# Load .env from backend folder
BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")

URL = os.getenv("SUPABASE_URL")
KEY = os.getenv("SUPABASE_KEY")

A_EMAIL = os.getenv("USER_A_EMAIL")
A_PASSWORD = os.getenv("USER_A_PASSWORD")
B_EMAIL = os.getenv("USER_B_EMAIL")
B_PASSWORD = os.getenv("USER_B_PASSWORD")

if not all([URL, KEY, A_EMAIL, A_PASSWORD, B_EMAIL, B_PASSWORD]):
    raise ValueError("Missing environment variables in .env")


def login(email, password):
    client = create_client(URL, KEY)
    response = client.auth.sign_in_with_password({
        "email": email,
        "password": password
    })
    return client, response.user.id


client_a, user_a = login(A_EMAIL, A_PASSWORD)
client_b, user_b = login(B_EMAIL, B_PASSWORD)

# Anonymous client: no user login
anon_client = create_client(URL, KEY)

results = []


def record(name, passed, detail=""):
    status = "PASS" if passed else "FAIL"
    results.append((status, name, detail))
    print(f"{status:5} | {name} | {detail}")


def is_rls_denial(exc):
    code = getattr(exc, "code", None)
    message = str(exc).lower()
    return code == "42501" or "row-level security" in message


print("\n=== 1. Cross-user data integrity ===")

# Create a test risk assessment owned by User B
risk = (
    client_b.table("risk_assessment")
    .insert({
        "user_id": user_b,
        "risk_score": 23,
        "risk_level": "low"
    })
    .select("risk_id")
    .single()
    .execute()
    .data
)

risk_id = risk["risk_id"]

# User A attempts to change User B's risk score
try:
    response = (
        client_a.table("risk_assessment")
        .update({"risk_score": 999})
        .eq("risk_id", risk_id)
        .select("risk_id")
        .execute()
    )

    update_blocked = not response.data

except Exception as exc:
    update_blocked = is_rls_denial(exc)

# User A attempts to delete User B's risk assessment
try:
    response = (
        client_a.table("risk_assessment")
        .delete()
        .eq("risk_id", risk_id)
        .select("risk_id")
        .execute()
    )

    delete_blocked = not response.data

except Exception as exc:
    delete_blocked = is_rls_denial(exc)

# User B checks the original record and value
check = (
    client_b.table("risk_assessment")
    .select("risk_id, risk_score, risk_level")
    .eq("risk_id", risk_id)
    .limit(1)
    .execute()
)

integrity_ok = (
    len(check.data) == 1
    and check.data[0]["risk_score"] == 23
    and check.data[0]["risk_level"] == "low"
)

record("Cross-user UPDATE blocked", update_blocked)
record("Cross-user DELETE blocked", delete_blocked)
record("Original data unchanged", integrity_ok)


print("\n=== 2. Unauthenticated access ===")

# Anonymous user attempts to read private risk data
try:
    response = (
        anon_client.table("risk_assessment")
        .select("risk_id")
        .limit(5)
        .execute()
    )

    anonymous_read_blocked = not response.data

except Exception as exc:
    anonymous_read_blocked = is_rls_denial(exc)

record(
    "Anonymous SELECT blocked",
    anonymous_read_blocked
)

# Anonymous user attempts to insert a risk assessment
try:
    response = (
        anon_client.table("risk_assessment")
        .insert({
            "user_id": user_b,
            "risk_score": 50,
            "risk_level": "medium"
        })
        .select("risk_id")
        .execute()
    )

    anonymous_insert_blocked = not response.data

except Exception as exc:
    anonymous_insert_blocked = is_rls_denial(exc)

record(
    "Anonymous INSERT blocked",
    anonymous_insert_blocked
)


print("\n=== 3. Provider account protection ===")

# Find an active provider
provider = (
    client_a.table("provider_account")
    .select("provider_account_id, provider_name")
    .eq("is_active", True)
    .limit(1)
    .execute()
)

if not provider.data:
    raise RuntimeError("No active provider account found")

provider_id = provider.data[0]["provider_account_id"]
original_name = provider.data[0]["provider_name"]

# User A attempts to update provider name
try:
    response = (
        client_a.table("provider_account")
        .update({"provider_name": "RLS UNAUTHORISED CHANGE"})
        .eq("provider_account_id", provider_id)
        .select("provider_account_id")
        .execute()
    )

    provider_update_blocked = not response.data

except Exception as exc:
    provider_update_blocked = is_rls_denial(exc)

# Verify the original provider name remains unchanged
provider_check = (
    client_a.table("provider_account")
    .select("provider_name")
    .eq("provider_account_id", provider_id)
    .limit(1)
    .execute()
)

provider_unchanged = (
    len(provider_check.data) == 1
    and provider_check.data[0]["provider_name"] == original_name
)

record("Provider UPDATE blocked", provider_update_blocked)
record("Provider name unchanged", provider_unchanged)

# User A attempts to delete provider account
try:
    response = (
        client_a.table("provider_account")
        .delete()
        .eq("provider_account_id", provider_id)
        .select("provider_account_id")
        .execute()
    )

    provider_delete_blocked = not response.data

except Exception as exc:
    provider_delete_blocked = is_rls_denial(exc)

# Verify provider still exists
provider_exists = (
    client_a.table("provider_account")
    .select("provider_account_id")
    .eq("provider_account_id", provider_id)
    .limit(1)
    .execute()
)

record(
    "Provider DELETE blocked",
    provider_delete_blocked
)

record(
    "Provider record still exists",
    len(provider_exists.data) == 1
)


print("\n=== Final result ===")

passed = sum(1 for result in results if result[0] == "PASS")
failed = sum(1 for result in results if result[0] == "FAIL")

print(f"Total checks: {len(results)}")
print(f"Passed: {passed}")
print(f"Failed: {failed}")

if failed == 0:
    print("FINAL RESULT: ALL FINAL CHECKS PASSED")
else:
    print("FINAL RESULT: REVIEW FAILED CHECKS")


# Clean up the test risk assessment using its owner account
try:
    client_b.table("risk_assessment").delete().eq(
        "risk_id", risk_id
    ).execute()

    print("Test risk assessment cleaned up.")

except Exception as exc:
    print("Please manually review test risk assessment:", exc)
