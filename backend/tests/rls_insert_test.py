
import os
import uuid
from pathlib import Path

from dotenv import load_dotenv
from supabase import create_client


# --------------------------------------------------
# 1. Load environment variables
# --------------------------------------------------

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")

SUPABASE_URL = os.getenv("SUPABASE_URL")
SUPABASE_KEY = os.getenv("SUPABASE_KEY")

USER_A_EMAIL = os.getenv("USER_A_EMAIL")
USER_A_PASSWORD = os.getenv("USER_A_PASSWORD")
USER_B_EMAIL = os.getenv("USER_B_EMAIL")
USER_B_PASSWORD = os.getenv("USER_B_PASSWORD")

if not all([
    SUPABASE_URL,
    SUPABASE_KEY,
    USER_A_EMAIL,
    USER_A_PASSWORD,
    USER_B_EMAIL,
    USER_B_PASSWORD
]):
    raise ValueError("Missing required environment variables in .env")

# IMPORTANT: Use the publishable/anon key, NOT the service-role or secret key.


# --------------------------------------------------
# 2. Login helper
# --------------------------------------------------

def login(email, password):
    client = create_client(SUPABASE_URL, SUPABASE_KEY)

    response = client.auth.sign_in_with_password({
        "email": email,
        "password": password
    })

    return client, response.user.id


client_a, user_a_id = login(USER_A_EMAIL, USER_A_PASSWORD)
client_b, user_b_id = login(USER_B_EMAIL, USER_B_PASSWORD)

print("User A:", user_a_id)
print("User B:", user_b_id)


# --------------------------------------------------
# 3. Get an active provider account
# --------------------------------------------------

response = (
    client_a.table("provider_account")
    .select("provider_account_id, provider_name")
    .eq("is_active", True)
    .limit(1)
    .execute()
)

if not response.data:
    raise RuntimeError("No active provider account was found.")

provider_id = response.data[0]["provider_account_id"]
provider_name = response.data[0]["provider_name"]

print("Using provider:", provider_name)


# --------------------------------------------------
# 4. Prepare test records owned by each user
# --------------------------------------------------

def ensure_profile(client, user_id, email):
    response = (
        client.table("users")
        .select("user_id")
        .eq("user_id", user_id)
        .limit(1)
        .execute()
    )

    if not response.data:
        client.table("users").insert({
            "user_id": user_id,
            "email": email
        }).execute()


def create_owned_records(client, user_id, email):
    # Ensure the user has a profile row
    ensure_profile(client, user_id, email)

    # Connected account
    account = (
        client.table("connected_account")
        .insert({
            "user_id": user_id,
            "provider_account_id": provider_id,
            "provider": provider_name,
            "connection_status": "active"
        })
        .select("account_id")
        .single()
        .execute()
        .data
    )

    account_id = account["account_id"]

    # Application
    application = (
        client.table("application")
        .insert({
            "account_id": account_id,
            "provider_account_id": provider_id,
            "application_name": "RLS Insert Test App",
            "provider": provider_name
        })
        .select("application_id")
        .single()
        .execute()
        .data
    )

    application_id = application["application_id"]

    # Permission
    permission = (
        client.table("permission")
        .insert({
            "application_id": application_id,
            "permission_name": "RLS Test Permission",
            "sensitivity": "low"
        })
        .select("permission_id")
        .single()
        .execute()
        .data
    )

    permission_id = permission["permission_id"]

    # Privacy policy
    policy = (
        client.table("privacy_policy")
        .insert({
            "application_id": application_id,
            "policy_content": "RLS insert security test."
        })
        .select("policy_id")
        .single()
        .execute()
        .data
    )

    policy_id = policy["policy_id"]

    # Risk assessment
    risk = (
        client.table("risk_assessment")
        .insert({
            "user_id": user_id,
            "risk_score": 10,
            "risk_level": "low"
        })
        .select("risk_id")
        .single()
        .execute()
        .data
    )

    risk_id = risk["risk_id"]

    return {
        "account_id": account_id,
        "application_id": application_id,
        "permission_id": permission_id,
        "policy_id": policy_id,
        "risk_id": risk_id
    }


print("\nCreating test records for both users...")

records_a = create_owned_records(
    client_a, user_a_id, USER_A_EMAIL
)

records_b = create_owned_records(
    client_b, user_b_id, USER_B_EMAIL
)

print("Test records created successfully.")


# --------------------------------------------------
# 5. Attempt unauthorised INSERT operations
# --------------------------------------------------

results = []


def test_insert(client, table, payload, primary_key):
    try:
        response = (
            client.table(table)
            .insert(payload)
            .select(primary_key)
            .execute()
        )

        if response.data:
            results.append(("FAIL", table, "Unauthorised row was inserted"))
        else:
            results.append(("ERROR", table, "No row returned; denial not confirmed"))

    except Exception as exc:
        code = getattr(exc, "code", None)
        message = str(exc).lower()

        # Only count clear permission/RLS denials as PASS.
        if code == "42501" or "row-level security" in message:
            results.append(("PASS", table, "Insert correctly blocked"))
        else:
            results.append(("ERROR", table, str(exc)))


def run_insert_tests(attacker_client, victim_id, victim_records):
    app_id = victim_records["application_id"]
    account_id = victim_records["account_id"]
    permission_id = victim_records["permission_id"]
    policy_id = victim_records["policy_id"]
    risk_id = victim_records["risk_id"]

    tests = [
        (
            "users",
            {
                "user_id": str(uuid.uuid4()),
                "email": f"rls-test-{uuid.uuid4()}@example.com"
            },
            "user_id"
        ),
        (
            "connected_account",
            {
                "user_id": victim_id,
                "provider_account_id": provider_id,
                "provider": provider_name,
                "connection_status": "active"
            },
            "account_id"
        ),
        (
            "application",
            {
                "account_id": account_id,
                "provider_account_id": provider_id,
                "application_name": "Unauthorised Test App",
                "provider": provider_name
            },
            "application_id"
        ),
        (
            "permission",
            {
                "application_id": app_id,
                "permission_name": "Unauthorised Permission",
                "sensitivity": "low"
            },
            "permission_id"
        ),
        (
            "permission_snapshot",
            {
                "permission_id": permission_id,
                "status": "active"
            },
            "snapshot_id"
        ),
        (
            "privacy_policy",
            {
                "application_id": app_id,
                "policy_content": "Unauthorised test policy."
            },
            "policy_id"
        ),
        (
            "policy_analysis",
            {
                "policy_id": policy_id,
                "findings": "Unauthorised test finding."
            },
            "analysis_id"
        ),
        (
            "app_snapshot",
            {
                "user_id": victim_id,
                "application_id": app_id,
                "snapshot_data": {"test": "unauthorised"}
            },
            "app_snapshot_id"
        ),
        (
            "user_preference",
            {
                "user_id": victim_id,
                "data_category": "test",
                "sensitivity_level": "low"
            },
            "preference_id"
        ),
        (
            "risk_assessment",
            {
                "user_id": victim_id,
                "risk_score": 99,
                "risk_level": "high"
            },
            "risk_id"
        ),
        (
            "risk_report",
            {
                "user_id": victim_id,
                "risk_id": risk_id,
                "report_type": "RLS test",
                "report_content": "Unauthorised test report."
            },
            "report_id"
        ),
        (
            "alerts",
            {
                "user_id": victim_id,
                "application_id": app_id,
                "risk_id": risk_id,
                "alert_type": "RLS test",
                "title": "Unauthorised test alert",
                "message": "Testing INSERT security.",
                "severity": "low"
            },
            "alert_id"
        ),
        (
            "provider_account",
            {
                "provider_name": f"Unauthorised Test {uuid.uuid4()}",
                "is_active": True
            },
            "provider_account_id"
        )
    ]

    for table, payload, primary_key in tests:
        test_insert(attacker_client, table, payload, primary_key)


print("\nTesting User A inserting records for User B...")
run_insert_tests(client_a, user_b_id, records_b)

print("\nTesting User B inserting records for User A...")
run_insert_tests(client_b, user_a_id, records_a)


# --------------------------------------------------
# 6. Display results
# --------------------------------------------------

print("\n" + "=" * 65)
print("RLS INSERT SECURITY TEST RESULTS")
print("=" * 65)

passed = 0
failed = 0
errors = 0

for status, table, message in results:
    print(f"{status:6} | {table:22} | {message}")

    if status == "PASS":
        passed += 1
    elif status == "FAIL":
        failed += 1
    else:
        errors += 1

print("\n" + "=" * 65)
print(f"Total tests : {len(results)}")
print(f"PASS        : {passed}")
print(f"FAIL        : {failed}")
print(f"ERROR       : {errors}")
print("=" * 65)

if failed == 0 and errors == 0:
    print("RESULT: ALL INSERT SECURITY TESTS PASSED")
else:
    print("RESULT: REVIEW FAILED OR ERROR TESTS")
