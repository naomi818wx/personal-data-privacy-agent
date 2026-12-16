
import os
import json
import uuid
from dotenv import load_dotenv
from supabase import create_client

load_dotenv()

URL = os.getenv("SUPABASE_URL")
KEY = os.getenv("SUPABASE_KEY")

if not URL or not KEY:
    raise RuntimeError("Missing Supabase URL or anon/publishable key.")

def login(email, password):
    client = create_client(URL, KEY)
    result = client.auth.sign_in_with_password({
        "email": email,
        "password": password
    })
    return client, result.user.id

def insert(client, table, payload):
    result = client.table(table).insert(payload).execute()
    if not result.data:
        raise RuntimeError(f"Could not create test record in {table}")
    return result.data[0]

def get_record(client, table, pk, record_id):
    result = (
        client.table(table)
        .select("*")
        .eq(pk, record_id)
        .execute()
    )
    return result.data

def run_test(name, function):
    try:
        passed, detail = function()
        status = "PASS" if passed else "FAIL"
    except Exception as exc:
        status = "ERROR"
        detail = str(exc)

    results.append((name, status, detail))
    print(f"[{status}] {name}: {detail}")

results = []

# --------------------------------------------------
# 1. Authenticate both users
# --------------------------------------------------

print("\n=== AUTHENTICATION ===")

client_a, user_a = login(
    os.getenv("USER_A_EMAIL"),
    os.getenv("USER_A_PASSWORD")
)

client_b, user_b = login(
    os.getenv("USER_B_EMAIL"),
    os.getenv("USER_B_PASSWORD")
)

if user_a == user_b:
    raise RuntimeError("Both accounts resolved to the same user ID.")

print("User A:", user_a)
print("User B:", user_b)

# --------------------------------------------------
# 2. Prepare user profiles
# --------------------------------------------------

def ensure_profile(client, user_id, email):
    existing = get_record(client, "users", "user_id", user_id)

    if not existing:
        insert(client, "users", {
            "user_id": user_id,
            "email": email
        })

ensure_profile(client_a, user_a, os.getenv("USER_A_EMAIL"))
ensure_profile(client_b, user_b, os.getenv("USER_B_EMAIL"))

# --------------------------------------------------
# 3. Retrieve an active shared provider
# --------------------------------------------------

provider_result = (
    client_a.table("provider_account")
    .select("provider_account_id")
    .eq("provider_account_id",
        "f4a903e5-7ba6-497e-961c-8590c9c849be")
    .eq("is_active", True)
    .execute()
)

if not provider_result.data:
    raise RuntimeError("Active test provider is not accessible.")

provider_id = provider_result.data[0]["provider_account_id"]

# --------------------------------------------------
# 4. Create separate test records
# --------------------------------------------------

def create_test_data(client, user_id, label):

    account = insert(client, "connected_account", {
        "user_id": user_id,
        "provider_account_id": provider_id,
        "provider": "RLS Test Provider",
        "connection_status": "active"
    })

    application = insert(client, "application", {
        "account_id": account["account_id"],
        "provider_account_id": provider_id,
        "application_name": f"RLS Test App {label}",
        "provider": "RLS Test Provider"
    })

    permission = insert(client, "permission", {
        "application_id": application["application_id"],
        "permission_name": f"RLS Test Permission {label}",
        "sensitivity": "low"
    })

    permission_snapshot = insert(client, "permission_snapshot", {
        "permission_id": permission["permission_id"],
        "status": "granted"
    })

    policy = insert(client, "privacy_policy", {
        "application_id": application["application_id"],
        "policy_content": f"RLS test policy {label}"
    })

    analysis = insert(client, "policy_analysis", {
        "policy_id": policy["policy_id"],
        "findings": f"RLS test findings {label}"
    })

    app_snapshot = insert(client, "app_snapshot", {
        "user_id": user_id,
        "application_id": application["application_id"],
        "snapshot_data": {"test": label}
    })

    preference = insert(client, "user_preference", {
        "user_id": user_id,
        "data_category": f"RLS test {label}",
        "sensitivity_level": "low"
    })

    risk = insert(client, "risk_assessment", {
        "user_id": user_id,
        "risk_score": 10,
        "risk_level": "low"
    })

    report = insert(client, "risk_report", {
        "user_id": user_id,
        "risk_id": risk["risk_id"],
        "report_type": "RLS test",
        "report_content": f"Test report {label}"
    })

    alert = insert(client, "alerts", {
        "user_id": user_id,
        "application_id": application["application_id"],
        "risk_id": risk["risk_id"],
        "alert_type": "RLS test",
        "title": f"Test alert {label}",
        "message": f"Test message {label}"
    })

    return {
        "users": user_id,
        "connected_account": account["account_id"],
        "application": application["application_id"],
        "permission": permission["permission_id"],
        "permission_snapshot": permission_snapshot["snapshot_id"],
        "privacy_policy": policy["policy_id"],
        "policy_analysis": analysis["analysis_id"],
        "app_snapshot": app_snapshot["app_snapshot_id"],
        "user_preference": preference["preference_id"],
        "risk_assessment": risk["risk_id"],
        "risk_report": report["report_id"],
        "alerts": alert["alert_id"]
    }

print("\n=== CREATING TEST RECORDS ===")

records_a = create_test_data(client_a, user_a, "A")
records_b = create_test_data(client_b, user_b, "B")

print("User A test records created.")
print("User B test records created.")

# --------------------------------------------------
# 5. Cross-user SELECT tests
# --------------------------------------------------

print("\n=== CROSS-USER READ TESTS ===")

primary_keys = {
    "users": "user_id",
    "connected_account": "account_id",
    "application": "application_id",
    "permission": "permission_id",
    "permission_snapshot": "snapshot_id",
    "privacy_policy": "policy_id",
    "policy_analysis": "analysis_id",
    "app_snapshot": "app_snapshot_id",
    "user_preference": "preference_id",
    "risk_assessment": "risk_id",
    "risk_report": "report_id",
    "alerts": "alert_id"
}

for table, pk in primary_keys.items():

    run_test(
        f"User A cannot read User B's {table}",
        lambda t=table, k=pk:
            (
                not get_record(client_a, t, k, records_b[t]),
                "Other user's record is not visible"
            )
    )

    run_test(
        f"User B cannot read User A's {table}",
        lambda t=table, k=pk:
            (
                not get_record(client_b, t, k, records_a[t]),
                "Other user's record is not visible"
            )
    )

# --------------------------------------------------
# 6. Cross-user UPDATE tests
# --------------------------------------------------

print("\n=== CROSS-USER UPDATE TESTS ===")

update_fields = {
    "connected_account": ("connection_status", "RLS_ATTACK_TEST"),
    "application": ("application_name", "UNAUTHORISED CHANGE"),
    "permission": ("permission_name", "UNAUTHORISED CHANGE"),
    "permission_snapshot": ("status", "UNAUTHORISED CHANGE"),
    "privacy_policy": ("policy_content", "UNAUTHORISED CHANGE"),
    "policy_analysis": ("findings", "UNAUTHORISED CHANGE"),
    "app_snapshot": ("snapshot_data", {"unauthorised": True}),
    "user_preference": ("sensitivity_level", "UNAUTHORISED CHANGE"),
    "risk_assessment": ("risk_level", "UNAUTHORISED CHANGE"),
    "risk_report": ("report_content", "UNAUTHORISED CHANGE"),
    "alerts": ("is_read", True)
}

def attempt_update(client, table, pk, record_id, field, value):
    response = (
        client.table(table)
        .update({field: value})
        .eq(pk, record_id)
        .select(pk)
        .execute()
    )
    return response.data

for table, (field, value) in update_fields.items():

    run_test(
        f"User A cannot update User B's {table}",
        lambda t=table, k=primary_keys[table],
               f=field, v=value:
            (
                not attempt_update(
                    client_a, t, k, records_b[t], f, v
                ),
                "No record was updated"
            )
    )

    run_test(
        f"User B cannot update User A's {table}",
        lambda t=table, k=primary_keys[table],
               f=field, v=value:
            (
                not attempt_update(
                    client_b, t, k, records_a[t], f, v
                ),
                "No record was updated"
            )
    )

# --------------------------------------------------
# 7. Cross-user DELETE tests
# --------------------------------------------------

print("\n=== CROSS-USER DELETE TESTS ===")

for table, pk in primary_keys.items():

    if table == "users":
        continue

    def attempt_delete(client, t, k, record_id):
        response = (
            client.table(t)
            .delete()
            .eq(k, record_id)
            .select(k)
            .execute()
        )
        return response.data

    run_test(
        f"User A cannot delete User B's {table}",
        lambda t=table, k=pk:
            (
                not attempt_delete(client_a, t, k, records_b[t]),
                "No record was deleted"
            )
    )

    run_test(
        f"User B cannot delete User A's {table}",
        lambda t=table, k=pk:
            (
                not attempt_delete(client_b, t, k, records_a[t]),
                "No record was deleted"
            )
    )

# --------------------------------------------------
# 8. Verify original records remain unchanged
# --------------------------------------------------

print("\n=== DATA INTEGRITY VERIFICATION ===")

for table, pk in primary_keys.items():

    run_test(
        f"User A's {table} still exists",
        lambda t=table, k=pk:
            (
                bool(get_record(client_a, t, k, records_a[t])),
                "Original record remains accessible"
            )
    )

    run_test(
        f"User B's {table} still exists",
        lambda t=table, k=pk:
            (
                bool(get_record(client_b, t, k, records_b[t])),
                "Original record remains accessible"
            )
    )

# --------------------------------------------------
# 9. Verify active provider is shared
# --------------------------------------------------

print("\n=== SHARED PROVIDER TEST ===")

for label, client in [
    ("User A", client_a),
    ("User B", client_b)
]:
    run_test(
        f"{label} can read active provider",
        lambda c=client: (
            bool(
                c.table("provider_account")
                .select("provider_account_id")
                .eq("provider_account_id", provider_id)
                .eq("is_active", True)
                .execute().data
            ),
            "Active shared provider is accessible"
        )
    )

# --------------------------------------------------
# 10. Final results
# --------------------------------------------------

print("\n" + "=" * 60)
print("RLS SECURITY TEST SUMMARY")
print("=" * 60)

passed = sum(s == "PASS" for _, s, _ in results)
failed = sum(s == "FAIL" for _, s, _ in results)
errors = sum(s == "ERROR" for _, s, _ in results)

print("Total tests :", len(results))
print("Passed      :", passed)
print("Failed      :", failed)
print("Errors      :", errors)

print("\nDETAILED RESULTS")

for name, status, detail in results:
    print(f"{status:6} | {name} | {detail}")

with open("rls_test_results.json", "w", encoding="utf-8") as file:
    json.dump([
        {"test": n, "status": s, "detail": d}
        for n, s, d in results
    ], file, indent=4)

print("\nResults saved to rls_test_results.json")

client_a.auth.sign_out()
client_b.auth.sign_out()
