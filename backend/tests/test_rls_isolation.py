
import getpass

import sys
from pathlib import Path

# Add the backend directory to Python's import path
BACKEND_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND_DIR))

from supabase import create_client
from app.core.config import settings


def login_user(label):
    print(f"\n--- {label} LOGIN ---")

    email = input(f"{label} email: ").strip()
    password = getpass.getpass(f"USER {label} password: ")

    client = create_client(
        settings.SUPABASE_URL,
        settings.SUPABASE_KEY
    )

    response = client.auth.sign_in_with_password({
        "email": email,
        "password": password
    })

    if not response.user or not response.session:
        raise Exception(f"{label} authentication failed")

    user_id = str(response.user.id)
    user_email = response.user.email

    # Apply this user's JWT to PostgREST requests.
    client.postgrest.auth(response.session.access_token)

    print(f"{label} authentication: SUCCESS")
    print(f"{label} user ID: {user_id}")

    return {
        "client": client,
        "user_id": user_id,
        "email": user_email
    }


def ensure_own_profile(user):
    """Create the profile if it does not already exist."""

    client = user["client"]
    user_id = user["user_id"]
    email = user["email"]

    result = (
        client.table("users")
        .select("user_id, email")
        .eq("user_id", user_id)
        .execute()
    )

    if result.data:
        print(f"Profile exists: {email}")
        return

    client.table("users").insert({
        "user_id": user_id,
        "email": email
    }).execute()

    print(f"Profile created: {email}")


def test_own_profile(user, label):
    result = (
        user["client"].table("users")
        .select("user_id, email")
        .eq("user_id", user["user_id"])
        .execute()
    )

    passed = (
        len(result.data) == 1
        and result.data[0]["user_id"] == user["user_id"]
    )

    print_result(
        f"{label} can read their own profile",
        passed
    )

    return passed


def test_cross_user_access(attacker, target, attacker_label):
    client = attacker["client"]
    target_id = target["user_id"]

    # Test 1: Read another user's profile.
    read_result = (
        client.table("users")
        .select("user_id, email")
        .eq("user_id", target_id)
        .execute()
    )

    read_blocked = len(read_result.data) == 0

    print_result(
        f"{attacker_label} cannot read the other user's profile",
        read_blocked
    )

    # Test 2: Attempt to update another user's profile.
    update_result = (
        client.table("users")
        .update({"email": target["email"]})
        .eq("user_id", target_id)
        .select("user_id")
        .execute()
    )

    update_blocked = len(update_result.data) == 0

    print_result(
        f"{attacker_label} cannot update the other user's profile",
        update_blocked
    )

    return read_blocked and update_blocked


def print_result(description, passed):
    status = "PASS" if passed else "FAIL"
    print(f"[{status}] {description}")


def main():
    print("=" * 65)
    print("SUPABASE TWO-USER RLS ISOLATION TEST")
    print("=" * 65)

    user_a = login_user("USER A")
    user_b = login_user("USER B")

    print("\n--- ENSURING USER PROFILES ---")

    ensure_own_profile(user_a)
    ensure_own_profile(user_b)

    results = []

    print("\n--- OWN PROFILE ACCESS ---")

    results.append(
        test_own_profile(user_a, "USER A")
    )

    results.append(
        test_own_profile(user_b, "USER B")
    )

    print("\n--- USER A ATTACKING USER B ---")

    results.append(
        test_cross_user_access(
            user_a,
            user_b,
            "USER A"
        )
    )

    print("\n--- USER B ATTACKING USER A ---")

    results.append(
        test_cross_user_access(
            user_b,
            user_a,
            "USER B"
        )
    )

    print("\n--- FINAL VERIFICATION ---")

    # Verify that both users' profiles remain unchanged.
    final_a = (
        user_a["client"].table("users")
        .select("user_id, email")
        .eq("user_id", user_a["user_id"])
        .execute()
    )

    final_b = (
        user_b["client"].table("users")
        .select("user_id, email")
        .eq("user_id", user_b["user_id"])
        .execute()
    )

    unchanged = (
        len(final_a.data) == 1
        and len(final_b.data) == 1
        and final_a.data[0]["email"] == user_a["email"]
        and final_b.data[0]["email"] == user_b["email"]
    )

    print_result(
        "Both users' profiles remain unchanged",
        unchanged
    )

    results.append(unchanged)

    print("\n" + "=" * 65)

    if all(results):
        print("RESULT: ALL TESTS PASSED")
        print("RLS user-profile isolation is working.")
    else:
        print("RESULT: SOME TESTS FAILED")
        print("Review the failed operations before proceeding.")

    print("=" * 65)


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print("\nTEST EXECUTION ERROR:", repr(error))
        print(
            "\nCheck your credentials, Supabase Auth configuration "
            "and database policies."
        )
