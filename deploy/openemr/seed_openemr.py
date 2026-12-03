#!/usr/bin/env python3
"""
seed_openemr.py: give the local OpenEMR a small hospital to protect: 15 staff accounts in three of OpenEMR's own
access groups (6 Physicians, 5 Clinicians, 4 Front Office) and 80 SYNTHETIC patients.

The EHR software, its login, its access groups and its audit log are the real OpenEMR 7.0.3. The patients are
invented (no real person's data is ever loaded) and the staff are scripted, so traffic created from this seed
is realistic in kind but is not a hospital's real traffic.

    python3 deploy/openemr/seed_openemr.py       # needs the containers running (docker compose up -d)

Idempotent: existing accounts and patients are left alone. Passwords are random and written to
deploy/openemr/.staff_passwords.json (mode 0600, git-ignored).
"""
from __future__ import annotations

import json
import os
import random
import secrets
import subprocess
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(os.path.dirname(_HERE))
for p in (_ROOT, os.path.join(_ROOT, "core"), os.path.join(_ROOT, "security")):
    if p not in sys.path:
        sys.path.insert(0, p)
import openemr_adapter as oa  # noqa: E402

PASSWORDS = os.path.join(_HERE, ".staff_passwords.json")
CONTAINER = os.environ.get("OPENEMR_CONTAINER", "openemr-openemr-1")
GROUP_IDS = {"Physicians": 13, "Clinicians": 12, "Front Office": 14}
STAFF = ([(f"dr.{n}", "Physicians") for n in ("rao", "meyer", "okafor", "lindqvist", "tanaka")]
         + [(f"nurse.{n}", "Clinicians") for n in ("silva", "novak", "haddad", "brooks")]
         + [(f"desk.{n}", "Front Office") for n in ("patel", "kim", "rossi")])
# three more accounts that ml/experiments/openemr_eval.py uses as stolen credentials (their names say nothing)
STAFF += [("dr.cohen", "Physicians"), ("nurse.berg", "Clinicians"), ("desk.ahmed", "Front Office")]
FIRST = ["Ada", "Ben", "Chen", "Dara", "Eli", "Fay", "Gus", "Hana", "Ivo", "Jun", "Kai", "Lea", "Moe", "Nia", "Omar", "Pia"]
LAST = ["Alder", "Birch", "Cedar", "Dunn", "Elm", "Fir", "Grove", "Hale", "Ivy", "Juniper", "Knoll", "Lark", "Moss", "Nash"]
N_PATIENTS = 80


def _hash(password: str) -> str:
    # "--" so a password that starts with "-" is not read as a PHP option
    out = subprocess.run(["docker", "exec", CONTAINER, "php", "-r", 'echo password_hash($argv[1], PASSWORD_BCRYPT);', "--", password],
                         capture_output=True, text=True, check=True)
    digest = out.stdout.strip()
    if not digest.startswith("$2y$") or len(digest) != 60:
        raise SystemExit(f"could not hash a password in the container: {out.stderr.strip()[:200]}")
    return digest


def main() -> None:
    conn = oa._connect()
    cur = conn.cursor()
    pw = json.load(open(PASSWORDS)) if os.path.exists(PASSWORDS) else {}
    made = 0
    for username, group in STAFF:
        cur.execute("SELECT id FROM users WHERE username = %s", (username,))
        if cur.fetchone():
            cur.execute("SELECT id FROM `groups` WHERE user = %s", (username,))
            if not cur.fetchone():   # accounts made by an earlier version of this script
                cur.execute("INSERT INTO `groups` (name, user) VALUES ('Default', %s)", (username,))
            cur.execute("SELECT password FROM users_secure WHERE username = %s", (username,))
            row = cur.fetchone()
            if row and (not str(row["password"]).startswith("$2y$") or len(row["password"]) != 60):   # a hash an earlier version got wrong
                password = pw.get(username) or secrets.token_urlsafe(14)
                pw[username] = password
                cur.execute("UPDATE users_secure SET password = %s WHERE username = %s", (_hash(password), username))
            continue
        password = pw.get(username) or secrets.token_urlsafe(14)
        pw[username] = password
        first, last = username.split(".")[0].title(), username.split(".")[1].title()
        cur.execute("INSERT INTO users (uuid, username, password, authorized, fname, lname, active, facility_id, see_auth, "
                    "cal_ui, taxonomy, calendar, main_menu_role, patient_menu_role, date_created) "
                    "VALUES (%s, %s, 'NoLongerUsed', %s, %s, %s, 1, 3, 1, 3, '207Q00000X', 0, 'standard', 'standard', NOW())",
                    (secrets.token_bytes(16), username, 1 if group == "Physicians" else 0, first, last))
        uid = cur.lastrowid
        cur.execute("INSERT INTO users_secure (id, username, password, last_update_password, last_update) VALUES (%s, %s, %s, NOW(), NOW())",
                    (uid, username, _hash(password)))
        cur.execute("SELECT COALESCE(MAX(id), 0) + 1 AS n FROM gacl_aro")
        aro = cur.fetchone()["n"]
        cur.execute("INSERT INTO gacl_aro (id, section_value, value, order_value, name, hidden) VALUES (%s, 'users', %s, 10, %s, 0)",
                    (aro, username, f"{first} {last}"))
        cur.execute("INSERT INTO gacl_groups_aro_map (group_id, aro_id) VALUES (%s, %s)", (GROUP_IDS[group], aro))
        cur.execute("INSERT INTO `groups` (name, user) VALUES ('Default', %s)", (username,))   # OpenEMR's login also checks this legacy table
        made += 1
    cur.execute("SELECT COUNT(*) AS n, COALESCE(MAX(pid), 0) AS m FROM patient_data")
    have = cur.fetchone()
    rng = random.Random(7)
    new_patients = 0
    for pid in range(have["m"] + 1, N_PATIENTS + 1):
        cur.execute("INSERT INTO patient_data (uuid, pid, pubpid, fname, lname, DOB, sex, date) VALUES (%s, %s, %s, %s, %s, %s, %s, NOW())",
                    (secrets.token_bytes(16), pid, f"SYN-{pid:04d}", rng.choice(FIRST), rng.choice(LAST),
                     f"{rng.randint(1935, 2015)}-{rng.randint(1, 12):02d}-{rng.randint(1, 28):02d}", rng.choice(["Male", "Female"])))
        new_patients += 1
    with open(PASSWORDS, "w") as f:
        json.dump(pw, f, indent=2)
    os.chmod(PASSWORDS, 0o600)
    print(f"staff accounts added: {made} (of {len(STAFF)}); synthetic patients added: {new_patients}; passwords in {PASSWORDS}")


if __name__ == "__main__":
    main()
