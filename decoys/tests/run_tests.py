#!/usr/bin/env python3
"""Tests for decoys/decoy.py and the decoy rules template. No Azure sign-in and no network: `az` is never called.

    python3 decoys/tests/run_tests.py
"""
import importlib.util
import io
import json
import subprocess
import sys
import tempfile
import xml.dom.minidom
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("decoy", ROOT / "decoys" / "decoy.py")
decoy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(decoy)
failures = []


def check(name, ok, detail=""):
    print(("ok    " if ok else "FAIL  ") + name + (f": {detail}" if detail and not ok else ""))
    if not ok:
        failures.append(name)


def rolled(seed, **kw):
    args = dict(domain="contoso.com", pattern=None, service_prefix=None, taken=[], n_users=1, n_apps=1, n_docs=1,
                n_vaults=0, azure=None, n_aws=0, n_files=0, n_storage=0, n_sql=0, canary_vaults=None)
    args.update(kw)
    return decoy.roll(seed, decoy.POOLS, args["domain"], args["pattern"], args["service_prefix"], args["taken"],
                     args["n_users"], args["n_apps"], args["n_docs"], args["n_vaults"], args["azure"], args["n_aws"], args["n_files"],
                     args["n_storage"], args["n_sql"], args["canary_vaults"])


# The same seed gives the same names; passwords are new every time.
a, b = rolled("s1"), rolled("s1")
names = lambda p: (p["users"][0]["upn"], p["apps"][0]["display_name"], p["documents"][0]["file_name"], p["chain_id"])
check("a seed repeats the names", names(a) == names(b))
check("a seed never repeats a password", a["users"][0]["password"] != b["users"][0]["password"])

# Different seeds give different sets: nothing fixed to learn.
plans = [rolled(f"seed-{n}") for n in range(300)]
for label, values, least in (("user names", {p["users"][0]["upn"] for p in plans}, 150),
                             ("application names", {p["apps"][0]["display_name"] for p in plans}, 20),
                             ("document names", {p["documents"][0]["file_name"] for p in plans}, 150),
                             ("row counts", {len(p["documents"][0]["fillers"]) for p in plans}, 5)):
    check(f"300 seeds give at least {least} different {label}", len(values) >= least, f"got {len(values)}")
whole = {(p["users"][0]["upn"], p["apps"][0]["display_name"], p["documents"][0]["file_name"]) for p in plans}
check("no two of 300 sets are the same", len(whole) == 300, f"got {len(whole)}")

# Learned naming is used, and existing users are never reused.
p = rolled("s2", pattern="flast", service_prefix="sa-", n_users=40)
locals_ = [u["upn"].split("@")[0] for u in p["users"]]
check("the learned service prefix is used", all(l.startswith("sa-") for l, u in zip(locals_, p["users"]) if not u["job_title"]))
check("the learned person pattern is used", all("." not in l for l, u in zip(locals_, p["users"]) if u["job_title"]))
check("user names within a set are unique", len(set(locals_)) == len(locals_))
first = rolled("s3")["users"][0]["upn"]
check("an existing user name is not reused", rolled("s3", taken=[first])["users"][0]["upn"] != first)

# Passwords meet the Entra complexity rule: 8 or more characters from three of the four classes.
def classes(pw):
    return sum([any(c.islower() for c in pw), any(c.isupper() for c in pw), any(c.isdigit() for c in pw),
                any(not c.isalnum() for c in pw)])
pws = [pl["users"][0]["password"] for pl in plans]
check("passwords meet the complexity rule", all(len(x) >= 12 and classes(x) >= 3 for x in pws))

# Documents: every format is written, the xlsx is a valid package, and each holds the honey user and application.
p = rolled("s4", n_users=2, n_docs=12)
state = {"tenant_id": "11111111-1111-1111-1111-111111111111", "planted_on": "2026-01-01T00:00:00Z", "planted_by": "t@contoso.com",
         "users": {u["decoy_id"]: {"id": f"00000000-0000-0000-0000-00000000000{i}"} for i, u in enumerate(p["users"])},
         "apps": {x["decoy_id"]: {"id": "22222222-2222-2222-2222-222222222222", "app_id": "33333333-3333-3333-3333-333333333333",
                                 "sp_id": "44444444-4444-4444-4444-444444444444", "secret": "SECRET~value"} for x in p["apps"]}}
with tempfile.TemporaryDirectory() as tmp:
    files = decoy.write_documents(p, state, Path(tmp))
    check("every document format is written", {f.suffix for f in files} == {".xlsx", ".csv", ".txt"}, str({f.suffix for f in files}))
    ok_content, ok_xlsx = True, True
    for f in files:
        if f.suffix == ".xlsx":
            z = zipfile.ZipFile(f)
            ok_xlsx &= z.testzip() is None
            for part in z.namelist():
                xml.dom.minidom.parseString(z.read(part))
            text = z.read("xl/worksheets/sheet1.xml").decode()
        else:
            text = f.read_text(encoding="utf-8")
        ok_content &= all(u["upn"] in text and u["password"].replace("&", "&amp;") in text for u in p["users"]) and "SECRET~value" in text
    check("xlsx files are valid packages", ok_xlsx)
    check("every document holds the honey user and the application secret", ok_content)

# Watchlist rows: one key per thing a rule matches.
rows = decoy.watchlist_rows(p, state)
kinds = [r[1] for r in rows]
check("watchlist rows cover users, applications, objects and documents",
      kinds.count("entra_user") == 2 and kinds.count("entra_app") == 1 and kinds.count("entra_object") == 4 and kinds.count("m365_document") == 12)
check("watchlist keys are lowercase and unique", all(r[0] == r[0].lower() for r in rows) and len({r[0] for r in rows}) == len(rows))

# A dry run never calls az and writes no state file.
with tempfile.TemporaryDirectory() as tmp:
    env = {"PATH": "/nonexistent"}
    py = sys.executable
    r1 = subprocess.run([py, str(ROOT / "decoys" / "decoy.py"), "roll", "--seed", "s5", "--domain", "contoso.com"], cwd=tmp, env=env, capture_output=True, text=True)
    r2 = subprocess.run([py, str(ROOT / "decoys" / "decoy.py"), "plant", "-w", "ws", "-g", "rg", "--dry-run"], cwd=tmp, env=env, capture_output=True, text=True)
    check("roll and a dry-run plant work with no az on the path", r1.returncode == 0 and r2.returncode == 0, r1.stderr + r2.stderr)
    check("a dry run writes no state file", not (Path(tmp) / "decoy-state.json").exists())
    check("a dry run never prints the password", json.loads((Path(tmp) / "decoy-plan.json").read_text())["users"][0]["password"] not in r2.stdout)

# Decoy vaults: valid Azure names that vary by seed, learned naming, no reuse, and secrets never repeated by a seed.
import re  # noqa: E402
vp = [rolled(f"v-{n}", n_vaults=1)["vaults"][0] for n in range(300)]
check("300 seeds give at least 150 different vault names", len({v["vault"] for v in vp}) >= 150, str(len({v["vault"] for v in vp})))
check("vault names are valid Key Vault names",
      all(re.fullmatch(r"[a-z][a-z0-9-]{1,22}[a-z0-9]", v["vault"]) and "--" not in v["vault"] for v in vp))
check("resource group names are valid", all(re.fullmatch(r"[a-z0-9._()-]{1,90}", v["resource_group"]) for v in vp))
check("each vault holds 3 to 6 secrets", all(3 <= len(v["secrets"]) <= 6 for v in vp))
learned = rolled("v-learn", n_vaults=5, azure={"rg_style": "suffix", "vault_style": "suffix", "env": "prd", "location": "westeurope", "taken": []})
check("learned resource group and vault naming is used",
      all(v["resource_group"].endswith("-prd-rg") and "-prd-kv" in v["vault"] and v["location"] == "westeurope" for v in learned["vaults"]))
first_v = rolled("v-taken", n_vaults=1)["vaults"][0]
again = rolled("v-taken", n_vaults=1, azure={"taken": [first_v["resource_group"]]})["vaults"][0]
check("an existing resource group name is not reused", again["resource_group"] != first_v["resource_group"])
v1, v2 = rolled("v-same", n_vaults=1)["vaults"][0], rolled("v-same", n_vaults=1)["vaults"][0]
check("a seed repeats vault names but never secret values",
      v1["vault"] == v2["vault"] and [x["name"] for x in v1["secrets"]] == [x["name"] for x in v2["secrets"]]
      and all(a["value"] != b["value"] for a, b in zip(v1["secrets"], v2["secrets"])))
pv = rolled("v-doc", n_vaults=1)
sv = {"tenant_id": "t", "planted_on": "2026-01-01T00:00:00Z", "planted_by": "t@contoso.com",
      "users": {u["decoy_id"]: {"id": "u1"} for u in pv["users"]},
      "apps": {x["decoy_id"]: {"id": "a1", "app_id": "a2", "sp_id": "a3", "secret": "s"} for x in pv["apps"]},
      "vaults": {v["decoy_id"]: {"id": "/subscriptions/S/resourceGroups/R/providers/Microsoft.KeyVault/vaults/" + v["vault"]} for v in pv["vaults"]}}
check("the document points to the decoy vault", any(pv["vaults"][0]["vault"] in r[1] for r in decoy.document_rows(pv["documents"][0], pv, sv)))
check("the watchlist holds the vault resource id",
      [r[0] for r in decoy.watchlist_rows(pv, sv) if r[1] == "azure_keyvault"] == [sv["vaults"][pv["vaults"][0]["decoy_id"]]["id"].lower()])
with tempfile.TemporaryDirectory() as tmp:
    env, py = {"PATH": "/nonexistent"}, sys.executable
    r1 = subprocess.run([py, str(ROOT / "decoys" / "decoy.py"), "roll", "--seed", "s6", "--domain", "contoso.com", "--vaults", "1"], cwd=tmp, env=env, capture_output=True, text=True)
    r2 = subprocess.run([py, str(ROOT / "decoys" / "decoy.py"), "plant", "-w", "ws", "-g", "rg", "--dry-run"], cwd=tmp, env=env, capture_output=True, text=True)
    values = [x["value"] for x in json.loads((Path(tmp) / "decoy-plan.json").read_text())["vaults"][0]["secrets"]]
    check("a dry-run plant with a vault works with no az and never prints a secret value",
          r1.returncode == 0 and r2.returncode == 0 and "decoy key vault" in r2.stdout and not any(x in r2.stdout for x in values),
          r1.stderr + r2.stderr)

# Decoy storage: valid, varied account names, learned naming, decoy-only blobs, and the key carried by the vault and files.
sp_ = [rolled(f"st-{n}", n_storage=1)["storage"][0] for n in range(300)]
check("300 seeds give at least 200 different storage account names", len({x["account"] for x in sp_}) >= 200,
      str(len({x["account"] for x in sp_})))
check("storage account names are valid", all(re.fullmatch(r"[a-z0-9]{3,24}", x["account"]) for x in sp_))
check("each storage account holds 1 to 4 blobs in 1 or 2 containers",
      all(1 <= len(x["containers"]) <= 2 and 1 <= sum(len(c["blobs"]) for c in x["containers"]) <= 4 for x in sp_))
check("every blob kind appears", {b["kind"] for x in sp_ for c in x["containers"] for b in c["blobs"]} == {"tfstate", "export", "dotenv"})
ls_ = rolled("st-learn", n_storage=3, azure={"rg_style": "suffix", "storage_style": "suffix", "env": "prd", "location": "westeurope", "taken": []})
check("learned storage naming is used",
      all(x["resource_group"].endswith("-prd-rg") and re.fullmatch(r"[a-z]+prdst[0-9a-f]{4}", x["account"]) for x in ls_["storage"]))
both = rolled("st-both", n_storage=1, n_vaults=1)
check("a vault and a storage account in one set never share a resource group",
      both["storage"][0]["resource_group"] != both["vaults"][0]["resource_group"])
full = rolled("st-full", n_storage=1, n_vaults=1, n_aws=1, n_files=3)
st_id = "/subscriptions/S/resourceGroups/R/providers/Microsoft.Storage/storageAccounts/" + full["storage"][0]["account"]
sst = {"tenant_id": "tid-1", "planted_on": "2026-01-01T00:00:00Z", "planted_by": "t@contoso.com", "vaults": {},
       "users": {u["decoy_id"]: {"id": "u-1"} for u in full["users"]},
       "apps": {x["decoy_id"]: {"id": "a1", "app_id": "client-1", "sp_id": "a3", "secret": "APP~SECRET"} for x in full["apps"]},
       "aws_keys": {k["decoy_id"]: {"user_name": k["user_name"], "access_key_id": "AKIATESTAAAAAAAAAAAA", "secret_access_key": "aws-secret"}
                    for k in full["aws_keys"]},
       "storage": {full["storage"][0]["decoy_id"]: {"id": st_id, "key": "STORAGE+KEY=="}}}
conn = decoy.connection_string(full, sst)
check("the connection string carries the planted account and key", full["storage"][0]["account"] in conn and "STORAGE+KEY==" in conn)
check("the document lists the storage account and its key",
      any(r[1] == full["storage"][0]["account"] and r[2] == "STORAGE+KEY==" for r in decoy.document_rows(full["documents"][0], full, sst)))
check("decoy files carry the storage connection string", all(conn in decoy.file_text(f, full, sst) for f in full["files"] if f["kind"] != "aws_credentials"))
ok = True
for kind in ("tfstate", "export", "dotenv"):
    text = decoy.blob_text({"name": "x", "kind": kind}, full["storage"][0], full, sst)
    if kind == "tfstate":
        doc = json.loads(text)
        ok &= "APP~SECRET" in text and "AKIATESTAAAAAAAAAAAA" in text and doc["version"] == 4
    elif kind == "export":
        ok &= full["users"][0]["upn"] in text and text.startswith("id,name,email")
    else:
        ok &= "APP~SECRET" in text and conn in text
check("blobs hold decoys only: terraform state with the app and AWS key, an export with the honey user, a .env", ok)
check("the watchlist holds the storage account resource id",
      [r[0] for r in decoy.watchlist_rows(full, sst) if r[1] == "azure_storage"] == [st_id.lower()])
with tempfile.TemporaryDirectory() as tmp:
    env, py = {"PATH": "/nonexistent"}, sys.executable
    r1 = subprocess.run([py, str(ROOT / "decoys" / "decoy.py"), "roll", "--seed", "s8", "--domain", "contoso.com", "--storage", "1", "--vaults", "1"],
                        cwd=tmp, env=env, capture_output=True, text=True)
    r2 = subprocess.run([py, str(ROOT / "decoys" / "decoy.py"), "plant", "-w", "ws", "-g", "rg", "--dry-run"], cwd=tmp, env=env, capture_output=True, text=True)
    out = r2.stdout
    check("a dry-run plant with storage works with no az, plants storage before the vault and prints no blob",
          r1.returncode == 0 and r2.returncode == 0 and "decoy storage" in out and out.index("decoy storage st") > out.index("honey application")
          and out.index("would create decoy storage") < out.index("would create decoy key vault") and "--data …" in out
          and '"version": 4' not in out, r1.stderr + r2.stderr)

# Decoy SQL server: valid, varied names, a bait login that the vault, documents and files all carry, never the admin.
qp = [rolled(f"q-{n}", n_sql=1)["sql"][0] for n in range(300)]
check("300 seeds give at least 150 different SQL server names", len({x["server"] for x in qp}) >= 150, str(len({x["server"] for x in qp})))
check("SQL server names are valid", all(re.fullmatch(r"[a-z0-9][a-z0-9-]{0,61}[a-z0-9]", x["server"]) and "--" not in x["server"] for x in qp))
check("the bait login is never the admin name", all(x["login"] != x["admin"] for x in qp))
lq = rolled("q-learn", n_sql=2, azure={"rg_style": "suffix", "sql_style": "suffix", "env": "prd", "location": "westeurope", "taken": []})
check("learned SQL naming is used", all(re.fullmatch(r"[a-z]+-prd-sql-[0-9a-f]{3}", x["server"]) for x in lq["sql"]))
qs = rolled("q-full", n_sql=1, n_vaults=1, n_files=3, n_storage=1)
qconn = decoy.sql_connection_string(qs)
q0 = qs["sql"][0]
check("the SQL connection string names the decoy server, the bait login and its password",
      f"{q0['server']}.database.windows.net" in qconn and f"User ID={q0['login']};" in qconn and q0["password"] in qconn)
qstate = {"tenant_id": "t", "planted_on": "2026-01-01T00:00:00Z", "planted_by": "p", "users": {u["decoy_id"]: {"id": "u"} for u in qs["users"]},
          "apps": {x["decoy_id"]: {"id": "a1", "app_id": "c1", "sp_id": "a3", "secret": "S"} for x in qs["apps"]},
          "aws_keys": {}, "storage": {}, "sql": {q0["decoy_id"]: {"id": "/subscriptions/S/resourceGroups/R/providers/Microsoft.Sql/servers/" + q0["server"]}}}
check("decoy files and terraform state carry the SQL connection string",
      all(qconn in decoy.file_text(f, qs, qstate) for f in qs["files"])
      and qconn in json.loads(decoy.blob_text({"name": "x", "kind": "tfstate"}, qs["storage"][0], qs, qstate))["outputs"]["sql_connection_string"]["value"])
check("the document lists the decoy server and bait login",
      any(q0["server"] in r[1] and q0["login"] in r[1] and r[2] == q0["password"] for r in decoy.document_rows(qs["documents"][0], qs, qstate)))
wq = decoy.watchlist_rows(qs, qstate)
check("the watchlist holds the SQL server resource id and the bait login",
      [r[0] for r in wq if r[1] == "azure_sql"] == [qstate["sql"][q0["decoy_id"]]["id"].lower()] and [r[0] for r in wq if r[1] == "sql_login"] == [q0["login"].lower()])
with tempfile.TemporaryDirectory() as tmp:
    env, py = {"PATH": "/nonexistent"}, sys.executable
    r1 = subprocess.run([py, str(ROOT / "decoys" / "decoy.py"), "roll", "--seed", "s9", "--domain", "contoso.com", "--sql", "1", "--vaults", "1"],
                        cwd=tmp, env=env, capture_output=True, text=True)
    r2 = subprocess.run([py, str(ROOT / "decoys" / "decoy.py"), "plant", "-w", "ws", "-g", "rg", "--dry-run"], cwd=tmp, env=env, capture_output=True, text=True)
    out = r2.stdout
    check("a dry-run plant with SQL works with no az, plants SQL before the vault and never prints the admin password",
          r1.returncode == 0 and r2.returncode == 0 and out.index("would create decoy SQL server") < out.index("would create decoy key vault")
          and "--admin-password …" in out, r1.stderr + r2.stderr)

# Canary secrets in real vaults: names fit the vault and never clash, values lead on, watchlist holds the secret id.
cv = rolled("c-1", canary_vaults={"kv-prod-app": ["sql-admin-password-old", "app-key"], "kv_shared": ["db_password", "api_key", "x-y"]}, n_sql=1)
check("one canary per named vault", sorted(c["vault"] for c in cv["canaries"]) == ["kv-prod-app", "kv_shared"])
check("a canary copies underscores when the vault uses them", all("-" not in c["secret"] for c in cv["canaries"] if c["vault"] == "kv_shared"))
names_c = [rolled(f"c-{n}", canary_vaults={"kv": []})["canaries"][0]["secret"] for n in range(200)]
check("200 seeds give at least 40 different canary names", len(set(names_c)) >= 40, str(len(set(names_c))))
clash = rolled("c-2", canary_vaults={"kv": []})["canaries"][0]["secret"]
check("a canary never reuses an existing secret name", rolled("c-2", canary_vaults={"kv": [clash]})["canaries"][0]["secret"] != clash)
c0 = cv["canaries"][0]
cstate = {"planted_on": "2026-01-01T00:00:00Z", "planted_by": "p", "users": {u["decoy_id"]: {"id": "u"} for u in cv["users"]},
          "apps": {x["decoy_id"]: {"id": "a1", "app_id": "c1", "sp_id": "a3", "secret": "S"} for x in cv["apps"]},
          "canaries": {c0["decoy_id"]: {"written": True}}}
check("the watchlist holds the canary's secret id, and only once it is written",
      [r[0] for r in decoy.watchlist_rows(cv, cstate) if r[1] == "azure_keyvault_secret"] == [f"https://{c0['vault']}.vault.azure.net/secrets/{c0['secret']}".lower()])
with tempfile.TemporaryDirectory() as tmp:
    env, py = {"PATH": "/nonexistent"}, sys.executable
    r1 = subprocess.run([py, str(ROOT / "decoys" / "decoy.py"), "roll", "--seed", "s10", "--domain", "contoso.com", "--canary-vaults", "kv-prod,kv-hr"],
                        cwd=tmp, env=env, capture_output=True, text=True)
    r2 = subprocess.run([py, str(ROOT / "decoys" / "decoy.py"), "plant", "-w", "ws", "-g", "rg", "--dry-run"], cwd=tmp, env=env, capture_output=True, text=True)
    check("a dry-run plant with canaries works with no az, adds the audit log only when missing and prints no value",
          r1.returncode == 0 and r2.returncode == 0 and r2.stdout.count("would write canary secret") == 2 and "decoy-audit" in r2.stdout
          and "--value …" in r2.stdout, r1.stderr + r2.stderr)

# Honey AWS keys and decoy files: valid IAM names, keys spread over files, every value a decoy, nothing printed.
ap = [rolled(f"a-{n}", n_aws=2, n_files=4, n_vaults=1) for n in range(200)]
check("200 seeds give at least 60 different AWS user names", len({p["aws_keys"][0]["user_name"] for p in ap}) >= 60,
      str(len({p["aws_keys"][0]["user_name"] for p in ap})))
check("AWS user names are valid IAM names", all(re.fullmatch(r"[\w+=,.@-]{1,64}", k["user_name"]) for p in ap for k in p["aws_keys"]))
check("each file carries an AWS key, spread over the keys",
      all({f["aws_key"] for f in p["files"]} == {k["decoy_id"] for k in p["aws_keys"]} for p in ap))
check("every decoy file kind appears", {f["kind"] for p in ap for f in p["files"]} == {"dotenv", "aws_credentials", "tfvars", "appsettings"})
pa = ap[0]
sa = {"tenant_id": "tid-1", "planted_on": "2026-01-01T00:00:00Z", "planted_by": "t@contoso.com", "vaults": {},
      "users": {u["decoy_id"]: {"id": "u-1"} for u in pa["users"]},
      "apps": {x["decoy_id"]: {"id": "a1", "app_id": "client-1", "sp_id": "a3", "secret": "APP~SECRET"} for x in pa["apps"]},
      "aws_keys": {k["decoy_id"]: {"user_name": k["user_name"], "access_key_id": f"AKIATEST{i}AAAAAAAAAAA", "secret_access_key": f"aws-secret-{i}"}
                   for i, k in enumerate(pa["aws_keys"])}}
ok = True
for f in pa["files"]:
    text = decoy.file_text(f, pa, sa)
    key = sa["aws_keys"][f["aws_key"]]
    ok &= key["access_key_id"] in text and key["secret_access_key"] in text
    if f["kind"] != "aws_credentials":
        ok &= "APP~SECRET" in text and "client-1" in text and pa["vaults"][0]["vault"] in text
    if f["kind"] == "appsettings":
        json.loads(text)
check("decoy files hold their AWS key, the app secret and the vault, and appsettings is valid JSON", ok)
wl = decoy.watchlist_rows(pa, sa)
check("the watchlist holds each AWS key and user",
      sorted(r[0] for r in wl if r[1] == "aws_access_key") == sorted(k["access_key_id"].lower() for k in sa["aws_keys"].values())
      and len([r for r in wl if r[1] == "aws_iam_user"]) == 2)
with tempfile.TemporaryDirectory() as tmp:
    written = decoy.write_documents(pa, sa, Path(tmp))
    check("decoy files are written under bait/files, readable by the owner only",
          sum("files" in w.parts for w in written) == 4 and all(oct(w.stat().st_mode)[-3:] == "600" for w in written if "files" in w.parts))
with tempfile.TemporaryDirectory() as tmp:
    env, py = {"PATH": "/nonexistent"}, sys.executable
    r1 = subprocess.run([py, str(ROOT / "decoys" / "decoy.py"), "roll", "--seed", "s7", "--domain", "contoso.com", "--aws-keys", "1", "--files", "2"],
                        cwd=tmp, env=env, capture_output=True, text=True)
    r2 = subprocess.run([py, str(ROOT / "decoys" / "decoy.py"), "plant", "-w", "ws", "-g", "rg", "--dry-run"], cwd=tmp, env=env, capture_output=True, text=True)
    check("a dry-run plant with an AWS key and files works with no az or aws",
          r1.returncode == 0 and r2.returncode == 0 and "honey AWS key" in r2.stdout and "would run: aws iam create-access-key" in r2.stdout,
          r1.stderr + r2.stderr)

# With an event hub, plant needs no Sentinel workspace: every decoy's audit log goes to the hub, in the hub's region,
# and no watchlist or Sentinel rule is touched. With both, each diagnostic setting sends to both.
with tempfile.TemporaryDirectory() as tmp:
    env, py = {"PATH": "/nonexistent"}, sys.executable
    lp = str(ROOT / "decoys" / "decoy.py")
    r1 = subprocess.run([py, lp, "roll", "--seed", "eh1", "--domain", "contoso.com", "--vaults", "1", "--storage", "1", "--sql", "1",
                         "--canary-vaults", "kv-prod"], cwd=tmp, env=env, capture_output=True, text=True)
    r2 = subprocess.run([py, lp, "plant", "--event-hub", "ehns-siem/insights-logs", "--dry-run"], cwd=tmp, env=env, capture_output=True, text=True)
    r3 = subprocess.run([py, lp, "plant", "-w", "ws", "-g", "rg", "--event-hub", "ehns-siem/insights-logs", "--dry-run"],
                        cwd=tmp, env=env, capture_output=True, text=True)
    r4 = subprocess.run([py, lp, "plant", "--dry-run"], cwd=tmp, env=env, capture_output=True, text=True)
    hub = "--event-hub insights-logs --event-hub-rule /subscriptions/"
    diag = [l for l in r2.stdout.splitlines() if "diagnostic-settings create" in l]
    check("plant with only an event hub sends the vault, storage and canary logs to it and audits SQL to it",
          r1.returncode == 0 and r2.returncode == 0 and len(diag) == 3 and all(hub in l and "authorizationRules/RootManageSharedAccessKey" in l
          and "--workspace" not in l for l in diag) and "--ehts Enabled" in r2.stdout and "--lats" not in r2.stdout, r1.stderr + r2.stderr)
    check("plant with only an event hub fills no watchlist and deploys no Sentinel rules",
          "watchlist" not in r2.stdout and "deployment group create" not in r2.stdout and "-l <event hub region>" in r2.stdout)
    diag3 = [l for l in r3.stdout.splitlines() if "diagnostic-settings create" in l]
    check("plant with a workspace and an event hub sends each decoy's log to both",
          r3.returncode == 0 and len(diag3) == 3 and all(hub in l and "--workspace /subscriptions/" in l for l in diag3)
          and "--ehts Enabled" in r3.stdout and "--lats Enabled" in r3.stdout and "watchlist DECOY_ASSETS" in r3.stdout, r3.stderr)
    check("plant with neither a workspace nor an event hub stops when the set has a decoy that needs one, and says what to give",
          r4.returncode != 0 and "--event-hub" in r4.stderr and "decoy Key Vault" in r4.stderr and "canary secret" in r4.stderr)

# A set of honey users, applications, documents and AWS keys needs no workspace and no event hub: the Entra ID,
# Microsoft 365 and CloudTrail logs record every touch, so plant runs with neither and sets up no log destination.
with tempfile.TemporaryDirectory() as tmp:
    env, py = {"PATH": "/nonexistent"}, sys.executable
    lp = str(ROOT / "decoys" / "decoy.py")
    r1 = subprocess.run([py, lp, "roll", "--seed", "bare1", "--domain", "contoso.com", "--aws-keys", "1", "--files", "1"],
                        cwd=tmp, env=env, capture_output=True, text=True)
    r2 = subprocess.run([py, lp, "plant", "--dry-run"], cwd=tmp, env=env, capture_output=True, text=True)
    check("plant with neither runs for a set of honey users, applications, documents and AWS keys",
          r1.returncode == 0 and r2.returncode == 0 and "No workspace and no event hub" in r2.stdout
          and "would run: aws iam create-access-key" in r2.stdout, r1.stderr + r2.stderr)
    check("plant with neither sets up no diagnostic setting, watchlist or Sentinel rule",
          not any(x in r2.stdout for x in ("diagnostic-settings", "watchlist DECOY_ASSETS", "deployment group create", "audit-policy")))

# export writes the same rows as the watchlist, as a Splunk lookup and as _bulk lines for the Elastic lookup index.
with tempfile.TemporaryDirectory() as tmp:
    state_file = Path(tmp) / "decoy-state.json"
    state_file.write_text(json.dumps({"plan": pa, **sa}), encoding="utf-8")
    r = subprocess.run([sys.executable, str(ROOT / "decoys" / "decoy.py"), "export", "--state", str(state_file),
                        "--splunk", str(Path(tmp) / "decoy_assets.csv"), "--elastic", str(Path(tmp) / "decoy-assets.ndjson")],
                       cwd=tmp, env={"PATH": "/nonexistent"}, capture_output=True, text=True)
    import csv as _csv
    csv_rows = list(_csv.reader((Path(tmp) / "decoy_assets.csv").open(encoding="utf-8"))) if r.returncode == 0 else []
    lines = [json.loads(l) for l in (Path(tmp) / "decoy-assets.ndjson").read_text(encoding="utf-8").splitlines()] if r.returncode == 0 else []
    check("export writes the watchlist rows as a Splunk lookup",
          r.returncode == 0 and csv_rows[0] == decoy.LOOKUP_FIELDS and csv_rows[1:] == wl, r.stderr)
    check("export writes one _bulk action and document per row, keyed so a reload updates in place",
          len(lines) == 2 * len(wl) and all(a["index"]["_index"] == "decoy-assets" for a in lines[::2])
          and [list(d.values()) for d in lines[1::2]] == wl and len({a["index"]["_id"] for a in lines[::2]}) == len(wl))

# Decoy files on hosts: every file has an auditd key, `place` records where each copy went and prints the audit rule
# for it, a second place of the same path adds nothing, and the watchlist gets only rows it does not have yet.
keys = [r for r in wl if r[1] == "decoy_file_audit_key"]
check("every decoy file has its own short auditd key in the watchlist",
      sorted(r[2] for r in keys) == sorted(f["decoy_id"] for f in pa["files"]) and len({r[0] for r in keys}) == len(keys)
      and all(len(r[0]) <= 31 and r[0] == decoy.audit_key(f) for r in keys for f in pa["files"] if f["decoy_id"] == r[2]))
with tempfile.TemporaryDirectory() as tmp:
    state_file = Path(tmp) / "decoy-state.json"
    state_file.write_text(json.dumps({"plan": pa, **sa, "subscription": "sub-1", "lists": True}), encoding="utf-8")
    f0 = pa["files"][0]
    run = lambda *a: subprocess.run([sys.executable, str(ROOT / "decoys" / "decoy.py"), "place", *a, "--state", str(state_file)],  # noqa: E731
                                    cwd=tmp, env={"PATH": "/nonexistent"}, capture_output=True, text=True)
    win, lin = r"C:\Users\dev\billing\.env", "/home/deploy/billing/.env"
    r1 = run(f0["decoy_id"], win, lin)
    st = json.loads(state_file.read_text(encoding="utf-8"))
    rows = decoy.watchlist_rows(st["plan"], st)
    check("place records each path and adds it to the decoy list as a path of that file",
          r1.returncode == 0 and st["placed"][f0["decoy_id"]] == [win, lin]
          and sorted(r[0] for r in rows if r[1] == "decoy_file_path" and r[2] == f0["decoy_id"]) == sorted([win.lower(), lin.lower()]), r1.stderr)
    check("place prints the Windows read audit rule and the auditd watch with the file's key",
          "FileSystemAuditRule" in r1.stdout and "'ReadData', 'Success'" in r1.stdout and "S-1-1-0" in r1.stdout
          and f"auditctl -w {lin} -p r -k {decoy.audit_key(f0)}" in r1.stdout and decoy.AUDIT_RULES_FILE in r1.stdout, r1.stdout)
    lookup = list(__import__("csv").reader((Path(tmp) / "decoy_assets.csv").open(encoding="utf-8")))
    check("place rewrites the Splunk and Elastic lists of a set planted without a workspace",
          [win.lower(), "decoy_file_path"] in [r[:2] for r in lookup] and (Path(tmp) / "decoy-assets.ndjson").exists())
    r2 = run(f0["file_name"].upper() if sum(f["file_name"] == f0["file_name"] for f in pa["files"]) == 1 else f0["decoy_id"], lin.upper().lower())
    st2 = json.loads(state_file.read_text(encoding="utf-8"))
    check("placing the same path again adds nothing", r2.returncode == 0 and st2["placed"][f0["decoy_id"]] == [win, lin], r2.stderr)
    r3, r4, r5 = run(f0["decoy_id"], "billing/.env"), run(f0["decoy_id"], "/home/deploy/my app/.env"), run("nothing-like-this", lin)
    check("place refuses a relative path, a Linux path with a space, and a file that is not in the set",
          r3.returncode and r4.returncode and r5.returncode and "file-" in r5.stderr)

class FakeAz:
    def __init__(self, have):
        self.have, self.puts = have, []
    def rest(self, method, url, body=None, fake=None, ok_missing=False, tolerate=None):
        if method == "GET" and "watchlistItems" in url:
            return {"value": [{"properties": {"itemsKeyValue": {"Key": k, "Kind": kind}}} for k, kind in self.have]}
        if method == "GET":
            return {"name": "DECOY_ASSETS"}
        self.puts.append(body["properties"]["itemsKeyValue"]["Key"])
        return {}
fake = FakeAz([(r[0].upper(), r[1]) for r in wl[:3]])
decoy.fill_watchlist(fake, "https://x", wl)
check("filling a watchlist that exists adds only the rows it lacks", sorted(fake.puts) == sorted(r[0] for r in wl[3:]), str(fake.puts))

# export --elastalert writes one ElastAlert rule per decoy and rule, with the decoy in its query and in every alert, and
# a settings file changes the indexes and fields without touching the rules.
import yaml  # noqa: E402
with tempfile.TemporaryDirectory() as tmp:
    state_file = Path(tmp) / "decoy-state.json"
    state_file.write_text(json.dumps({"plan": pa, **sa}), encoding="utf-8")
    mine = Path(tmp) / "my-settings.json"
    mine.write_text(json.dumps({"_about": "a note", "indexes": {"signin": "siem-eventhub-*"}, "keyword_suffix": "",
                                "fields": {"signin_upn": "upn"}, "rule": {"alert": ["post"], "http_post_url": "https://x.example"}}))
    run = lambda *extra: subprocess.run([sys.executable, str(ROOT / "decoys" / "decoy.py"), "export", "--state", str(state_file),  # noqa: E731
                                         "--elastalert", str(Path(tmp) / "rules"), *extra], cwd=tmp, env={"PATH": "/nonexistent"},
                                        capture_output=True, text=True)
    r = run()
    files = sorted((Path(tmp) / "rules").glob("decoys-*.yaml"))
    rules = {p.name: yaml.safe_load(p.read_text(encoding="utf-8")) for p in files}
    kinds = {k: [row for row in wl if row[1] in {d["kind"] for d in t["decoys"]}] for k, t in decoy.ELASTALERT["rules"].items()}
    want = sum(len({row[2] for row in v}) for v in kinds.values())
    check("export --elastalert writes one rule per decoy and rule", r.returncode == 0 and len(rules) == want, f"{len(rules)} != {want} {r.stderr}")
    check("every ElastAlert rule names its decoy in its query and passes the decoy's id and chain to the alert",
          all(rr["type"] == "any" and rr["decoy_id"] in n and rr["chain_id"] == pa["chain_id"]
              and {"decoy_id", "chain_id"} <= set(rr["include_rule_params_in_matches"]) and rr["alert"] == ["debug"]
              and any(row[0] in json.dumps(rr["filter"]) for row in wl if row[2] == rr["decoy_id"]) for n, rr in rules.items()))
    check("every ElastAlert match ignores case", all('"case_insensitive": true' in json.dumps(rr["filter"]) for rr in rules.values()))
    # The honey user and directory rules read the Entra ID log or the Microsoft 365 audit log, whichever is collected.
    both = {n: rr for n, rr in rules.items() if "sign-in-attempt" in n or "directory-object-changed" in n}
    check("the honey user and directory rules match the Entra ID log or the Microsoft 365 audit log",
          both and all(rr["index"].endswith(",o365-*") and len(rr["filter"][0]["bool"]["should"]) == 2
                       and all(json.dumps(w).count(row[0]) >= 1 for w in rr["filter"][0]["bool"]["should"]
                               for row in wl if row[2] == rr["decoy_id"] and row[1] in ("entra_user", "entra_object")
                               and ("sign-in" in n) == (row[1] == "entra_user"))
                       and rr["query_key"][-1] == "ClientIP" and len(rr["query_key"]) == 2 for n, rr in both.items()),
          json.dumps(next(iter(both.values()), {}))[:600])
    check("a rule that reads one log keeps one index and one query key",
          all(isinstance(rr["query_key"], str) and "," not in rr["index"].replace("azure-*,azure-*", "") for n, rr in rules.items()
              if n not in both and "storage" not in n and "file-read" not in n))
    (Path(tmp) / "rules" / "mine.yaml").write_text("name: someone else's rule\n")
    r2 = run("--elastalert-settings", str(mine))
    mine_rules = {p.name: yaml.safe_load(p.read_text(encoding="utf-8")) for p in (Path(tmp) / "rules").glob("decoys-*.yaml")}
    signin = [rr for n, rr in mine_rules.items() if "sign-in-attempt" in n]
    check("a settings file sets indexes, fields and alert options, and keeps the defaults it leaves out",
          r2.returncode == 0 and signin and all(rr["index"] == "siem-eventhub-*,o365-*" and '"upn"' in json.dumps(rr["filter"])
          and rr["alert"] == ["post"] and rr["realert"] == {"minutes": 15} for rr in signin)
          and all(rr["index"] == "cloudtrail-*" for n, rr in mine_rules.items() if "aws" in n), r2.stderr)
    state = json.loads(state_file.read_text(encoding="utf-8"))
    state["plan"]["users"] = []
    state_file.write_text(json.dumps(state), encoding="utf-8")
    r3 = run()
    left = {p.name for p in (Path(tmp) / "rules").glob("*.yaml")}
    check("export --elastalert deletes the rules of removed decoys and leaves other files alone",
          r3.returncode == 0 and "mine.yaml" in left and not any("sign-in-attempt" in n for n in left) and len(left) < len(mine_rules) + 1, r3.stderr)

# The rules template is current, and every rule reads the watchlist in a way that deploys before the first row exists.
sys.path.insert(0, str(ROOT / "decoys"))
import build  # noqa: E402
built = json.dumps(build.build(), indent=2, ensure_ascii=False) + "\n"
check("decoys/deploy/sentinel.json is current (run decoys/build.py)", built == (ROOT / "decoys" / "deploy" / "sentinel.json").read_text(encoding="utf-8"))
stale = [str(path.relative_to(ROOT)) for path, text in build.outputs().items()
         if not path.exists() or path.read_text(encoding="utf-8") != text]
check("the Splunk app, the Elastic rules and decoy.py's ElastAlert templates are current, one of each per Sentinel rule "
      "(run decoys/build.py)", not stale, str(stale))
esql = [r["query"] for r in build.elastic_rules()]
check("every ES|QL rule reads the decoy-assets lookup index and ingest time",
      all("LOOKUP JOIN decoy-assets ON decoy_key" in q and "event.ingested" in q for q in esql))
spl = (ROOT / "decoys" / "splunk" / "TA-decoys" / "default" / "savedsearches.conf").read_text(encoding="utf-8")
check("every Splunk search reads the decoy_assets lookup and the index-time window",
      spl.count("search = ") == len(esql) and spl.count("`decoys_window`") == len(esql) + 1)
queries = [r["properties"]["query"] for r in build.build()["resources"]]
check("every query reads DECOY_ASSETS through column_ifexists", all("_GetWatchlist('DECOY_ASSETS')" in q and "column_ifexists" in q for q in queries))

# Web tripwires: every roll is new, a seed repeats it, and the hunts' sample values are a real roll's
spec_t = importlib.util.spec_from_file_location("tripwire", ROOT / "decoys" / "tripwires" / "tripwire.py")
tripwire = importlib.util.module_from_spec(spec_t)
spec_t.loader.exec_module(tripwire)
import datetime  # noqa: E402
fixed = datetime.datetime(2026, 12, 14, 21, 0, tzinfo=datetime.timezone.utc)
t1, t2 = tripwire.roll("www.example.com", seed=1, now=fixed), tripwire.roll("www.example.com", seed=2, now=fixed)
check("two tripwire rolls share no path and no token", t1["base"] != t2["base"] and not set(t1["tokens"].values()) & set(t2["tokens"].values()))
check("a tripwire seed repeats the roll", tripwire.roll("www.example.com", seed=1, now=fixed) == t1)
check("the three tripwire tokens have the shapes the hunts tell apart",
      "." not in t1["tokens"]["url password"] and t1["tokens"]["two-part token"].count(".") == 1
      and t1["tokens"]["three-part token"].count(".") == 2 and len({v[:6] for v in t1["tokens"].values()}) == 3)
tw_files = tripwire.files(t1)
log = tw_files["site" + t1["log"]]
check("the tripwire log leaks every token and points at the API", all(v in log for v in t1["tokens"].values()) and t1["api"] in log)
spec_api = json.loads(tw_files["site" + t1["openapi"]])
params = {p["name"] for p in spec_api["paths"]["/v1/credentials"]["get"]["parameters"]}
check("the tripwire API asks for the model and the runtime", {"client_model", "client_runtime", "access_token"} <= params)
check("the tripwire robots.txt line and HTML comment lead to the decoy area",
      t1["base"] in tw_files["robots.txt-lines"] and t1["openapi"] in tw_files["html-comment.txt"])
check("the tripwire nginx snippet answers the API with 428", f"location = {t1['api']}" in tw_files["nginx.conf"] and "return 428" in tw_files["nginx.conf"])
sample = tripwire.roll("www.example.com", seed=7)
for hunt in (ROOT / "decoys" / "tripwires").glob("*/*/01-web-tripwire-that-names-the-model-and-harness.*"):
    text = hunt.read_text(encoding="utf-8")
    check(f"{hunt.relative_to(ROOT)} carries the seed-7 sample roll", sample["base"] in text and sample["api"] in text
          and all(v[-20:] in text for v in sample["tokens"].values()))

print(f"\n{len(failures)} failed" if failures else "\nall decoy tests passed")
sys.exit(1 if failures else 0)
