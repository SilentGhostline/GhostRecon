# -*- coding: utf-8 -*-
"""
azure_enum.py — GhostRecon
Azure: AAD, storage accounts, graph API, managed identity, key vault.
"""

import re
import json
import urllib.request
from pathlib import Path
from modules.output.ui import (
    section, info, ok, warn, err, found, tip, print_module_banner,
    print_menu, ask_choice, ask_string, ask_yes_no, pause,
    C, Y, G, R, M, W, BOLD, RST, DIM
)
from modules.output.utils import run, run_live, save_output, tool_ok, now_ts
from modules.output.alert_engine import analyze_and_alert


def menu_azure(session, jobs=None):
    target_ip = session.active_ip
    out_dir   = session.out_dir
    db        = session.db

    print_module_banner(
        "AZURE CLOUD ENUMERATION",
        f"GhostRecon · target: {target_ip}",
        color=C
    )

    opts = [
        ("IMDS Metadata (Azure)",     "169.254.169.254 — managed identity token",   "new"),
        ("az cli enum",               "Subscriptions, RG, resources via az",        "new"),
        ("Azure AD (AAD) enum",       "Users, groups, service principals",          "new"),
        ("Storage Accounts",          "Blob containers pubblici",                    "new"),
        ("Key Vault enum",            "Segreti e chiavi esposti",                   "new"),
        ("App Services enum",         "Web app, funzioni, config",                  "new"),
        ("Virtual Machines",          "VM in esecuzione + network",                  "new"),
        ("Graph API enum",            "Microsoft Graph API queries",                 "new"),
        ("MicroBurst / ROADtools",    "Tips per tool specializzati Azure",           "new"),
        ("Azure blob brute",          "Brute force nomi storage account",           "new"),
    ]

    while True:
        print_menu("AZURE ENUM", opts, back=True)
        choice = ask_choice("Selezione", len(opts))
        if choice == 0:
            break
        elif choice == 1:
            _azure_imds(target_ip, out_dir, db)
        elif choice == 2:
            _az_cli_enum(out_dir, db)
        elif choice == 3:
            _aad_enum(out_dir, db, jobs)
        elif choice == 4:
            _storage_enum(out_dir, db)
        elif choice == 5:
            _keyvault_enum(out_dir, db)
        elif choice == 6:
            _appservice_enum(out_dir, db)
        elif choice == 7:
            _vm_enum(out_dir, db)
        elif choice == 8:
            _graph_api(out_dir, db)
        elif choice == 9:
            _azure_tools_tips()
        elif choice == 10:
            _blob_brute(out_dir, db, jobs)
        pause()


def _az_cmd(cmd: str, out_dir: Path, fname: str, timeout=60) -> str:
    full_cmd = f"az {cmd} --output json 2>&1"
    info(f"Comando: {Y}az {cmd}{RST}")
    out, _ = run_live(full_cmd, timeout=timeout)
    if fname:
        save_output(out_dir, fname, out)
    return out


def _azure_imds(target_ip, out_dir, db):
    section("Azure IMDS — Managed Identity Token")
    tip("Endpoint Azure: http://169.254.169.254/metadata/... (richiede header Metadata: true)")

    endpoints = [
        "http://169.254.169.254/metadata/instance?api-version=2021-02-01",
        "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://management.azure.com/",
        "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://graph.microsoft.com/",
        "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://storage.azure.com/",
        "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://vault.azure.net",
    ]

    print(f"\n  {B}Azure IMDS endpoints (SSRF con header Metadata: true):{RST}\n")
    for ep in endpoints:
        print(f"  {Y}>{RST} curl -s -H 'Metadata: true' '{C}{ep}{RST}'")

    print(f"\n  {B}Comandi da eseguire su Azure VM compromessa:{RST}")
    cmds = [
        "# Get instance info:",
        "curl -s -H 'Metadata: true' 'http://169.254.169.254/metadata/instance?api-version=2021-02-01' | python3 -m json.tool",
        "",
        "# Get management token:",
        "curl -s -H 'Metadata: true' 'http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://management.azure.com/' | python3 -m json.tool",
        "",
        "# Usa il token:",
        "TOKEN=$(curl -s -H 'Metadata: true' 'http://...' | python3 -c 'import sys,json; print(json.load(sys.stdin)[\"access_token\"])')",
        "curl -s -H \"Authorization: Bearer $TOKEN\" https://management.azure.com/subscriptions?api-version=2020-01-01",
    ]
    for c in cmds:
        print(f"  {DIM}{c}{RST}")

    # Tenta accesso diretto
    if ask_yes_no("Tentare accesso diretto IMDS (solo su Azure VM)?", default=False):
        try:
            req = urllib.request.Request(
                "http://169.254.169.254/metadata/instance?api-version=2021-02-01",
                headers={"Metadata": "true"}
            )
            with urllib.request.urlopen(req, timeout=3) as resp:
                data = json.loads(resp.read())
                found("Azure IMDS accessibile!")
                ok(f"  Resource Group: {data.get('compute',{}).get('resourceGroupName','?')}")
                ok(f"  Subscription: {data.get('compute',{}).get('subscriptionId','?')}")
                save_output(out_dir, "azure_imds_instance.json", json.dumps(data, indent=2))
                if db:
                    db.add_loot("azure_imds", "instance_metadata",
                                content=json.dumps(data), host_ip=target_ip)
        except Exception as e:
            info(f"IMDS non accessibile: {e}")


def _az_cli_enum(out_dir, db):
    section("Azure CLI — Account + Resources")
    if not tool_ok("az"):
        warn("Azure CLI non trovato.")
        tip("Installa: curl -sL https://aka.ms/InstallAzureCLIDeb | sudo bash")
        return

    # Login check
    out = _az_cmd("account show", out_dir, "azure_account.json")
    try:
        data = json.loads(out)
        found(f"Account: {C}{data.get('user',{}).get('name','?')}{RST}")
        found(f"Subscription: {C}{data.get('name','?')}{RST}")
        found(f"Tenant: {C}{data.get('tenantId','?')}{RST}")
    except Exception:
        warn("Non autenticato. Usa: az login oppure az login --service-principal")
        return

    # Enum base
    _az_cmd("account list", out_dir, "azure_subscriptions.json")
    _az_cmd("group list", out_dir, "azure_resource_groups.json")
    _az_cmd("resource list", out_dir, "azure_all_resources.json", timeout=60)


def _aad_enum(out_dir, db, jobs):
    section("Azure AD Enumeration")
    if not tool_ok("az"):
        warn("Azure CLI richiesto.")
        return

    queries = [
        ("ad user list",                             "azure_aad_users.json"),
        ("ad group list",                            "azure_aad_groups.json"),
        ("ad sp list",                               "azure_aad_service_principals.json"),
        ("ad app list",                              "azure_aad_apps.json"),
        ("role assignment list",                     "azure_role_assignments.json"),
        ("ad user list --filter \"accountEnabled eq true\"", "azure_aad_active_users.json"),
    ]
    for cmd, fname in queries:
        _az_cmd(cmd, out_dir, fname, timeout=60)
    ok("AAD dump completato.")
    tip("Cerca service principal con credenziali o ruoli elevati")


def _storage_enum(out_dir, db):
    section("Azure Storage Accounts")
    if not tool_ok("az"):
        return
    out = _az_cmd("storage account list", out_dir, "azure_storage_accounts.json", timeout=30)
    try:
        accounts = json.loads(out)
        for acc in accounts:
            name = acc.get("name", "?")
            ok(f"  {Y}{name}{RST}")
            # Check public access
            blob_out = _az_cmd(
                f"storage container list --account-name {name} --auth-mode login",
                out_dir, f"azure_storage_containers_{name}.json", timeout=20
            )
            if '"publicAccess"' in blob_out and '"null"' not in blob_out:
                from modules.output.ui import alert_high
                alert_high("Storage container pubblico!", f"Account: {name}")
                if db:
                    db.add_vuln("azure", f"Public Storage: {name}", cvss=7.5)
    except Exception:
        pass

    # Test pubblico diretto
    company = ask_string("Nome azienda per test diretto (INVIO skip)", allow_empty=True)
    if company:
        _blob_check_direct(company, out_dir, db)


def _blob_check_direct(company, out_dir, db):
    containers = ["$web", "files", "data", "backup", "public", "static", "media", "assets"]
    for name in [company, f"{company}storage", f"{company}dev"]:
        for container in containers:
            url = f"https://{name}.blob.core.windows.net/{container}?restype=container&comp=list"
            try:
                with urllib.request.urlopen(url, timeout=3) as resp:
                    content = resp.read().decode(errors="replace")
                    if "<EnumerationResults" in content:
                        found(f"Container pubblico: {C}{name}/{container}{RST}")
                        blobs = re.findall(r"<Name>([^<]+)</Name>", content)
                        for b in blobs[:5]:
                            print(f"  {DIM}  → {b}{RST}")
                        if db:
                            db.add_vuln("azure", f"Public Blob: {name}/{container}", cvss=7.5)
            except Exception:
                pass


def _keyvault_enum(out_dir, db):
    section("Azure Key Vault")
    if not tool_ok("az"):
        return
    out = _az_cmd("keyvault list", out_dir, "azure_keyvaults.json", timeout=30)
    try:
        vaults = json.loads(out)
        for v in vaults:
            vname = v.get("name", "?")
            ok(f"  Key Vault: {Y}{vname}{RST}")
            _az_cmd(f"keyvault secret list --vault-name {vname}",
                    out_dir, f"azure_kv_secrets_{vname}.json", timeout=20)
            _az_cmd(f"keyvault key list --vault-name {vname}",
                    out_dir, f"azure_kv_keys_{vname}.json", timeout=20)
    except Exception:
        pass


def _appservice_enum(out_dir, db):
    section("Azure App Services")
    if not tool_ok("az"):
        return
    _az_cmd("webapp list", out_dir, "azure_webapps.json", timeout=30)
    _az_cmd("functionapp list", out_dir, "azure_functionapps.json", timeout=30)
    tip("Cerca config strings: az webapp config appsettings list --name NAME --resource-group RG")


def _vm_enum(out_dir, db):
    section("Azure Virtual Machines")
    if not tool_ok("az"):
        return
    _az_cmd("vm list --show-details", out_dir, "azure_vms.json", timeout=60)
    _az_cmd("network nsg list", out_dir, "azure_nsgs.json", timeout=30)
    tip("Controlla NSG con porte 22/3389/5985 aperte su 0.0.0.0/0")


def _graph_api(out_dir, db):
    section("Microsoft Graph API")
    print(f"\n  {B}Endpoints Microsoft Graph utili:{RST}\n")
    endpoints = [
        ("GET /me",                    "Info utente corrente"),
        ("GET /users",                 "Lista tutti gli utenti AAD"),
        ("GET /groups",                "Lista tutti i gruppi"),
        ("GET /applications",          "App registrate"),
        ("GET /servicePrincipals",     "Service Principals"),
        ("GET /me/ownedObjects",       "Oggetti posseduti dall'utente"),
        ("GET /subscribedSkus",        "Licenze attive"),
    ]
    for ep, desc in endpoints:
        print(f"  {Y}{ep:<35}{RST} {DIM}{desc}{RST}")

    print(f"\n  {B}Uso con token Bearer:{RST}")
    print(f"  {DIM}curl -s -H 'Authorization: Bearer TOKEN' https://graph.microsoft.com/v1.0/users{RST}")
    tip("Tool: ROADtools (pip install roadtools) per dump AAD completo")
    tip("Tool: AADInternals (PowerShell) per Microsoft 365 red team")


def _azure_tools_tips():
    section("Azure Red Team Tools")
    tools = [
        ("MicroBurst",    "https://github.com/NetSPI/MicroBurst",   "PowerShell — storage, AAD, app enum"),
        ("ROADtools",     "pip install roadtools",                   "AAD dump + graph analysis"),
        ("AzureHound",    "https://github.com/BloodHoundAD/AzureHound", "BloodHound per Azure AD"),
        ("Stormspotter",  "https://github.com/Azure/Stormspotter",  "Azure attack graph visualization"),
        ("ScoutSuite",    "pip install scoutsuite",                  "Multi-cloud security audit"),
        ("Pacu (azure)",  "https://github.com/RhinoSecurityLabs/pacu", "Exploitation framework (module azure)"),
    ]
    print(f"\n  {B}Tool specializzati Azure red team:{RST}\n")
    for name, install, desc in tools:
        print(f"  {Y}▶ {W}{name}{RST}")
        print(f"    Install: {DIM}{install}{RST}")
        print(f"    Desc:    {DIM}{desc}{RST}\n")


def _blob_brute(out_dir, db, jobs):
    section("Azure Blob Storage Brute Force")
    company = ask_string("Nome azienda/target")
    from modules.cloud.aws_enum import _s3_brute  # usa logica simile
    patterns = [
        company, f"{company}storage", f"{company}blob",
        f"{company}dev", f"{company}prod", f"{company}backup",
        f"{company}2024", f"{company}data", f"{company}files",
    ]
    print(f"\n  {B}Testing {len(patterns)} storage account names:{RST}")
    for name in patterns:
        url = f"https://{name}.blob.core.windows.net/$web?restype=container&comp=list"
        try:
            with urllib.request.urlopen(url, timeout=3) as resp:
                found(f"Blob storage pubblico: {C}{name}{RST}")
                if db:
                    db.add_vuln("azure", f"Public Blob Storage: {name}", cvss=7.5)
        except urllib.error.HTTPError as e:
            if e.code in (403, 409):
                ok(f"  {Y}{name}{RST} → esiste (accesso negato)")
        except Exception:
            pass
