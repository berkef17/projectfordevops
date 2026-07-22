#!/usr/bin/env python3
"""
discover.py — ADIM 2: SADECE OKUMA (READ-ONLY)

Azure DevOps kaynak projesinden asagidakileri OKUR ve JSON'a yazar.
HICBIR SEY YAZMAZ / DEGISTIRMEZ. Guvenle calistirilabilir.

Okunanlar:
  - Project altindaki gruplar (uyeler HARIC listelenir; uyeler sadece bilgi amacli sayilir)
  - Her grubun descriptor / origin bilgisi
  - Security namespace'ler (izin tanimlari)
  - Project-level ve Git Repositories namespace'i icin ACL'ler (Allow/Deny bitmask)
  - Repository listesi (isim + id eslestirmesi icin)

Kullanim:
  export AZDO_PAT=xxxxxxxxxxxx
  python3 discover.py \
      --org https://dev.azure.com/SENIN_ORG \
      --project "KaynakProje" \
      --out discovery.json

Gereksinim:
  pip3 install requests
"""

import argparse
import base64
import json
import sys

try:
    import requests
except ImportError:
    print("HATA: 'requests' kutuphanesi gerekli. Kur: pip3 install requests")
    sys.exit(1)


API = "7.1-preview.1"


class AzDO:
    def __init__(self, org, pat):
        self.org = org.rstrip("/")
        # vssps.dev.azure.com -> Graph/Security API'leri icin
        self.org_name = self.org.split("/")[-1]
        token = base64.b64encode(f":{pat}".encode()).decode()
        self.h = {
            "Authorization": f"Basic {token}",
            "Content-Type": "application/json",
        }

    def get(self, url, params=None):
        r = requests.get(url, headers=self.h, params=params)
        if r.status_code >= 400:
            print(f"  ! {r.status_code} {url}")
            print(f"    {r.text[:300]}")
            return None
        if not r.text.strip():
            return None
        return r.json()

    # ---- Graph API (vssps) ----
    def graph_url(self, path):
        return f"https://vssps.dev.azure.com/{self.org_name}/_apis/graph/{path}"

    def core_url(self, path):
        return f"{self.org}/_apis/{path}"


def get_project(az, project_name):
    data = az.get(az.core_url("projects"), {"api-version": API})
    if not data:
        return None
    for p in data.get("value", []):
        if p["name"].lower() == project_name.lower():
            return p
    return None


def list_groups(az, project_scope_descriptor):
    """Projenin scope'undaki gruplari listeler."""
    url = az.graph_url("groups")
    params = {"api-version": API}
    if project_scope_descriptor:
        params["scopeDescriptor"] = project_scope_descriptor
    data = az.get(url, params)
    return data.get("value", []) if data else []


def get_project_scope_descriptor(az, project_id):
    url = az.graph_url(f"descriptors/{project_id}")
    data = az.get(url, {"api-version": API})
    return data.get("value") if data else None


def list_members(az, group_descriptor):
    """Sadece BILGI amacli uye sayimi (kopyalanmayacak)."""
    url = az.graph_url(f"Memberships/{group_descriptor}")
    data = az.get(url, {"api-version": API, "direction": "down"})
    return data.get("value", []) if data else []


def list_namespaces(az):
    url = az.core_url("securitynamespaces")
    data = az.get(url, {"api-version": API})
    return data.get("value", []) if data else []


def get_acls(az, namespace_id, token=None):
    url = az.core_url(f"accesscontrollists/{namespace_id}")
    params = {"api-version": API, "includeExtendedInfo": "true"}
    if token:
        params["token"] = token
    data = az.get(url, params)
    return data.get("value", []) if data else []


def list_repos(az, project_name):
    url = az.core_url(f"git/repositories")
    data = az.get(url, {"api-version": API, "project": project_name})
    return data.get("value", []) if data else []


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--org", required=True, help="https://dev.azure.com/ORG")
    ap.add_argument("--project", required=True, help="Kaynak proje adi")
    ap.add_argument("--pat", default=None, help="PAT (yoksa AZDO_PAT env kullanilir)")
    ap.add_argument("--out", default="discovery.json")
    args = ap.parse_args()

    import os
    pat = args.pat or os.environ.get("AZDO_PAT")
    if not pat:
        print("HATA: PAT gerekli. --pat ver veya AZDO_PAT env ayarla.")
        sys.exit(1)

    az = AzDO(args.org, pat)

    print(f"[1/6] Proje bulunuyor: {args.project}")
    project = get_project(az, args.project)
    if not project:
        print("HATA: Proje bulunamadi. Org/proje adini ve PAT yetkilerini kontrol et.")
        sys.exit(1)
    project_id = project["id"]
    print(f"      -> id: {project_id}")

    print("[2/6] Proje scope descriptor aliniyor")
    scope = get_project_scope_descriptor(az, project_id)
    print(f"      -> {scope}")

    print("[3/6] Gruplar listeleniyor")
    groups = list_groups(az, scope)
    print(f"      -> {len(groups)} grup bulundu")

    group_records = []
    for g in groups:
        desc = g.get("descriptor")
        members = list_members(az, desc) if desc else []
        group_records.append({
            "displayName": g.get("displayName"),
            "description": g.get("description"),
            "descriptor": desc,
            "originId": g.get("originId"),
            "principalName": g.get("principalName"),
            "member_count_info_only": len(members),  # KOPYALANMAYACAK
        })
        print(f"      - {g.get('displayName')} (uye: {len(members)})")

    print("[4/6] Security namespace'ler aliniyor")
    namespaces = list_namespaces(az)
    ns_index = {n["name"]: n for n in namespaces}
    print(f"      -> {len(namespaces)} namespace")

    # Ilgi cektigimiz namespace'ler
    interesting = ["Project", "Git Repositories", "Identity"]
    acls = {}
    for name in interesting:
        ns = ns_index.get(name)
        if not ns:
            print(f"      ! namespace bulunamadi: {name}")
            continue
        print(f"[5/6] ACL okunuyor: {name} ({ns['namespaceId']})")
        acls[name] = {
            "namespaceId": ns["namespaceId"],
            "actions": ns.get("actions", []),
            "acls": get_acls(az, ns["namespaceId"]),
        }

    print("[6/6] Repository'ler listeleniyor")
    repos = list_repos(az, args.project)
    repo_records = [{"name": r["name"], "id": r["id"]} for r in repos]
    print(f"      -> {len(repo_records)} repo")

    result = {
        "org": args.org,
        "project": {"name": project["name"], "id": project_id},
        "scope_descriptor": scope,
        "groups": group_records,
        "repos": repo_records,
        "namespaces_summary": [
            {"name": n["name"], "namespaceId": n["namespaceId"]} for n in namespaces
        ],
        "acls": acls,
    }

    with open(args.out, "w") as f:
        json.dump(result, f, indent=2, ensure_ascii=False)

    print(f"\nTAMAM. Cikti yazildi: {args.out}")
    print("Bu dosyayi birlikte inceleyelim; yazma adimlarina sonra gececegiz.")


if __name__ == "__main__":
    main()
