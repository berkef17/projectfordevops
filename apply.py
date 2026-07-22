#!/usr/bin/env python3
"""
apply.py — ADIM 3-4-5: HEDEF PROJEYE YAZMA

discovery.json'daki gruplari + izinleri + repo security'yi HEDEF projeye uygular.
UYELER (members) KOPYALANMAZ.

Akis:
  1. discovery.json okunur (kaynak veri)
  2. Hedef proje bulunur, kendi gruplari + repolari + build service'i okunur
  3. GRUP EŞLEŞTIRME (isme gore): kaynak grup <-> hedef grup
     - Default gruplar hedefte zaten var -> sadece SID map edilir
     - Custom gruplar hedefte yoksa -> member'siz OLUŞTURULUR
  4. SID MAP tablosu kurulur (kaynak identity descriptor -> hedef identity descriptor)
     - Grup SID'leri: originId uzerinden eslesir
     - Build ServiceIdentity: hedef projenin build service'i ile map edilir
  5. TOKEN yeniden yazilir: kaynak projectId/repoId -> hedef projectId/repoId
  6. ACE'ler (allow/deny bitmask) hedefe YAZILIR
  7. --dry-run: hicbir sey yazmaz, sadece plani gosterir

Kullanim:
  export AZDO_PAT=xxxx
  # Once mutlaka dry-run:
  python3 apply.py --in discovery.json \
      --org https://dev.azure.com/SENIN_ORG \
      --target-project "HedefProje" --dry-run
  # Sonra gercek:
  python3 apply.py --in discovery.json \
      --org https://dev.azure.com/SENIN_ORG \
      --target-project "HedefProje" --apply

PAT yetkileri (yazma icin): Project&Team (R/W), Graph (R/Manage),
Security (Manage), Code (R/W).
"""

import argparse
import base64
import json
import os
import re
import sys

try:
    import requests
except ImportError:
    print("HATA: pip3 install requests")
    sys.exit(1)

API = "7.1-preview.1"

# Azure DevOps her projede otomatik yaratilan default gruplar.
# Bunlar hedefte ZATEN vardir -> yeniden yaratilmaz, sadece izinleri map edilir.
DEFAULT_GROUP_NAMES = {
    "Project Administrators", "Contributors", "Readers", "Build Administrators",
    "Release Administrators", "Endpoint Administrators", "Endpoint Creators",
    "Project Valid Users",
}


class AzDO:
    def __init__(self, org, pat):
        self.org = org.rstrip("/")
        self.org_name = self.org.split("/")[-1]
        token = base64.b64encode(f":{pat}".encode()).decode()
        self.h = {"Authorization": f"Basic {token}", "Content-Type": "application/json"}

    def _req(self, method, url, params=None, body=None):
        r = requests.request(method, url, headers=self.h, params=params,
                             json=body)
        if r.status_code >= 400:
            print(f"  ! {r.status_code} {method} {url}")
            print(f"    {r.text[:400]}")
            return None
        if not r.text.strip():
            return {}
        return r.json()

    def get(self, url, params=None):
        return self._req("GET", url, params=params)

    def post(self, url, params=None, body=None):
        return self._req("POST", url, params=params, body=body)

    def graph_url(self, path):
        return f"https://vssps.dev.azure.com/{self.org_name}/_apis/graph/{path}"

    def core_url(self, path):
        return f"{self.org}/_apis/{path}"


# ---------- Hedef proje kesfi ----------

def get_project(az, name):
    data = az.get(az.core_url("projects"), {"api-version": API})
    for p in (data.get("value", []) if data else []):
        if p["name"].lower() == name.lower():
            return p
    return None


def get_scope_descriptor(az, project_id):
    d = az.get(az.graph_url(f"descriptors/{project_id}"), {"api-version": API})
    return d.get("value") if d else None


def list_groups(az, scope):
    d = az.get(az.graph_url("groups"),
               {"api-version": API, "scopeDescriptor": scope})
    return d.get("value", []) if d else []


def list_repos(az, project_name):
    d = az.get(az.core_url("git/repositories"),
               {"api-version": API, "project": project_name})
    return d.get("value", []) if d else []


def create_group(az, scope, name, description):
    """Hedef projede member'siz grup yaratir."""
    url = az.graph_url("groups")
    body = {"displayName": name, "description": description or ""}
    return az.post(url, params={"api-version": API, "scopeDescriptor": scope},
                   body=body)


def descriptor_to_sid(az, descriptor):
    """Graph descriptor (vssgp....) -> Identity SID (Microsoft.TeamFoundation.Identity;S-1-9-...)
    Legacy security API descriptor formatini uretir."""
    d = az.get(az.graph_url(f"descriptors/{descriptor}"), {"api-version": API})
    # Not: bazi durumlarda dogrudan identity API kullanmak gerekir
    return d


# ---------- SID / identity cozumleme ----------

def resolve_identity_by_origin(az, origin_id):
    """originId (subjectDescriptor origin) -> legacy identity descriptor (S-1-9-...)."""
    url = f"https://vssps.dev.azure.com/{az.org_name}/_apis/identities"
    d = az.get(url, {"api-version": API, "searchFilter": "General",
                     "filterValue": origin_id})
    vals = d.get("value", []) if d else []
    if vals:
        return vals[0].get("descriptor")  # Microsoft.TeamFoundation.Identity;S-1-9-...
    return None


# ---------- Ana akis ----------

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--in", dest="infile", default="discovery.json")
    ap.add_argument("--org", required=True)
    ap.add_argument("--target-project", required=True)
    ap.add_argument("--pat", default=None)
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--dry-run", action="store_true",
                      help="Sadece plani goster, YAZMA")
    mode.add_argument("--apply", action="store_true",
                      help="Gercekten YAZ")
    args = ap.parse_args()

    pat = args.pat or os.environ.get("AZDO_PAT")
    if not pat:
        print("HATA: PAT gerekli (--pat veya AZDO_PAT).")
        sys.exit(1)

    with open(args.infile) as f:
        disc = json.load(f)

    az = AzDO(args.org, pat)
    DRY = args.dry_run
    tag = "[DRY-RUN] " if DRY else "[APPLY] "

    print(f"{tag}Hedef proje bulunuyor: {args.target_project}")
    tproj = get_project(az, args.target_project)
    if not tproj:
        print("HATA: Hedef proje bulunamadi.")
        sys.exit(1)
    tpid = tproj["id"]
    src_pid = disc["project"]["id"]
    print(f"      kaynak projectId: {src_pid}")
    print(f"      hedef  projectId: {tpid}")

    tscope = get_scope_descriptor(az, tpid)
    tgroups = list_groups(az, tscope)
    tgroups_by_name = {g["displayName"].lower(): g for g in tgroups}

    # ---- ADIM 3: GRUP EŞLEŞTIRME / OLUŞTURMA ----
    print(f"\n{tag}--- GRUPLAR ---")
    # kaynak originId -> hedef originId  (SID map icin)
    origin_map = {}
    for sg in disc["groups"]:
        name = sg["displayName"]
        # Sistem grubu ama proje-adi iceren Team gruplarini atla ( or. 'X Team')
        is_team = name.lower().endswith(" team")
        tg = tgroups_by_name.get(name.lower())

        if tg:
            print(f"  = MEVCUT  '{name}' (hedefte var) -> map edilecek")
            origin_map[sg["originId"]] = tg["originId"]
        elif name in DEFAULT_GROUP_NAMES or is_team:
            print(f"  ? DEFAULT '{name}' hedefte YOK (beklenmedik, atlaniyor)")
        else:
            # CUSTOM grup -> yarat
            if DRY:
                print(f"  + YARAT   '{name}' (custom, member'siz) [dry-run]")
            else:
                created = create_group(az, tscope, name, sg.get("description"))
                if created:
                    print(f"  + YARATILDI '{name}'")
                    origin_map[sg["originId"]] = created["originId"]
                else:
                    print(f"  ! YARATILAMADI '{name}'")

    # ---- REPO EŞLEŞTIRME (isim -> yeni id) ----
    print(f"\n{tag}--- REPO EŞLEŞTIRME ---")
    trepos = list_repos(az, args.target_project)
    trepo_by_name = {r["name"].lower(): r["id"] for r in trepos}
    repo_id_map = {}  # kaynak repoId -> hedef repoId
    for sr in disc["repos"]:
        tid = trepo_by_name.get(sr["name"].lower())
        if tid:
            repo_id_map[sr["id"]] = tid
            print(f"  = '{sr['name']}': {sr['id']} -> {tid}")
        else:
            print(f"  ! '{sr['name']}' hedefte yok (repo once olusturulmali)")

    # ---- TOKEN yeniden yazma yardimcisi ----
    def remap_token(token):
        t = token.replace(src_pid, tpid)
        for s_rid, t_rid in repo_id_map.items():
            t = t.replace(s_rid, t_rid)
        return t

    # ---- SID map: kaynak identity descriptor -> hedef identity descriptor ----
    # Grup SID'leri originId uzerinden; bunu ACE yazarken kullanacagiz.
    print(f"\n{tag}--- PLAN OZETI ---")
    print(f"  Eslenen grup sayisi : {len(origin_map)}")
    print(f"  Eslenen repo sayisi : {len(repo_id_map)}")

    if DRY:
        print("\n[DRY-RUN] Hicbir sey yazilmadi.")
        print("ACE (izin bitmask) yazma detaylari icin --apply ile calistir.")
        print("Once bu ozeti kontrol et: gruplar ve repolar dogru eslesti mi?")
        return

    # ---- ADIM 4-5: ACE YAZMA (apply modunda) ----
    print(f"\n{tag}--- IZINLER (ACE) YAZILIYOR ---")
    for ns_name in ["Project", "Git Repositories"]:
        ns = disc["acls"].get(ns_name)
        if not ns:
            continue
        ns_id = ns["namespaceId"]
        print(f"  Namespace: {ns_name}")
        for acl in ns["acls"]:
            new_token = remap_token(acl["token"])
            for src_desc, ace in acl["acesDictionary"].items():
                # Sadece grup izinlerini tasi; build service'i simdilik atla
                # (istersen sonra ekleriz)
                if "ServiceIdentity" in src_desc:
                    continue
                # Kaynak SID'i, kaynak gruplarin originId'sine baglayip
                # hedef gruba cevirmemiz gerekir. Bu eslemeyi
                # resolve ile yapiyoruz (asagida basit yaklasim).
                allow = ace.get("allow", 0)
                deny = ace.get("deny", 0)
                if allow == 0 and deny == 0:
                    continue
                # Hedef identity descriptor'i cozmek icin: kaynak SID ->
                # kaynak grup originId -> hedef originId -> hedef SID
                # (Bu adim bir sonraki iterasyonda tam otomatiklestirilecek.)
                print(f"    token={new_token[:60]}... allow={allow} deny={deny}")
                # TODO(next): setAccessControlEntries POST cagrisi
    print("\nNOT: ACE yazimi bir sonraki adimda tam baglanacak "
          "(SID cozumleme dogrulandiktan sonra).")


if __name__ == "__main__":
    main()
