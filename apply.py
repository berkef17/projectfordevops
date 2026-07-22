#!/usr/bin/env python3
"""
apply.py — ADIM 3-4-5: HEDEF PROJEYE YAZMA (SID cozumleme + gercek ACE yazimi + CHANGELOG)

discovery.json'daki gruplari + izinleri + repo security'yi HEDEF projeye uygular.
UYELER (members) KOPYALANMAZ.

Akis:
  1. discovery.json okunur (kaynak veri)
  2. Hedef proje bulunur; gruplari + repolari okunur (repo icin URL PATH kullanilir)
  3. GRUP ESLESTIRME (isme gore):
     - Default gruplar hedefte zaten var -> map edilir
     - Custom gruplar yoksa -> member'siz OLUSTURULUR
     - '<kaynakproje> Team' grubu ATLANIR
  4. SID cozumleme: graph descriptor (vssgp...) -> legacy SID
     Identities API: ?subjectDescriptors=<vssgp...>
  5. SID MAP: kaynak legacy SID -> hedef legacy SID
  6. TOKEN yeniden yazma: kaynak projectId/repoId -> hedef projectId/repoId
  7. ACE yazma: setAccessControlEntries (allow/deny bitmask)
  8. CHANGELOG: --apply sonunda CHANGELOG.md'ye ozet eklenir (append)
  9. --dry-run: hicbir sey yazmaz (changelog da yazilmaz); --apply: gercekten yazar

Kullanim:
  export AZDO_PAT=xxxx
  python3 apply.py --in discovery.json \
      --org https://dev.azure.com/SENIN_ORG \
      --target-project "HedefProje" --dry-run
  python3 apply.py ... --apply
  python3 apply.py ... --apply --changelog CHANGELOG.md

PAT yetkileri: Project&Team (R/W), Graph (R/Manage), Security (Manage), Code (R/W).
"""

import argparse
import base64
import json
import os
import sys
from datetime import datetime

try:
    import requests
except ImportError:
    print("HATA: pip3 install requests")
    sys.exit(1)

API = "7.1-preview.1"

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
        r = requests.request(method, url, headers=self.h, params=params, json=body)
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

    def vssps_url(self, path):
        return f"https://vssps.dev.azure.com/{self.org_name}/_apis/{path}"

    def core_url(self, path):
        return f"{self.org}/_apis/{path}"

    def project_url(self, project, path):
        return f"{self.org}/{project}/_apis/{path}"


# ---------- kesif ----------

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
    d = az.get(az.project_url(project_name, "git/repositories"),
               {"api-version": API})
    return d.get("value", []) if d else []


def create_group(az, scope, name, description):
    body = {"displayName": name, "description": description or ""}
    return az.post(az.graph_url("groups"),
                   params={"api-version": API, "scopeDescriptor": scope}, body=body)


def graph_descriptor_to_sid(az, graph_descriptor):
    d = az.get(az.vssps_url("identities"),
               {"api-version": API, "subjectDescriptors": graph_descriptor})
    vals = d.get("value", []) if d else []
    for v in vals:
        if v and v.get("descriptor"):
            return v["descriptor"]
    return None


def set_aces(az, namespace_id, token, aces, merge=True):
    url = az.core_url(f"accesscontrolentries/{namespace_id}")
    body = {"token": token, "merge": merge, "accessControlEntries": aces}
    return az.post(url, params={"api-version": API}, body=body)


# ---------- changelog ----------

def write_changelog(path, log):
    """log dict'inden markdown ozet uretip CHANGELOG.md'ye ekler (append, en uste)."""
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    lines = []
    lines.append(f"## {ts}")
    lines.append("")
    lines.append(f"- **Kaynak proje:** `{log['src_name']}` (`{log['src_pid']}`)")
    lines.append(f"- **Hedef proje:** `{log['tgt_name']}` (`{log['tgt_pid']}`)")
    lines.append(f"- **Org:** {log['org']}")
    lines.append("")

    if log["created_groups"]:
        lines.append("### Yaratilan gruplar (custom, member'siz)")
        for g in log["created_groups"]:
            lines.append(f"- `{g}`")
        lines.append("")

    if log["mapped_groups"]:
        lines.append("### Map edilen mevcut gruplar")
        for g in log["mapped_groups"]:
            lines.append(f"- `{g}`")
        lines.append("")

    if log["skipped_groups"]:
        lines.append("### Atlanan gruplar")
        for g in log["skipped_groups"]:
            lines.append(f"- {g}")
        lines.append("")

    if log["repo_map"]:
        lines.append("### Repo eslestirmeleri")
        lines.append("| Repo | Kaynak ID | Hedef ID |")
        lines.append("|------|-----------|----------|")
        for name, sid, tid in log["repo_map"]:
            lines.append(f"| `{name}` | `{sid}` | `{tid}` |")
        lines.append("")

    if log["written"]:
        lines.append("### Yazilan izinler (ACE)")
        lines.append("| Namespace | Token | ACE | Sonuc |")
        lines.append("|-----------|-------|-----|-------|")
        for ns, token, n, ok in log["written"]:
            res = "OK" if ok else "HATA"
            lines.append(f"| {ns} | `{token[:60]}...` | {n} | {res} |")
        lines.append("")

    lines.append("---")
    lines.append("")
    entry = "\n".join(lines)

    header = "# Aktarim Changelog\n\n"
    old = ""
    if os.path.exists(path):
        with open(path) as f:
            content = f.read()
        # baslik varsa cikar, geri kalani koru
        if content.startswith(header):
            old = content[len(header):]
        else:
            old = content
    with open(path, "w") as f:
        f.write(header + entry + old)
    print(f"\nCHANGELOG guncellendi: {path}")


# ---------- ana akis ----------

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--in", dest="infile", default="discovery.json")
    ap.add_argument("--org", required=True)
    ap.add_argument("--target-project", required=True)
    ap.add_argument("--pat", default=None)
    ap.add_argument("--changelog", default="CHANGELOG.md",
                    help="Changelog dosyasi (varsayilan CHANGELOG.md)")
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--dry-run", action="store_true")
    mode.add_argument("--apply", action="store_true")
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

    # changelog toplayici
    log = {
        "org": args.org, "src_name": disc["project"]["name"],
        "src_pid": disc["project"]["id"], "tgt_name": args.target_project,
        "tgt_pid": None, "created_groups": [], "mapped_groups": [],
        "skipped_groups": [], "repo_map": [], "written": [],
    }

    print(f"{tag}Hedef proje bulunuyor: {args.target_project}")
    tproj = get_project(az, args.target_project)
    if not tproj:
        print("HATA: Hedef proje bulunamadi.")
        sys.exit(1)
    tpid = tproj["id"]
    src_pid = disc["project"]["id"]
    log["tgt_pid"] = tpid
    print(f"      kaynak projectId: {src_pid}")
    print(f"      hedef  projectId: {tpid}")

    tscope = get_scope_descriptor(az, tpid)
    tgroups = list_groups(az, tscope)
    tgroups_by_name = {g["displayName"].lower(): g for g in tgroups}
    src_project_name = disc["project"]["name"].lower()

    # ---- GRUPLAR ----
    print(f"\n{tag}--- GRUPLAR ---")
    name_to_target_desc = {}
    for sg in disc["groups"]:
        name = sg["displayName"]
        lname = name.lower()
        if lname == f"{src_project_name} team":
            print(f"  ~ ATLA    '{name}' (kaynak-proje Team grubu, kopyalanmaz)")
            log["skipped_groups"].append(f"`{name}` (kaynak-proje Team grubu)")
            continue

        tg = tgroups_by_name.get(lname)
        if tg:
            print(f"  = MEVCUT  '{name}'")
            name_to_target_desc[lname] = tg["descriptor"]
            log["mapped_groups"].append(name)
        elif name in DEFAULT_GROUP_NAMES:
            print(f"  ? DEFAULT '{name}' hedefte YOK (henuz olusmamis; atlaniyor)")
            log["skipped_groups"].append(f"`{name}` (default, hedefte henuz yok)")
        else:
            if DRY:
                print(f"  + YARAT   '{name}' (custom) [dry-run]")
                log["created_groups"].append(name)
            else:
                created = create_group(az, tscope, name, sg.get("description"))
                if created:
                    print(f"  + YARATILDI '{name}'")
                    name_to_target_desc[lname] = created["descriptor"]
                    log["created_groups"].append(name)
                else:
                    tgroups2 = list_groups(az, tscope)
                    m = {g["displayName"].lower(): g for g in tgroups2}
                    if lname in m:
                        print(f"  = (zaten vardi) '{name}'")
                        name_to_target_desc[lname] = m[lname]["descriptor"]
                        log["mapped_groups"].append(f"{name} (zaten vardi)")
                    else:
                        print(f"  ! YARATILAMADI '{name}'")

    # ---- REPO ----
    print(f"\n{tag}--- REPO ESLESTIRME ---")
    trepos = list_repos(az, args.target_project)
    trepo_by_name = {r["name"].lower(): r["id"] for r in trepos}
    repo_id_map = {}
    for sr in disc["repos"]:
        tid = trepo_by_name.get(sr["name"].lower())
        if tid:
            repo_id_map[sr["id"]] = tid
            print(f"  = '{sr['name']}': {sr['id']} -> {tid}")
            log["repo_map"].append((sr["name"], sr["id"], tid))
        else:
            print(f"  ! '{sr['name']}' hedefte yok (once repo olusturmali)")

    def remap_token(token):
        t = token.replace(src_pid, tpid)
        for s_rid, t_rid in repo_id_map.items():
            t = t.replace(s_rid, t_rid)
        return t

    # ---- SID MAP ----
    print(f"\n{tag}--- SID ESLESTIRME ---")
    sid_map = {}
    for sg in disc["groups"]:
        lname = sg["displayName"].lower()
        if lname not in name_to_target_desc:
            continue
        src_sid = graph_descriptor_to_sid(az, sg["descriptor"])
        tgt_sid = graph_descriptor_to_sid(az, name_to_target_desc[lname])
        if src_sid and tgt_sid:
            sid_map[src_sid] = tgt_sid
            print(f"  = '{sg['displayName']}'")
            print(f"      {src_sid}")
            print(f"   -> {tgt_sid}")
        else:
            print(f"  ! '{sg['displayName']}' SID cozulemedi "
                  f"(src={bool(src_sid)}, tgt={bool(tgt_sid)})")

    print(f"\n{tag}--- OZET ---")
    print(f"  Eslenen grup : {len(name_to_target_desc)}")
    print(f"  Eslenen repo : {len(repo_id_map)}")
    print(f"  SID map      : {len(sid_map)}")

    # ---- ACE hazirla ----
    print(f"\n{tag}--- IZINLER (ACE) ---")
    to_write = []
    for ns_name in ["Project", "Git Repositories"]:
        ns = disc["acls"].get(ns_name)
        if not ns:
            continue
        ns_id = ns["namespaceId"]
        for acl in ns["acls"]:
            new_token = remap_token(acl["token"])
            aces = []
            for src_desc, ace in acl["acesDictionary"].items():
                if "ServiceIdentity" in src_desc:
                    continue
                tgt_desc = sid_map.get(src_desc)
                if not tgt_desc:
                    continue
                allow = ace.get("allow", 0)
                deny = ace.get("deny", 0)
                if allow == 0 and deny == 0:
                    continue
                aces.append({"descriptor": tgt_desc, "allow": allow, "deny": deny})
            if aces:
                to_write.append((ns_name, ns_id, new_token, aces))
                print(f"  {ns_name}: token={new_token[:50]}... ({len(aces)} ACE)")

    if DRY:
        print("\n[DRY-RUN] Hicbir sey yazilmadi (changelog da yazilmadi).")
        print(f"Yazilacak {sum(len(t[3]) for t in to_write)} ACE, "
              f"{len(to_write)} token uzerinde.")
        print("Dogruysa --apply ile calistir.")
        return

    # ---- ACE YAZ ----
    print(f"\n{tag}--- YAZILIYOR ---")
    for ns_name, ns_id, token, aces in to_write:
        res = set_aces(az, ns_id, token, aces, merge=True)
        ok = res is not None
        if ok:
            print(f"  OK  {ns_name}: {token[:50]}... ({len(aces)} ACE)")
        else:
            print(f"  !!  {ns_name}: {token[:50]}... YAZILAMADI")
        log["written"].append((ns_name, token, len(aces), ok))
    print("\nTAMAM. Hedef projede izinleri kontrol et.")

    # ---- CHANGELOG ----
    write_changelog(args.changelog, log)


if __name__ == "__main__":
    main()
