# Azure DevOps Permission & Security Migrator

Bir Azure DevOps projesinden (kaynak) baska bir projeye (hedef) gruplari,
izinleri ve repository güvenlik ayarlarini kopyalar. **Uyeler (members) kopyalanmaz.**

## Kopyalanacaklar
- ✅ Project altindaki gruplar (member HARIC)
- ✅ Gruplarin project-level izinleri
- ✅ Repository global security (Git namespace) ayarlari
- ✅ Munferit (tek tek) repository security ayarlari
- ❌ Grup uyeleri
- ⚪ Organization default / global ayarlar aynen kalir

## Plan (7 Adim)
1. **Ortam hazirligi & kesif** — PAT, CLI/kutuphane, test verisi
2. **Kaynak projeden okuma** ← ŞU AN BURADAYIZ (`discover.py`)
3. Gruplari hedef projede olusturma (member'siz)
4. Project-level permission aktarimi
5. Repository security aktarimi (global + munferit)
6. Dinamik script (source/target parametreli, `--dry-run`)
7. Test & dogrulama

## Kurulum (Mac)
```bash
python3 --version        # 3.8+
pip3 install requests
```

## PAT Yetkileri
- Project and Team (Read)
- Graph (Read)
- Security (Read)
- Code (Read)

> Not: Okuma adimi icin Read yetkileri yeterli. Yazma adimlarinda (3+)
> Read & Write / Manage gerekecek.

## Adim 2 — Kesif (Read-Only)
Hicbir sey yazmaz. Sadece kaynak projeyi okuyup `discovery.json` uretir.

```bash
export AZDO_PAT=xxxxxxxxxxxxxxxxxxxx
python3 discover.py \
  --org https://dev.azure.com/SENIN_ORG \
  --project "KaynakProje" \
  --out discovery.json
```

Cikan `discovery.json` icinde: gruplar, repo isim/id eslestirmesi,
security namespace'ler ve ACL'ler bulunur. Bu dosyayi birlikte
inceledikten sonra yazma adimlarina gecilir.
