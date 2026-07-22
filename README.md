# Azure DevOps Permission & Security Migrator

Bir Azure DevOps projesinden (kaynak) baska bir projeye (hedef) gruplari,
izinleri ve repository güvenlik ayarlarini kopyalar. **Uyeler (members) kopyalanmaz.**

## Kopyalananlar
- ✅ Project altindaki gruplar (member HARIC)
- ✅ Custom gruplar hedefte member'siz olusturulur
- ✅ Gruplarin project-level izinleri
- ✅ Repository global security (Git namespace) ayarlari
- ✅ Munferit (tek tek) repository security ayarlari
- ✅ Her `--apply` sonunda `CHANGELOG.md` uretilir
- ❌ Grup uyeleri
- ❌ '<kaynakproje> Team' grubu (her projenin kendi Team'i olur)

## Kurulum
```bash
python3 --version        # 3.8+
pip3 install requests
```

## PAT Yetkileri
| Adim | Gereken yetki |
|------|---------------|
| `discover.py` (okuma) | Project&Team (Read), Graph (Read), Security (Read), Code (Read) |
| `apply.py` (yazma) | Project&Team (R/W), Graph (Read & Manage), Security (Manage), Code (R/W) |

PAT: Azure DevOps → sag ustte kullanici → **Personal Access Tokens** → New Token.

---

# 🚀 Kullanim (Adim Adim)

> **Kod icinde HICBIR SEY degistirmene gerek yok.** Sadece asagidaki komutlarda
> kendi org / proje / PAT bilgilerini ver.

## 1. Klonla + kur
```bash
git clone https://github.com/berkef17/projectfordevops
cd projectfordevops
pip3 install requests
```

## 2. PAT'ini ayarla (koda YAZMA, env kullan)
```bash
export AZDO_PAT=senin_kendi_tokenin
```

## 3. KAYNAK projeden oku (read-only, guvenli)
```bash
python3 discover.py \
  --org https://dev.azure.com/KENDI_ORG \
  --project "KENDI_KAYNAK_PROJESI" \
  --out discovery.json
```
Bu adim hicbir sey yazmaz; sadece `discovery.json` uretir.

## 4. HEDEF projeyi hazirla (Azure DevOps portalinda)
- Hedef projeyi olustur/ac.
- Kaynak ile **AYNI ISIMDE** repolari olustur (bos olabilir).
  Isimler eslesmezse o reponun security ayarlari aktarilmaz.

## 5. Once DRY-RUN (kontrol — hicbir sey yazmaz)
```bash
python3 apply.py --in discovery.json \
  --org https://dev.azure.com/KENDI_ORG \
  --target-project "KENDI_HEDEF_PROJESI" --dry-run
```
Ciktida kontrol et:
- **REPO ESLESTIRME** → kaynak ID `-> ` hedef ID (farkli olmali)
- **SID ESLESTIRME** → her grup icin kaynak SID `-> ` hedef SID
- **IZINLER (ACE)** → kac ACE yazilacak

## 6. Dogruysa GERCEK yazma (+ CHANGELOG)
```bash
python3 apply.py --in discovery.json \
  --org https://dev.azure.com/KENDI_ORG \
  --target-project "KENDI_HEDEF_PROJESI" --apply
```
Sonra:
```bash
cat CHANGELOG.md
```

## 7. Dogrulama (portalda)
Hedef proje → **Project Settings → Permissions** → grup izinleri kaynakla ayni mi?
**Repos → <repo> → Security** → grup repo yetkileri geldi mi?

---

## Degistirilecek Parametreler (Ozet)
| Parametre | Ornek | Sen ne yazacaksin |
|-----------|-------|-------------------|
| `AZDO_PAT` (env) | `export AZDO_PAT=xxx` | Kendi PAT'in |
| `--org` | `https://dev.azure.com/KENDI_ORG` | Kendi org'un |
| `--project` | `"KaynakProje"` | Kendi kaynak projen |
| `--target-project` | `"HedefProje"` | Kendi hedef projen |

## ⚠️ Guvenlik
- **PAT'i asla koda / repoya yazma.** Hep `export AZDO_PAT=` ile ver.
- `discovery.json` ve `CHANGELOG.md` kisiye ozeldir; `.gitignore`'da tutulur.

## Dosyalar
| Dosya | Ne yapar |
|-------|----------|
| `discover.py` | Kaynak projeyi okur, `discovery.json` uretir (read-only) |
| `apply.py` | Hedef projeye gruplari + izinleri + repo security yazar, `CHANGELOG.md` uretir |
| `.gitignore` | Kisisel/uretilen dosyalari ve sirlari repo disinda tutar |

## Ileride Eklenebilir
- Build / Release namespace izinleri
- Branch-level security
- Service connection izinleri
- Build ServiceIdentity mapping (su an atlaniyor)
