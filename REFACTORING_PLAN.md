# FirmAE Refactoring Planı

> **Tamamlanma durumu (2026-11-17, "grup 1" değişiklikleri çalışma ağacında, commit edilmedi).** Bu belge planı olduğu gibi tutar (aşağıdaki Faz 0–7 bölümleri
> *plandır*, yapılanın kaydı değildir); gerçek durum bu başlıktaki iki tabloda. Kod `refactor/hardening`
> dalında HEAD `d9aaee7` (commit edilmiş, `origin/refactor/hardening`'e push edilmiş); bu belgedeki 2.10, 5.1 ve 4.2 satırları
> ise çalışma ağacındaki **commit edilmemiş** değişikliklere dayanır.
> O tarihteki birim test sayısı: **1076** (WSL Ubuntu 24.04, Python 3.12, root değil). 25 Aralık 2026'da son kodla **3.308** test geçti. Ayrıntılı kanıt: `TEST_REPORT.md`,
> değişiklikler: `CHANGELOG.md`.

## Adım bazında dürüst durum (kodla karşılaştırılarak)

TAMAM = kodda var ve en az birim testli; KISMEN = planın bir kısmı ya da plandan farklı yolla; YOK = yapılmadı;
DOĞRULANMADI = kod var ama gerçek çalıştırmada denenmedi.

| Adım | Durum | Not |
|---|---|---|
| 0.1 | KISMEN | Kurulum WSL'de elle yapıldı; `install.sh` ve `download.sh` **hiç gerçek koşulmadı** |
| 0.2, 0.3 | TAMAM | Temel çizgi ve Ctrl-C / bozuk firmware senaryoları ölçüldü (`TEST_REPORT.md` Faz 0, Faz 3) |
| 0.4 | YOK | ARM `virt`'te ttyS1/`/tmp/qemu.IID.S1` çalışıyor mu sorusu **hiç yanıtlanmadı** |
| 1.1, 1.2 | TAMAM | `tests/conftest.py`, `tests/fixtures/`, `test_network_parse.py` |
| 1.3 | KISMEN | Plandaki `test_qemu_argv.py` yok; karşılığı `test_qemu_cmd.py` + `test_config_and_initial_qemu.py` |
| 1.4 | TAMAM | ShellCheck raporu (`TEST_REPORT.md` Faz 1) |
| (Faz 1) `tests/integration/` | YOK | root gerektiren testler için dizin yok |
| 2.1, 2.2, 2.6, 2.8, 2.9, 2.11, 2.12 | TAMAM | Birim testli |
| 2.3 | DOĞRULANMADI | Birim testli (sahte ağaç); uçtan uca firmware imajıyla denenmedi |
| 2.4 | TAMAM | İzinler daraltıldı (`tests/unit/test_workdir_perms.py`) |
| 2.5 | KISMEN | `install.sh` `md5` yazıyor (`scram-sha-256` değil; `md5` scram parolalarını da kabul eder) ve `trust` kaldırıldı; `install.sh` **hiç gerçek koşulmadı** |
| 2.7 | TAMAM | `analyses/nmap.sh` düzeltmesi birim testli. Gerçek nmap ve fuzzer 24 Aralık 2026'da Docker'daki WNAP320 analizinde çalıştı ([rapor](TEST_REPORT.md#24-aralık-2026--gerçek-docker-denemesi)) |
| 2.10 | TAMAM | `findPorts` gerçek 4.1 çekirdek biçimini (`inet_bind[PID: n (ad)]: proto:SOCK_X, port:N`) ve eski biçimi ayrıştırır; port 0 ve >= 32768 atılır, (proto, port) çiftine göre tekrar elenir, en çok `MAX_PORTS=256`. Gerçek iki fixture ile birim testli |
| 3.1 | KISMEN | `firmae/proc.py`/`resources.py`/`signals.py` yok; yerine `scripts/procgroup.py` (`run_with_timeout`, `raise_on_sigterm`) ve `firmae.config` |
| 3.2, 3.3 | KISMEN | `-pidfile` **yok**; yerine `firmae.config` `qemu_pids` (`/proc/*/cmdline` + `image.raw` tam yol eşlemesi) ile hedefli sonlandırma; temizlik `trap` ile (`check_emulation.sh`, üretilen `run.sh`) |
| 3.4 | TAMAM | `add_partition` sınırlı bekleme (birim testli) |
| 3.5 | KISMEN | `timeout -k 15` yok; yerine `run_with_timeout` (SIGINT, `grace` sonra SIGKILL) |
| (Faz 3) cgroup, `FIRMAE_MAX_PARALLEL`/slot | VAR | İsteğe bağlı QEMU kapsamları, ortak `scratch/.slots/` kilitleri, Docker yardımcısı başına işçi ve konteyner başına kaynak sınırları |
| 4.1 | TAMAM | `firmae/config.py`, `errors.py`, `log.py`, `state.py` |
| 4.2 | TAMAM | `firmae/qemu.py` (`build_initial_argv`, `main`); `run.<arch>.sh` üçü ince sarmalayıcı, çağrı `exec python3 -I <kurulum>/firmae/qemu.py initial <arch> "$@"`; 54 durumluk altın argv + Bash↔Python eşdeğerlik testleri. **Gerçek QEMU ile ölçüldü (2026-11-17, WSL2; A/B/C/G/H, bkz. `TEST_REPORT.md` bölüm H)**: TAP modunda `run.sh` tabanla aynı, Ctrl-C temiz; DHCP modu gerçek firmware ile hâlâ doğrulanmadı |
| 4.3 | TAMAM (asgari kapsam) | `scripts/makeImage.sh` → `firmae/image.py`; **aynı dış araçlar** (losetup, kpartx, mkfs, mount, tar, chroot) çağrılır; yerel loop/mount/`tarfile` (seçenek B) **yapılmadı**. Host tarafı yazmalar symlink izlemez (`resolve_in_root` + `O_NOFOLLOW`/`O_EXCL`, fd tabanlı). Gerçek emülasyonla ölçüldü (2026-11-17, bkz. `TEST_REPORT.md` "Grup 2") |
| 4.4 | TAMAM (asgari kapsam, kullanıcı kararı) | `makeNetwork.py` doğrulanmış `scratch/<IID>/emulation.conf` yazar; `scratch/<IID>/run.sh` sabit bir sarmalayıcıdır ve statik `scripts/emulate.sh`'yi `exec` eder. Bash kodu **üretilmez**. Tam Python başlatıcı (seçenek B) **yapılmadı**. Ölçüldü (2026-11-17) |
| 4.5 | TAMAM | `check_emulation.sh` → `firmae/check.py` + `firmae/procutil.py` + `firmae/hostfwd.py`; betik ince sarmalayıcı. Bash `check_network`/`qemu_pids`/`hostfwd_check.sh` `run_mode.sh` için kalır; eşdeğerlik `tests/unit/test_check_py.py` ile sabitlenmiştir. Ölçüldü (2026-11-17) |
| 4.6 | KISMEN | Aşama orkestrasyonu, çıkış kodları, loglama **hepsi `firmae/pipeline.py` içinde**; `stages/`, `arch.py`, `modes.py` yok. `_run_mode` hâlâ `scripts/run_mode.sh`'i çağırır. `ExitCode.ANALYSIS = 60` değerini `scripts/run_mode.sh` döndürür: analiz reddedildi veya araçlar çalışamadı |
| 4.7 | KISMEN | `scratch/.locks/<md5>.lock` + `scratch/<IID>/.firmae.lock` (çıkış 75) ve aşama zaman aşımları var; `systemd-run` sınırları sonradan `firmae/limits.py` ile eklendi; `metrics.py` **yok** |
| 5.1 | TAMAM (kod) | `restrict=on`, `127.0.0.1`; DHCP/user-net modunda host portları 10000-19999 aralığından, IID başına 40'lık bloktan (`hostfwdBlock`, IID'nin tamamı kullanılır), boşluğu sınanarak seçilir; eşleme `scratch/<IID>/hostfwd`; `check_emulation.sh` yalnız eşlenen porta gider (host'un 80'i yanlış pozitif vermez). **DHCP modu gerçek firmware/QEMU ile hiç koşulmadı: DOĞRULANMADI.** Analiz araçları hâlâ eski varsayımda — bkz. "Takip gerekir" |
| 5.2 | TAMAM | Yer tutucu NIC soketleri loopback'te IID'ye göre ayrılmış portlarda |
| 5.3 | KISMEN | Soketler `scratch/IID/run/` altında, `debug.py` yeni yolu okur; **`/tmp` uyumluluk symlink'i yok** |
| 5.4 | KISMEN | `ip netns` yerine iptables/ip6tables kuralları; ikisinden biri uygulanamazsa TAP emülasyonu başlamaz. 25 Aralık 2026'da kurallar sıkılaştırıldı ve analiz için bir `OUTPUT` kuralı eklendi (SECURITY.md S36, S37). İmaj başına ağ ad alanı hâlâ **yok** ve kalan sınırların tam çözümüdür |
| 6.1, 6.1b | DOĞRULANMADI | Uygulandı, iki firmware ile gerçek koşuda denendi (DIR-868L ARM, WNAP320 MIPS); ikinci bağımsız denetim ve analyze/debug/run/boot/Docker modlarında doğrulama yok (modların genel koşuları için "Modlar" satırına bakın) |
| 6.2 | DOĞRULANMADI | "Komut satırı izi" kapsamında uygulandı (guest içi `strace` yapılmadı); iki gerçek analyze logunda ölçüldü, gerçek emülasyon yeniden koşulmadı |
| 6.3 | DOĞRULANMADI | Asgari `firmae.hwreport` uygulandı (birim testli); gerçek bir firmware setinde çalıştırılmadı |
| 6.4 | DOĞRULANMADI (kısmen ölçüldü) | `libhwmock` + `scripts/hwinit.sh` + `FIRMAE_HWMOCK=1` opt-in uygulandı (2026-12-02/03); yalnızca **watchdog** türü gerçek firmware'de (WNAP320) ölçüldü; gpio/i2c/spi işleyicileri doğrulanmadı |
| 6.5 | YOK | Açık (kernel kanca kayıt hataları) |
| 7 | KISMEN | Karar gerektirmeyen kısım uygulandı (kod + birim test; `install.sh`/`core/Dockerfile` çalıştırılmadı); hash'ler `UNKNOWN`, geri kalanı kullanıcı kararı bekliyor |
| Modlar | KISMEN | analyze (`-a`), debug ve run modları WSL üzerinde WNAP320 ile koşuldu ([24 Aralık 2026](TEST_REPORT.md)). Docker'da aynı gün `-ec`, `-ea`, `-er` ve `-ed` koşuldu. Docker'daki analyze gerçek nmap ve Chrome kullandı. RouterSploit denenmedi, DIR-868L analizi tamamlanmadı. boot ve DHCP modları **hiç gerçek koşulmadı** |
| `mount.sh`/`umount.sh` | — | Depoda hiçbir yerden çağrılmıyor (yalnızca kullanım metni/yorum) |

## Faz özeti

| Faz | Durum | Yapılmayanlar / not |
|---|---|---|
| 0 Ölçüm | **kısmen** | 0.4 yanıtsız; `install.sh` koşulmadı |
| 1 Test iskeleti | **kısmen** | Kapsam: ağ çıkarımı, QEMU komutları, yaşam döngüsü, boru hattı, kilitler, ikinci tur ve Faz 6.1 testleri (**1076 test**; ilk tamamlanışta 181). `tests/integration/` (root gerektiren) **yok** |
| 2 Güvenlik/işlevsel | ✅ 2.1–2.4, 2.6–2.12; **2.5, 2.3 kısmen/doğrulanmadı** | 2.10 tamam (5.1'in dinamik portlarıyla birlikte) |
| 3 Süreç/kaynak | **kısmen** | `firmae.config`, `scripts/procgroup.py`, `qemu_pids`, firmware ve IID kilitleri, `firmae/limits.py`, `slots.py`, `lockprune.py` uygulandı. Ayrı `proc/resources` paketi yok. |
| 4 Python orkestrasyonu | **kısmen** | ✅ 4.1, 4.2 (gerçek QEMU ile TAP modunda ölçüldü, 2026-11-17), 4.3 (asgari: `firmae/image.py`, aynı dış araçlar), 4.4 (asgari: `emulation.conf` + statik `emulate.sh`, Bash üretimi yok), 4.5 (`firmae/check.py`) — üçü de 2026-11-17'de gerçek emülasyonla ölçüldü; 4.6'nın orkestrasyon kısmı ve 4.7'nin kilit/zaman aşımı kısmı. ❌ tam Python başlatıcı ve yerel loop/mount/`tarfile` (4.3/4.4 seçenek B), ❌ `stages/`/`arch.py`/`modes.py`, ❌ metrikler (`systemd-run` sınırları sonradan eklendi) |
| 5 Ağ izolasyonu | **kısmen** | 5.1 (DHCP `hostfwd` dinamik loopback portları; analiz araçları hâlâ eski varsayımda), 5.2, 5.3 (symlink yok), 5.4 (iptables). **DHCP modu gerçek testsiz**, L2 (ARP) kapsam dışı; TAP adları ve güvenlik duvarı etiketi artık kurulum yolu ile IID'den türetilir |
| İkinci sağlamlaştırma turu (2026-11-16, plan dışı) | ✅ | İki tur + bağımsız denetim: `SECURITY.md` S19-S25 (seri logdan komut enjeksiyonu P0 dahil), kilitler, zaman aşımları, sınırlar, `tar2db`/`util`/`extractor`/`docker-helper` hata yönetimi. Commit edilmiş ve push edilmiştir. Ayrıntı: `CHANGELOG.md`, `TEST_REPORT.md` |
| **6 Peripheral (Problem 1)** | **kısmen** | 6.1 + seri log kanıtı **uygulandı ve iki firmware ile gerçek koşuda doğrulandı (2026-11-17)** (profil bilgi amaçlıdır, emülasyon sonucunu etkilemez); 6.2 (komut satırı izi) ve 6.3 (asgari `firmae.hwreport`) **uygulandı, birim testli** (gerçek firmware setinde rapor çalıştırılmadı); 6.4 (`libhwmock`) **opt-in uygulandı** (2026-12-02/03, `FIRMAE_HWMOCK=1`, varsayılan kapalı; watchdog gerçek firmware'de ölçüldü, gpio/i2c/spi doğrulanmadı); 6.5 (kernel kanca kayıt hataları) açık |
| **7 Bağımlılık/kurulum** | **kısmen (grup 3 + grup 4, 2026-11-18)** | Yapıldı: hash'ler dolu + `strict` varsayılan, requests/urllib3/psycopg2 yükseltmesi (Python ≥ 3.10), Docker tabanı `ubuntu:24.04`, `--privileged`'sız Docker (S7 kısmen), `FIRMAE_DB_PORT`, çıkarım/Chrome kullanıcısı (S9/S11; önce opt-in, sonra varsayılan). `install.sh` indirmeleri 4 Aralık'ta imzalı APT depolarına ve özet denetimine taşındı, chromedriver 2.38 kaldırıldı. Kalan 73 zafiyet kaydının paketleri 4 Aralık'ta güncellendi (SECURITY.md S16). **Yapılmayanlar:** `install.sh` gerçek koşusu; Docker'da paralel konteyner; AppArmor'lu yerel host |

Üç ana problem: **Problem 1 (peripheral)** ölçüm tarafı (donanım profili, iki firmware ile gerçek koşuda doğrulandı) ve opt-in `libhwmock` (yalnızca watchdog gerçek firmware'de doğrulandı); **Problem 2 (monolitik Bash)** kısmen
(orkestrasyon taşındı, aşama script'leri taşınmadı); **Problem 3 (kaynak/zombi)** büyük ölçüde çözüldü
(IID ve firmware kilitleri, isteğe bağlı cgroup ve eşzamanlılık sınırları eklendi). Metrikler eksik.

## Takip gerekir: DHCP/user-net modunda hâlâ `127.0.0.1` + sabit port varsayan yerler

DHCP modunda `check_emulation.sh` `scratch/<IID>/ip` dosyasına `127.0.0.1` yazar (host'un kendisi; guest'e yalnızca
`scratch/<IID>/hostfwd` içindeki loopback portlarıyla erişilir). Denetim sonrası durum (çalışma ağacı, kodda doğrulandı):

- **Kapatıldı:** `scripts/run_mode.sh`: `isDhcp` dosyası `true` ise analyze araç çalıştırmadan reddedilir (çıkış 60,
  `ExitCode.ANALYSIS`; `firmae/pipeline.py` bu kodu `ExitCode`'a çevirir), debug reddedilir (çıkış 50), run modu yalnız eşlenen porta bakar (`scripts/hostfwd_check.sh`); TAP dalları değişmedi.
  Yalnız birim testli (`tests/unit/test_run_mode_dhcp.py`), gerçek DHCP koşusu yok.
- **AÇIK:** `analyses/initializer.py`
  (`http://<ip>`, portsuz), `analyses/nmap.sh` + `analyses/analyses_all.sh` (`sudo nmap <hedef>`; hedef `127.0.0.1`
  ise host taranır), `analyses/fuzzer/fuzzer.py` (nmap raporunu okur) ve `util/collect_result.py` DHCP desteği olmadan
  kalıyor; `run_mode.sh` artık bunlara DHCP'de ulaşmıyor ("ret ile kapatıldı"), ama doğrudan çağrılırlarsa hâlâ
  `127.0.0.1`'i = host'u hedefler.
- **AÇIK:** `firmae/pipeline.py` ~565: `"Network reachable on %s!"` mesajı DHCP'de `127.0.0.1` yazar; bu adres guest değil
  host'tur, mesaj yanıltıcıdır.
- DHCP'de `ping` = web kararı (ICMP iletilmez) korundu.

DHCP modunda erişim: `http://127.0.0.1:<host portu>` (`scratch/<IID>/hostfwd`). Bunun dışındaki kullanım doğrulanmadı.

## Çalışma kuralları

- Her adım **tek mantıksal değişiklik**, ayrı bir commit; `refactor/hardening` dalında.
  Geri alma = o commit'in `git revert`'ü. Commit/push ancak sizin onayınızla.
- Her adımdan sonra ilgili testler çalıştırılır; başarısız test atlanmaz/devre dışı bırakılmaz.
- Her fazın sonunda size rapor: değişen dosyalar, giderilen sorunlar, mimari değişiklikler,
  güvenlik iyileştirmeleri, çalıştırılan testler ve sonuçları, kalan riskler. Sonraki faza
  onayınızla geçilir.
- Davranış değişikliği yaratan her adım aşağıdaki tablolarda **DD** ile işaretlidir ve
  uygulanmadan önce tekrar açıklanır.

## Faz 0 — Test ortamı ve temel çizgi (kod değişikliği yok)

WSL2 Ubuntu 24.04'te şu an eksik olanlar (sudo parolası gerektiği için sizin kurmanız gerekiyor):

```bash
sudo apt install -y python3-venv python3-pip qemu-system-arm qemu-system-mips qemu-utils postgresql busybox-static bash-static kpartx uml-utilities vlan bc
```

| Adım | İçerik |
|---|---|
| 0.1 | `install.sh` + `download.sh` ile kurulum (proje ayrı bir Linux dizinine, ör. `~/FirmAE`, kopyalanır — `/mnt/c` üzerinde loop/chroot performansı ve izinler sorunlu) |
| 0.2 | **Değişiklik öncesi ölçüm:** README'deki örnek firmware (DIR-868L) + 1 ARM firmware ile `-c` modu; her senaryo sonrası `losetup -a`, `ip -o link`, `findmnt`, QEMU süreç sayısı, `/tmp` ve `scratch/` boyutu kaydedilir |
| 0.3 | Ctrl-C ile yarıda kesme, eşzamanlı 2 çalıştırma ve bozuk firmware senaryolarının bugünkü sonuçları kaydedilir (sızan kaynak sayıları = iyileştirmenin ölçütü) |
| 0.4 | Açık soru: ARM `virt`'te ttyS1/`/tmp/qemu.IID.S1` çalışıyor mu? |

## Faz 1 — Güvenlik ağı (davranış değişikliği yok)

| Adım | Dosyalar | İçerik |
|---|---|---|
| 1.1 | `tests/conftest.py`, `tests/fixtures/` | pytest iskeleti; root/QEMU yoksa testler gerekçeli SKIP |
| 1.2 | `tests/unit/test_network_parse.py` | `makeNetwork.py` saf parse fonksiyonları için karakterizasyon testleri (bugünkü çıktıyı kilitler) |
| 1.3 | `tests/unit/test_qemu_argv.py` | Bugünkü 4 QEMU komutunun beklenen argümanları (Faz 4 için referans) |
| 1.4 | — | `shellcheck` raporu (yalnızca rapor, düzeltme yok) |

Karar gerekiyor: `pytest==6.2.4` Python 3.12 ile uyumlu değil (beklenen; Faz 0'da
doğrulanacak). Seçenek: test bağımlılıklarını ayrı `requirements-dev.txt`'de güncel pytest ile
tutmak (çalışma zamanı bağımlılıklarına dokunmaz).

## Faz 2 — P0/P1 güvenlik ve işlevsel düzeltmeler (küçük, izole)

| Adım | Dosyalar | Bulgu | DD |
|---|---|---|---|
| 2.1 | `analyses/fuzzer/fuzzer.py` | S1 — `command()` yerine argüman listesi, Python ile dosya tarama | — |
| 2.2 | `scripts/getArch.py` | S3 — diske çıkarmadan tarama, `mkdtemp` | — |
| 2.3 | `scripts/makeImage.sh`, `scripts/makeNetwork.py` | S5 — symlink'in mount dışına çıkmasını engelle; dışarı işaret ediyorsa hata + log | DD: böyle bir firmware artık "image fail" ile durur |
| 2.4 | `run.sh`, `scripts/makeImage.sh` | S2 — izinler `a+rwx` → `0750`/`0660` | DD: root olmayan kullanıcı `scratch/` içeriğini okuyamaz/yazamaz |
| 2.5 | `install.sh` | S4 — `trust` → `scram-sha-256`, kapsam daraltma | DD: mevcut kurulumlar için elle `pg_hba.conf` güncellemesi gerekir (belgelenir) |
| 2.6 | `docker-helper.py` | S6 — argüman listeleri | — |
| 2.7 | `analyses/nmap.sh` | Çalışmayan IP tespiti (`GUESTIP=`) ve eksik `/`; XML çıktısını fuzzer'ın okuduğu `nmap_log.txt`'ye yaz | DD: nmap ve fuzzer port keşfi ilk kez gerçekten çalışır (analiz süresi uzar) |
| 2.8 | `scripts/delete.sh`, `util/cleanup.sh` | `0 .. 4` döngüsü, tırnaklı glob, IID alt-dizgi eşleşmesi; `cleanup.sh` yalnızca FirmAE konteyner/loop'larını hedefler | DD: `cleanup.sh` artık FirmAE dışı konteynerleri silmez |
| 2.9 | `run.sh`, `check_emulation.sh`, `makeNetwork.py` | `2>&1 > file` → `> file 2>&1` | DD: hata mesajları terminal yerine log dosyalarına gider |
| 2.10 | `scripts/makeNetwork.py` | `findPorts()` kernel'in gerçek `proto:SOCK_X, port:N` biçimini de tanısın (eski biçim korunur) — Faz 1'de ölçüldü | DD: DHCP modunda firmware'in açtığı diğer portlar da hostfwd edilir (Faz 5'te `127.0.0.1`'e bağlanana kadar bu portlar da tüm arayüzlerde dinler — 2.10, 5.1'den sonra uygulanabilir) |
| 2.11 | `scripts/makeNetwork.py` | Regex'ler raw string (`rb"…"`); Python 3.12 `SyntaxWarning`'leri biter | — |
| 2.12 | `.gitattributes` (yeni) | `*.sh`, `firmae.config`, `scripts/*` için `eol=lf` — Windows checkout'larında script'ler çalışır kalır | — |

## Faz 3 — Süreç ve kaynak yaşam döngüsü (Problem 3)

| Adım | Dosyalar | İçerik | DD |
|---|---|---|---|
| 3.1 | `firmae/proc.py`, `firmae/resources.py`, `firmae/signals.py` + testler | Yeni kod; henüz hiçbir yerden çağrılmaz. `fake_qemu.py` ile timeout/SIGTERM-yok-sayma/çökme/zombie testleri | — |
| 3.2 | üretilen `scratch/IID/run.sh` şablonu (`makeNetwork.py`) | Ara çözüm: QEMU `-pidfile`; `trap cleanup EXIT INT TERM` ile STOP_NET + umount + losetup -d; TAP oluşturma idempotent | — |
| 3.3 | `check_emulation.sh`, `run.sh` | `ps \| grep \| kill` → pidfile ile hedefli SIGTERM→SIGKILL; arka plan süreçleri `wait` | DD: paralel çalışan diğer QEMU'lar artık öldürülmez |
| 3.4 | `firmae.config` (`add_partition`) | `losetup --find --show --partscan`, sınırlı bekleme (30 sn) + hata | — |
| 3.5 | `run.sh`, `makeNetwork.py` | `timeout` çağrılarına `-k 15` (SIGKILL'e yükseltme) | — |

## Faz 4 — Modüler Python orkestrasyonu (Problem 2)

Her adımda eski Bash dosyası ince bir sarmalayıcı olarak kalır; aynı girdiyle eski ve yeni yol
karşılaştırılır (Faz 0 temel çizgisi + Faz 1 karakterizasyon testleri).

| Adım | İçerik |
|---|---|
| 4.1 | `firmae/config.py`, `errors.py`, `log.py`, `state.py` |
| 4.2 | `firmae/qemu.py` → `run.<arch>.sh` üçü de `python3 -I <kurulum>/firmae/qemu.py initial <arch> <IID> <QEMU_INIT>` çağırır |
| 4.3 | `firmae/storage.py` + `stages/image.py` → `makeImage.sh` host tarafı (chroot script'leri aynen) |
| 4.4 | `stages/infer_network.py` → `makeNetwork.py` (parse fonksiyonları taşınır, Bash şablonu kalkar; `scratch/IID/run.sh` tek satırlık çağrıya döner) |
| 4.5 | `stages/check.py` → `check_emulation.sh` |
| 4.6 | `stages/extract.py`, `arch.py`, `modes.py`, `__main__.py`; `run.sh` → sarmalayıcı. **DD:** anlamlı exit code'lar (bkz. `ARCHITECTURE.md` §7); toplu modda bir firmware'in hatası diğerlerini durdurmaz |
| 4.7 | `firmae/metrics.py`, eşzamanlılık kilitleri, opsiyonel `systemd-run` sınırları |

## Faz 5 — Ağ izolasyonu

| Adım | İçerik | DD |
|---|---|---|
| 5.1 | `-netdev user,restrict=on`; `hostfwd` → `127.0.0.1:<boş port>`; DHCP kontrolü o portu hedefler (yanlış pozitif düzeltmesi) | DD: firmware dış ağa çıkamaz; web UI yalnızca localhost'tan erişilir |
| 5.2 | Yer tutucu socket NIC'leri `127.0.0.1` + boş port | — |
| 5.3 | Monitor/serial soketleri `scratch/IID/run/`; `debug.py` yeni yolu okur; `/tmp` symlink'i bir sürüm boyunca | — |
| 5.4 | Analiz başına `ip netns` (tasarım + prototip; ayrı onay) | DD |

## Faz 6 — Peripheral (Problem 1)

| Adım | İçerik |
|---|---|
| 6.1 | `firmae/hwprofile.py` statik tarama + sınıflandırma + `hw_profile.json`; birim testleri sentetik rootfs ile. **Uygulandı ve iki firmware ile gerçek koşuda doğrulandı (2026-11-17)** (uygulama 2026-11-16; ölçümler: TEST_REPORT.md "Faz 6.1"): `firmae/pipeline.py` `hwprofile` adımını mimari tespitinden sonra, `hwprofile-dynamic` adımını `makeNetwork`'ten sonra çağırır; bilgi amaçlıdır, emülasyon sonucunu/çıkış kodunu etkilemez (`FIRMAE_HWPROFILE=0` ile kapanır). Boru hattı tarafı sahte CLI ile ve ayrıca gerçek `firmae.hwprofile` ile (sentetik tarball + kayıtlı seri log, `test_hwprofile_integration.py`) birim testli; gerçek QEMU koşusunda DIR-868L (ARM) ve WNAP320 (MIPS) ile denendi (iki tur, ağ-hatası yolu, Ctrl-C; sonuçlar ve `run.sh` profil adımından etkilenmedi). Bağımsız denetim (2026-11-17) bulguları (profilleyici bellek/özyineleme, yanlış pozitifler, zaman aşımı tutarsızlığı, bayat profil) düzeltildi — düzeltme sonrası ikinci bir bağımsız denetim yapılmadı (**açık**); ağ çıkarımı başarısızken de dinamik adım çalışır, eski profil statik adımdan önce silinir (SECURITY.md S26). **Açık maddeler:** sayaçların log başına ayrı raporlanması (şimdi ilk+son logun toplamı); ikinci bağımsız denetim; Python 3.10/3.11 çalışma zamanı (3.8 artık desteklenmiyor), analyze/debug/run/boot ve Docker modlarında doğrulama |
| 6.1b | **Seri log kanıtı** (`qemu.initial/final.serial.log` → `--update`): **uygulandı ve gerçek koşuda doğrulandı (2026-11-17)** |
| 6.2 | **Uygulandı, kullanıcı onaylı kapsam "komut satırı izi" (2026-11-17).** Ölçüm: analyze modu (`firmadyne.syscall=32`) `open`/`openat`/`ioctl` **kaydetmiyor**, yalnızca `execve` (`[ANALYZE] [PID: n (comm)]: argv`) ve `sys_reboot` kaydediyor. `firmae/hwserial.py` bu satırları `dynamic.exec` altına ayrıştırır (`commands`, `device_args`, `hw_tools`, `truncated`); `firmae/hwprofile.py` bunları kanıt olarak kullanır: yalnızca exec kanıtı → `referenced`; i2c/spi için yalnızca exec kanıtı → `unsupported`; asla `covered` yapmaz; `failing` ve statik sonuçları değiştirmez. Boru hattı değişmedi; elle ekleme: `python3 -m firmae.hwprofile --update --out scratch/<IID>/hw_profile.json --serial-log scratch/<IID>/qemu.initial.serial.log --serial-log scratch/<IID>/qemu.final.serial.log`. Komut satırı ≠ başarılı donanım erişimi. **Yapılmadı:** guest içi `strace` (seçenek B; `/firmadyne/strace` hâlâ çağrılmıyor). İki gerçek analyze logunda ölçüldü (TEST_REPORT.md "Faz 6.2 / 6.3 / 7"); gerçek emülasyon yeniden koşulmadı |
| 6.3 | **Asgari sürüm uygulandı:** `python3 -m firmae.hwreport [--scratch DIR] [--format md\|csv\|json] [--out FILE] [--force]` (`scratch/<IID>/` altını salt okunur tarar; bkz. `ARCHITECTURE.md` 9.2.1c, SECURITY.md S32). Birim testli; **gerçek bir firmware setinde (Faz 0 seti dahil) çalıştırılmadı**, dolayısıyla "hangi cihazlar `UNSUPPORTED`, emülasyon sonucu ile ilişkisi" sorusu gerçek veriyle yanıtlanmadı |
| 6.4 | **Uygulandı, opt-in (2026-12-02/03; `FIRMAE_HWMOCK=1`, varsayılan kapalı).** Kullanıcı kararları: kapsam önce watchdog; GPIO/I2C/SPI işleyicileri dahil ama gerçek firmware'de doğrulanmadı (I2C/SPI kullanan firmware yok); çapraz derleyiciler WSL'e kuruldu (apt: `gcc-arm-linux-gnueabi` 13.3, `gcc-mips-linux-gnu` / `gcc-mipsel-linux-gnu` 12.4); yalnızca `libhwmock` `exec`'ler boyunca taşınır. Parçalar: `sources/libhwmock/` (serbest, `-nostdlib`, satır içi syscall; fallback-only; çağıran belleği boru üzerinden), `scripts/hwinit.sh` (init sarmalayıcısı), `firmae/image.py` (kurulum + `FIRMAE_HWMOCK_CONF` doğrulayıcısı), `scripts/makeNetwork.py` (`init=/firmadyne/hwinit.sh`, `hwinit.target`, `scratch/<IID>/hwmock_enabled`), `firmae/hwserial.py`/`hwprofile.py`/`hwreport.py` (`mocked`), `docker-helper.py`, `install.sh`, `firmae.config`. Yükleme yolu spike ile bulundu (kernel `LD_PRELOAD`'ı ayarlar; `preInit.sh` export, `/etc/ld.so.preload` ve `init=` ekleme işe yaramadı; yalnızca `init=` değiştirme çalıştı; MIPS komut satırı 255'te kesilir). Ölçüm (2026-12-03): tam takım 2315 geçti; B (WNAP320) kapalı/açık çıkış 0, web true, açıkken watchdog `mocked`; A (DIR-868L) kullanıcı tablosu `/dev/gpio null` ile çıkış 0, web true, gpio `failing` kaldı (kernel sysfs hatası, 6.5); Ctrl-C temiz. Bağımsız denetim (sıfır bağlam): 1 yüksek (MIPS eski kernel sistem çağrısı yeniden başlatma), 2 orta, 6 düşük; hepsi düzeltildi ve yeniden test edildi. **Sınıflandırma değişikliği (özellik kapalıyken de):** `Error in opening the device` artık `device_open_failed` (sınıfsız); B kapalıyken watchdog `failing` yerine `referenced` (bilinen sinyal kaybı). **Doğrulanmadı:** I2C/SPI/gpio gerçek firmware'de; Docker modu; mipsel guest; yükleyicisi eksik dinamik ELF (sarmalayıcı denetimi); iş parçacığı güvenliği; başarı oranına etkisi daha geniş sette; MIPS yeniden başlatma düzeltmesi yalnızca sökme testiyle. Bkz. `ARCHITECTURE.md` 9.2.4, `TEST_REPORT.md` "Faz 6.4", `SECURITY.md` S33 |
| 6.5 | **Yeni, açık:** her iki mimaride (ARM: `watchdog`, `wdt`; MIPS: `gpio`, `watchdog`, `wdt`) firmadyne kernel kancalarının `Cannot register character device` hatasının incelenmesi — kernel stub'larının gerçekte çalışıp çalışmadığı belirsiz |

## Faz 7 — Bağımlılıklar ve kurulum

Grup 3 (2026-11-17): karar gerektirmeyen kısım uygulandı (kod + birim test; o tarihte `install.sh` ve `core/Dockerfile` çalıştırılmamıştı). Grup 4 (2026-11-18) satırları 7.7–7.13'te; `core/Dockerfile` artık derlendi (7.8), `install.sh` hâlâ gerçek koşulmadı:

| Adım | Durum |
|---|---|
| 7.1 `delete.sh` psql parolası (`PGPASSWORD`), scraper `pipelines.py` parolası | TAMAM (S13) |
| 7.2 `install.sh`: kendi dizinine `cd`, binwalk alt kabukta ve yalnızca bu çalıştırmada indirildiyse temizlenir, PostgreSQL yeniden başlatması yapılandırma düzenlemelerinden sonra (+ `systemctl start docker`), `groupadd` korumalı, `tee --append` idempotent, PEP 668 algılayıp açıklamayla `exit 1` | TAMAM (kod, statik test; gerçek kurulum koşulmadı). `set -e`/`set -u` bilerek eklenmedi |
| 7.3 Chrome yalıtımı | Root ve sandbox kapatma reddedilir. Tarayıcı ayrı hizmet hesabında çalışır. |
| 7.4 `requirements.txt`: `pytest` çıkarıldı, kullanım yerine göre başlıklar; başka paket değişmedi | TAMAM |
| 7.5 `core/Dockerfile`: `apt-key` → `signed-by` keyring + `gnupg`, `chmod 755 /usr/bin/sudo` | TAMAM (kod; docker build çalıştırılmadı) |
| 7.6 `download.sh` doğrulama mekanizması + `binaries.sha256` (`FIRMAE_VERIFY_DOWNLOADS=warn\|strict`) | TAMAM (mekanizma) |
| 7.7 **(grup 4)** `binaries.sha256`'e 27 SHA-256 yazıldı (iki bağımsız indirme eşleşti; pr0v3rbs release dosyalarını sabitler, özgünlüğü kanıtlamaz); `download.sh` varsayılanı `strict` (`FIRMAE_VERIFY_DOWNLOADS=warn` ile gevşetilir) | TAMAM, **ölçüldü** (strict koşu çıkış 0; uyuşmazlık = dosya silinir + çıkış 1). `install.sh` indirmeleri hâlâ doğrulanmıyor |
| 7.8 **(grup 4)** `requirements.txt`: requests 2.33.0, urllib3 2.8.0, psycopg2 2.9.9; **Python ≥ 3.10 gerekir** (kullanıcı kararı; 3.8 desteği düştü) | TAMAM (pip-audit 2026-11-17: bu paketler için 0 kayıt). Kalan 73 kayıt import edilmeyen paketlerde, dokunulmadı |
| 7.9 **(grup 4)** `core/Dockerfile` → `ubuntu:24.04` (PEP 668 için imajda `PIP_BREAK_SYSTEM_PACKAGES=1`, sabit sürümlü kurulumlar, apt `binwalk` 2.3.4+dfsg1, sabit commit'ten `sasquatch` (`-Werror` kaldırıldı, `-fcommon`; squashfs4.3 tarball SHA-256 kontrollü), `python-lzo` 1.15 / `cstruct` 6.2 / `ubi_reader` 0.8.16 / `jefferson` 0.4.8, `fdisk`, derleme sırasında import/duman testleri) | TAMAM, **derlendi** (`fcore:24.04`, 5,12 GB); sasquatch + GCC 13 sorunu çözüldü (yalnızca imajda; host `install.sh` yolu değişmedi) |
| 7.10 **(grup 4)** Docker: `--privileged`/`-v /dev:/dev` yerine daraltılmış bayraklar (S7), `FIRMAE_DOCKER_PRIVILEGED=1` ve `FIRMAE_DOCKER_APPARMOR=unconfined` anahtarları, `b 259:*` kuralı denetimde NVMe'yi açtığı için kaldırıldı ve loop `sfdisk` dökümüyle `--offset/--sizelimit` ile bağlanır; başarısız boru hattı `docker exec pgrep` ile algılanır (2400 sn beklemek yok); `stop_core` loop'ları `docker stop` öncesi bırakır | TAMAM, **ölçüldü** (A ve B, `-ec`, ayrıcalıklı ve daraltılmış; Ctrl-C sızıntısız). Doğrulanmadı: `-ea`/`-ed`/`-er`, paralel konteynerler, AppArmor'lu yerel Ubuntu. **Sonradan değişti:** `FIRMAE_DOCKER_PRIVILEGED=1` reddedilir, ana konteyner yalnızca seçilen loop aygıtına erişir, `SYS_PTRACE` eklendi (SECURITY.md S7). Güncel bayraklar 24 Aralık 2026'da gerçek Docker'da `-ec`, `-ea`, `-er` ve `-ed` ile kullanıldı. `stop_core` SIGTERM'i artık işlem hattının süreç grubuna gönderir |
| 7.11 **(grup 4)** `FIRMAE_DB_PORT` (varsayılan: libpq varsayılanı/`PGPORT`) tüm DB istemcilerinde | TAMAM (birim testli; Docker koşusunda kullanıldı). **Sonradan eklendi:** konteynerin veritabanı adresi `FIRMAE_DOCKER_DB_HOST` ile ayarlanır ([24-25 Aralık 2026](TEST_REPORT.md#24-25-aralık-2026--docker-desktop-ve-wsl-postgresql)) |
| 7.12 **(grup 4)** S9/S11 opt-in: `FIRMAE_EXTRACT_USER`/`FIRMAE_EXTRACT_TMP`, `FIRMAE_BROWSER_USER`/`FIRMAE_BROWSER_TMP`, `FIRMAE_CREATE_USERS=1` (`install.sh`) | TAMAM (kod + birim test). O tarihte varsayılan kapalıydı (ayrıcalıksız çıkarım aygıt düğümü/setgid/symlink mtime kaybeder). **Sonradan değişti:** root akışı varsayılan olarak `firmae-extract` ve `firmae-browser` hesaplarını kullanır; `install.sh` hesapları her zaman oluşturur, `FIRMAE_CREATE_USERS` kaldırıldı. Ölçüldü: host modu A/B çıkarım kullanıcısıyla. Doğrulanmadı: Chrome'un kendisi (kurulu değildi; 24 Aralık 2026'da Docker'da `firmae-browser` hesabıyla çalıştı) |
| 7.13 **(grup 4)** Bağımsız denetim (1 yüksek, 2 orta, düşükler) düzeltildi ve yeniden ölçüldü; son host modu regresyonu 1948 test | TAMAM |

Karar/onay bekleyenler (Faz 6.5 de ayrıca onay bekler). Grup 4'ten sonra **kalanlar:**
- **Tamamlandı (4 Aralık 2026):** `install.sh`'in üç indirmesi (binwalk arşivi, Chrome `.deb`, chromedriver) kaldırıldı; Binwalk ve Chrome imzalı APT depolarından kurulur (7.7 yalnızca `download.sh`'i kapsıyordu).
- **Tamamlandı (4 Aralık 2026):** Kalan 73 zafiyet kaydının paketleri (scrapy, cryptography, werkzeug, paramiko, flask, future, pycryptodome) güncellendi; `pip-audit` o tarihte bilinen açık bildirmedi.
- **Tamamlandı:** S9/S11 varsayılan oldu. Bunun bedeli aygıt düğümü/setgid/symlink mtime kaybı (ve B'nin `hw_profile` uart sonucundaki değişim).
- S7 kalan riskleri (bağlama için `SYS_ADMIN`, `kill -9` sonrası loop kalıntısı, 172.17.0.1 üzerinden host servisleri); Docker'da tamamlanmış DIR-868L analizi ve paralel konteyner doğrulaması; AppArmor'lu yerel Ubuntu host.
- Çalışma anında indirilen, sürümü sabitlenmemiş chromedriver ([bilinen sınırlar](README.md#bilinen-sınırlar)).
- `FIRMAE_DOCKER_DB_HOST` ayarının yerel Linux Docker Engine'de ve `-ed`/`.list` koşularında doğrulanması. (`-ea`, 25 Aralık 2026'da Docker Desktop'ta WNAP320 ile [doğrulandı](TEST_REPORT.md#son-kodun-sonuçları).)
- PEP 668 (host `install.sh`): venv mi `--break-system-packages` mı kararı hâlâ açık (Docker imajında `PIP_BREAK_SYSTEM_PACKAGES=1` kullanıldı, tek kullanımlık imaj olduğu için).

**Denetimde bulundu, giderilmedi (24-25 Aralık 2026).** Kritik ve yüksek öncelikli bulgular giderildi (SECURITY.md S34-S38). Aşağıdaki orta ve düşük öncelikli bulgular doğrulandı ama açıktır. Yanıt vermeyen konuk ve `gpg-agent` maddeleri denetimde değil, son testler sırasında bulundu.

- Ağ ve emülasyon:
  - Boot modunun gdb bağlantı noktası parolasızdır ve tüm arayüzlerde dinler.
  - `check_network`, analiz dışındaki modlarda başka bir cihazın veya bir proxy'nin yanıtını kabul edebilir.
  - Yalnızca eski TLS veya kendinden imzalı sertifika kullanan HTTPS cihazları algılanmaz.
- Docker:
  - `docker-helper.py`, emülasyon başarısız olduğunda veya işlem hattı öldüğünde de 0 ile çıkar. Panel bu koşuyu başarılı gösterir.
  - Aynı dosya adıyla başlatılan iki Docker koşusu birbirini durdurur.
  - Parantez veya boşluk içeren firmware adları geçersiz bir konteyner adı üretir.
  - `-c` ve `-s` yalnızca FirmAE konteynerlerinde değil, çalışan tüm konteynerlerde komut çalıştırır.
- İşlem hattı ve veritabanı:
  - Çıkarım çalışanının bellek sınırı yoktur.
  - Yeniden kullanılan bir veritabanı kimliği başka bir imajın sonucunu döndürebilir.
  - Bir aşama durdurulurken gelen ikinci Ctrl-C düzgün ele alınmaz.
  - Tek bir istisna dizin koşusunun tamamını durdurabilir.
  - Seri log ayrıştırmasında karesel bir yol vardır (SECURITY.md S23).
- NVRAM (`libnvram`):
  - İkinci bir süreçteki `nvram_init` yeni bir tmpfs bağlar. Önceki değerler gizlenir ve eski bağlama kalır.
  - İlk kullanımda bir yarış koşulu ve kilitlenme olasılığı vardır.
  - `/` içeren anahtarlar için boş dize yerine `NULL` döner (bu çatal).
  - Yerelde derlenmiş `binaries/local` içindeki armel ve mipseb kitaplıkları kaynaktan eskidir.
- Analiz ve yardımcı betikler:
  - Analiz yalnızca QEMU'nun kapandığını fark eder, konuğun yanıt vermeyi bıraktığını fark etmez. Fuzzer konuğun ağ ayarını bozabilir ([DIR-868L'de görüldü](TEST_REPORT.md#son-kodun-sonuçları)). Fuzzer bundan sonra da istek gönderir ve her istek yaklaşık 3 saniye sonra başarısız olur. İsteklerin çoğu cihaza ulaşmasa da adımlar büyük olasılıkla 0 olarak kaydedilir. Bu bir tahmindir, sonuna kadar gözlenmedi.
  - Fuzzer, komut enjeksiyonu bulgularını `bof` altında bildirir, sunucu yokken `ok` yazar. HNAP girişinden sonraki istekler boş bir anahtarla imzalanır, çünkü girişte hesaplanan anahtar saklanmaz (`analyses/fuzzer/login.py`).
  - `nmap.sh` eski bir raporu yeni sonuç gibi iletebilir.
  - `util/collect_result.py`, `scratch/.locks` dizininde hata verir.
  - `util/compare.py` bir sembolik bağ üzerinden yazabilir.
- Panel:
  - Panelde kimlik doğrulama yoktur. Aynı makinedeki diğer yerel kullanıcılar da erişebilir.
  - Geçersiz Unicode içeren bir ad, firmware listesinin yüklenmesini engeller.
- Testler:
  - `tests/unit/test_install_scripts.py::test_chrome_rejects_other_signing_keys_before_install` geride bir `gpg-agent` süreci bırakır. Düşük önceliklidir ve yalnızca testi etkiler.

**Karara bağlananlar (grup 4):** hash'ler dolduruldu ve varsayılan `strict`; Python ≥ 3.10; Docker tabanı `ubuntu:24.04`; `--privileged` yerine daraltılmış mod (önce varsayılan, sonra tek seçenek).

## Kapsam dışı (bilinçli)

- Kernel'in (`FirmAE_kernel-v*`) ve QEMU'nun değiştirilmesi/yeniden derlenmesi.
- `sources/scraper/` (analiz hattının parçası değil).
- routersploit submodule'ü (yalnızca çağrılış biçimi).
