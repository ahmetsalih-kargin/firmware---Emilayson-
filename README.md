# FirmAE · IoT firmware emülasyonu

FirmAE, yönlendirici ve IP kamera yazılımlarını fiziksel cihaza gerek kalmadan QEMU üzerinde çalıştırır. Bu çatalda bir firmware dosyası yükleyebilir, hangi aşamada açıldığını görebilir ve seri konsol kayıtlarından eksik çevre birimlerini inceleyebilirsin. Web arayüzü Türkçe ve İngilizce kullanılabilir.

**Çatalın bakımını yapan:** Ahmet Salih Karğın

**Temel proje:** [KAIST SysSec Lab tarafından geliştirilen FirmAE](https://github.com/pr0v3rbs/FirmAE) · [MIT lisansı](LICENSE.txt)

## Web arayüzünü aç

Python 3.10 veya üzeriyle bu dalı indir. Aşağıdaki komutlar seni bu çatalın güncel dalına getirir.

```sh
git clone --branch refactor/hardening https://github.com/ahmetsalih-kargin/firmware---Emilayson-.git FirmAE
cd FirmAE
```

| Ortam | Proje dizininde çalıştır |
| --- | --- |
| Linux veya WSL2 | `python3 -m gui` |
| Windows PowerShell | `.\gui.bat` |

Tarayıcıda [yerel arayüzü](http://127.0.0.1:5000) aç. Panel Python standart kütüphanesiyle çalışır. Önceki koşuların kayıtlarını incelemek için paneli açman yeterlidir. Yeni bir emülasyon başlatmak için aşağıdaki Linux veya WSL2 ortamını hazırla.

## İlk emülasyon

Bu çatal WSL2 üzerinde Ubuntu 24.04 ve Python 3.12 ile sınandı. Tam emülasyon Linux, QEMU, PostgreSQL ve disk imajı ile ağ aygıtlarını hazırlamak için yönetici yetkisi gerektirir.

1. Linux veya WSL2 içinde proje dizininde `./download.sh` çalıştır. Betik 27 çalışma zamanı dosyasını indirir ve SHA-256 özetlerini [sabitlenen değerlerle](binaries.sha256) karşılaştırır.
2. `./install.sh` ile bağımlılıkları ve `firmae-extract`, `firmae-qemu`, `firmae-browser` hizmet hesaplarını kur. Ubuntu 24.04 sistem Python’una paket kurulumunu kısıtlar. Bu amaç için ayırdığın ortamda sistem Python’una kurulumu kabul ediyorsan `PIP_BREAK_SYSTEM_PACKAGES=1 ./install.sh` kullan. Ardından `./init.sh` ile PostgreSQL’i başlat. Analiz modunu kullanacaksan projeyi `firmae-browser` hesabının erişebildiği bir dizine yerleştir ([ayrıntı](#güncelleme-sonrası-davranış)).
3. Firmware dosyanı panelden yükle veya `firmwares/` altına kopyala. Panelde **Check** ile açılışı denetle. Komut satırından aynı denetim için aşağıdaki örnekte marka ve dosya yolunu kendi imajına göre değiştir.

```sh
sudo ./run.sh -c dlink firmwares/dlink/router.bin
```

Docker kullanıyorsan hazırlanmış Linux ortamında `./docker-init.sh` ile `fcore:24.04` imajını oluştur. Panelde Docker çalıştırıcısını seç. Windows’ta ilgili WSL2 dağıtımı için Docker Desktop bütünleştirmesi açık olmalıdır. Panel, Docker yardımcısının `org.firmae.managed=true` etiketiyle oluşturduğu konteynerleri yönetir.

## Kaynak sınırlarını ayarla

Linux üzerinde aynı anda en fazla iki iş çalıştırmak ve her QEMU sürecine 2 GiB bellek, 1,5 çekirdek ve 256 görev ayırmak için şu örneği kullanabilirsin. Bu değerler üst sınırdır. Varsayılan olarak bu sınırlar kapalıdır.

```sh
sudo env FIRMAE_MAX_PARALLEL=2 FIRMAE_SLOT_TIMEOUT=300 \
  FIRMAE_QEMU_MEM_MAX=2G FIRMAE_QEMU_CPU_QUOTA=150 FIRMAE_QEMU_TASKS_MAX=256 \
  ./run.sh -c dlink firmwares/dlink/router.bin
```

- **Eşzamanlı işler** için aynı `scratch/` dizinini paylaşan tüm çağrılarda aynı `FIRMAE_MAX_PARALLEL` değerini kullan (1–1024). Boş veya `0` sınırı kaldırır. `FIRMAE_SLOT_TIMEOUT` saniye cinsindendir. Boş veya `0` süresiz bekler. Örnekte 300 saniyede yer açılmazsa iş `75` (BUSY) koduyla döner.
- **QEMU** için systemd ve cgroup v2 gerekir. CPU değeri tek çekirdeğin yüzdesidir. Bellek sınırı verildiğinde takas kapatılır. Sınır açıkken QEMU SIGKILL ile sonlanırsa koşu, sınırın düşük olabileceğini bildirir. Sınır denetimi başarısız olursa QEMU başlatılmaz. Ayarları tek başına sınamak için yukarıdaki komutun son satırını `python3 -I firmae/limits.py check` ile değiştir.
- **Docker** yardımcısında konteyner başına `FIRMAE_DOCKER_MEMORY=2g`, `FIRMAE_DOCKER_CPUS=1.5` ve `FIRMAE_DOCKER_PIDS=256` kullan. Bellek sınırı en az 6 MiB olmalıdır. Yardımcı `FIRMAE_QEMU_*` sınırlarını reddeder. `FIRMAE_MAX_PARALLEL` her yardımcı sürecinin kendi işçi sayısını sınırlar. Ayrı yardımcılar ortak bir sıra kullanmaz.
- **Kilit temizliği** için `sudo python3 -m firmae prune-locks 7` en az yedi günlük boşta kalan firmware kilitlerini temizler. Gün sayısı verilmezse yedi gün kullanılır. Her iş başında otomatik temizlik için `FIRMAE_LOCK_PRUNE_DAYS` değerini 0–3650 arasında ayarla. `0` tüm boşta kalan kilitleri kapsar. Otomatik temizlik varsayılan olarak kapalıdır.

## Bir koşunun sonucunu oku

Panelde aşama çıktısını canlı izleyebilirsin. Her imajın sayısal bir kimliği (IID) vardır. Aynı kimlik kullanılarak sonuçlara diskten de ulaşılabilir.

| Bakılacak yer | Ne gösterir? |
| --- | --- |
| `scratch/<IID>/` | Koşunun seri konsol kayıtları, ağ sonuçları ve aşama çıktıları |
| `scratch/<IID>/hw_profile.json` | Firmware’in başvurduğu veya erişirken hata aldığı çevre birimleri |
| `scratch/<IID>/hostfwd` | QEMU kullanıcı ağı kullanıldığında misafir servislerine ayrılan yerel portlar |
| `scratch/<IID>/ended_early` | Web denetimi başarılı olmadan emülasyon kapandıysa `run.sh` çıkış durumu ve biliniyorsa nedeni |
| `scratch/<IID>/analysis_log/` | `steps` her analiz adımının çıkış kodunu içerir. `result` tüm adımlar başarılıysa `true`, yalnızca bazıları başarılıysa `partial`, hiçbiri başarılı değilse `false` olur |
| [Çıkış kodları](firmae/errors.py) | Betiklerin çıkarım, imaj oluşturma veya ağ aşamasındaki başarısızlığı ayırt etmek için döndürdüğü kodlar |

## Kurulu bir kopyayı güncelliyorsan

Yeni konuk NVRAM kütüphanelerini kullanmak için çapraz derleyicilerin kurulu olduğu ortamda `make -C sources/libnvram guest` çalıştır ve ilgili konuk disk imajlarını yeniden oluştur. Eski Docker kurulumunda `./docker-init.sh` ile imajı yeniden derle. Eski Linux kurulumunda sistem Python’u için `python3-seccomp`, debug konsolu için `socat` paketini kur ve aşağıdaki hizmet hesaplarını kontrol et.

```sh
for account in firmae-extract firmae-qemu firmae-browser; do
    getent passwd "$account" >/dev/null || sudo useradd --system --user-group \
        --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin "$account"
done
sudo apt install python3-seccomp socat
selenium_pin=$(grep -oE '^selenium==[0-9.]+' ./requirements.txt) &&
sudo env PIP_BREAK_SYSTEM_PACKAGES=1 python3 -m pip install --ignore-installed -c ./requirements.txt "$selenium_pin"
```

Son iki satırı analiz modunu kullanacaksan proje dizininde birlikte çalıştır. Komut, sabitlenen Selenium sürümünü `firmae-browser` hesabının da okuyabilmesi için sistem geneline kurar. Bağımlılıklar da `/usr/local` altına kurulur ve dağıtımın kopyalarından önce kullanılır. Dağıtımın kopyaları silinmez. `PIP_BREAK_SYSTEM_PACKAGES=1`, sistem Python’una kurulumu kabul ettiğin anlamına gelir ve dağıtımın Python paketlerini etkileyebilir. Dağıtımın sistem Python’una kurulumu kısıtlamıyorsa `env PIP_BREAK_SYSTEM_PACKAGES=1` bölümünü çıkar.

Varsayılan çıkarım çalışanı Linux Landlock ABI 3 veya üzerini ve kota uygulanmış bir `tmpfs` bağlayabilen bir ortamı gerektirir. Bu, Linux 6.2 veya üzeri bir çekirdek ve `/sys/kernel/security/lsm` listesinde `landlock` girdisi demektir. Ubuntu 22.04 GA (5.15), Debian 12 (6.1) ve eski WSL2 (5.15) çekirdeklerinde root olarak çıkarım `Cannot isolate extraction worker…` hatasıyla reddedilir. Girdi kopyası, geçici dosyalar ve çıkarılan arşiv aynı kotayı paylaşır. Varsayılan sınır 1024 MiB’dir. Büyük bir imaj için `FIRMAE_EXTRACT_TMP_MIB` değişkenini 1 ile 4096 arasında ayarlayabilirsin. Docker yardımcısı bu ayarı konteynere iletir. Kalıcı `images/` ve `scratch/` dizinleri ayrı disk alanı kullanır.

### Güncelleme sonrası davranış

- QEMU disk ve ağ hazırlığından sonra konuk kodunu `firmae-qemu` hesabıyla çalıştırır. Bu hesabın UID ve GID değerleri sıfırdan farklı olmalıdır. Hesap eksik veya geçersizse koşu, çıkarım başlamadan `3` koduyla durur. Ana işlem ve aygıt hazırlığı yönetici yetkisi gerektirir.
- Debug yalnızca her imajın özel seri konsoluna bağlanır. Ağ kabukları kaldırıldı. Güncellemeden önce çalışan eski emülasyonları kapat. İşlem hattı eski sürümden kalan `run.sh` betiğini kullanmaz. Bu betiği bulduğunda veya `emulation.conf` eksik olduğunda imajı yeniden oluşturur. **Check** modu, kayıtlı başarılı sonucu olan imajda bu denetime gelmeden biter. Diğer eski imajların yeni konuk kütüphanelerini alması için onları sen yeniden oluştur. Çalışan bir emülasyona elle bağlanmak için `sudo ./debug.py <IID>` kullan.
- TAP için hem `iptables` hem `ip6tables` kuralları kurulmalıdır. Her kurulumun TAP adları ve kuralları kendi diziniyle imaj numarasına bağlıdır. Eski isimli aygıtlar ve kurallar kendiliğinden silinmez. `./scripts/delete.sh <IID>` imajı silerken bu numaranın eski adlarını da kaldırır. Eski adlar kurulumları ayırt etmediğinden aynı numarayı kullanan eski bir kopyanın aygıtları da silinir.
- Docker yardımcısı tek bir boş loop aygıtı seçer. Uygun aygıt yoksa bir tane ekler. Eklenen aygıt sonraki koşularda da kullanılır. Proje ve firmware kaynakları salt okunur bağlanır. `scratch/` ve `images/` yazılabilir. `FIRMAE_DOCKER_PRIVILEGED=1` reddedilir.
- Chrome için root yetkisi ve `FIRMAE_CHROME_NO_SANDBOX=1` reddedilir. Sandbox başlatılamazsa tarayıcı aşaması başarısız olur.
- Analizdeki tarayıcı adımı `firmae-browser` hesabıyla çalışır. Bu hesap proje dizinine giden yoldaki her dizinden geçebilmeli (`x` izni), `analyses/initializer.py` dosyasını okuyabilmeli ve sistem genelinde kurulu Selenium paketini kullanabilmelidir. Proje başkalarına kapalı bir ev dizinindeyse (örneğin `0750`) tarayıcı başlatılmaz ve `steps` dosyasına `initializer 126` yazılır. Selenium bu hesapla yüklenemiyorsa konsolda nedeni gösterilir ve `initializer 1` yazılır.

### Bilinen sınırlar

- **Panelden debug** kullanılabilir bir konsol açmaz. İş seri konsola yaklaşık yarım saniye bağlanır ve başarılı görünerek biter. Debug modunu terminalde `sudo ./run.sh -d <marka> <firmware>` ile çalıştır.
- **Eksik analiz** çıkış kodunu değiştirmez. Adımlardan bazıları veya tümü başarısız olsa da koşu `0` ile bitebilir. Durumu `analysis_log/result` ve `analysis_log/steps` dosyalarından oku.
- **RouterSploit** `analyses/routersploit` alt modülüyle gelir. Alt modülün içeriği indirilmemişse `rsf` adımı `127` koduyla kaydedilir ve analiz eksik sayılır.
- **Toplu Docker koşusu** (`.list` dosyası veya dizin) emülasyon sırasında SIGTERM alırsa konteynerler ve loop aygıtları kalır. `docker stop` tek başına loop aygıtını serbest bırakmaz. `./util/cleanup.sh` ikisini de temizler, ancak ana makinedeki tüm FirmAE konteynerlerini kaldırır ve bağlı tüm FirmAE imajlarını ayırır. Bu betiği başka koşu yokken kullan. Tek firmware koşuları SIGTERM ve SIGHUP aldığında kendi konteynerini kaldırır.
- **Windows’ta çalışan panel** bir işi durdururken Linux sinyali göndermez, `wsl` sürecini sonlandırır. Docker işini durdurduktan sonra konteynerin kapandığını kontrol et.
- **Bellek sınırı uyarısı** kesin tanı değildir. SIGTERM’e 10 saniye yanıt vermeyen QEMU’yu FirmAE kendisi sonlandırdığında da `emulation.log` dosyasına sınırın düşük olabileceği yazılır.

## Doğrulama ve teknik belgeler

Önceki sürümde Docker’da D-Link DIR-868L için **Check** koşusu web servisine kadar tamamlandı. Konuk NVRAM yazma, okuma ve listeleme işlemleri ARM, MIPS big-endian ve MIPS little-endian firmware ortamlarında doğrulandı. Son NVRAM bellek ölçümü beş dakika sürdü. 24 Aralık 2026’da son inceleme düzeltmeleriyle WSL üzerinde WNAP320 emülasyonu web servisine ulaştı. DIR-868L koşusu bu düzeltmelerin ilk haliyle başarılı oldu ve son kodla tekrarlanmadı. Güncel kod gerçek Docker’da denenmedi. Daha önceki genel regresyon ve GUI testlerinin sonuçları da tarihleriyle kayıtlıdır. [Test raporu](TEST_REPORT.md)

| Belge | İçerik |
| --- | --- |
| [Mimari](ARCHITECTURE.md) | Çıkarım çalışanı, imaj oluşturma ve QEMU aşamaları |
| [Güvenlik değerlendirmesi](SECURITY.md) | Yetki sınırları, düzeltilen bulgular ve kalan riskler |
| [Değişiklik geçmişi](CHANGELOG.md) | Davranış değişiklikleri ve sürüm geçiş notları |
| [NVRAM kütüphanesi](sources/libnvram/README.md) | Konuk kütüphanelerinin desteklediği mimariler ve derleme |

## Özgün çalışma ve atıf

FirmAE’nin özgün araştırması Mingeun Kim, Dongkwan Kim, Eunsoo Kim, Suryeon Kim, Yeongjin Jang ve Yongdae Kim tarafından ACSAC 2020’de yayımlandı. Akademik kullanım için [FirmAE makalesi](https://syssec.kaist.ac.kr/pub/2020/kim_acsac2020.pdf) ve [özgün değerlendirme sonuçları](https://github.com/pr0v3rbs/FirmAE#evaluation) bulunuyor.
