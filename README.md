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
2. `./install.sh` ile bağımlılıkları ve `firmae-extract`, `firmae-qemu`, `firmae-browser` hizmet hesaplarını kur. Ubuntu 24.04 sistem Python’una paket kurulumunu kısıtlar. Bu amaç için ayırdığın ortamda sistem Python’una kurulumu kabul ediyorsan `PIP_BREAK_SYSTEM_PACKAGES=1 ./install.sh` kullan. Ardından `./init.sh` ile PostgreSQL’i başlat.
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
- **QEMU** için systemd ve cgroup v2 gerekir. CPU değeri tek çekirdeğin yüzdesidir. Bellek sınırı verildiğinde takas kapatılır. Sınır denetimi başarısız olursa QEMU başlatılmaz. Ayarları tek başına sınamak için yukarıdaki komutun son satırını `python3 -I firmae/limits.py check` ile değiştir.
- **Docker** yardımcısında konteyner başına `FIRMAE_DOCKER_MEMORY=2g`, `FIRMAE_DOCKER_CPUS=1.5` ve `FIRMAE_DOCKER_PIDS=256` kullan. Yardımcı `FIRMAE_QEMU_*` sınırlarını reddeder. `FIRMAE_MAX_PARALLEL` her yardımcı sürecinin kendi işçi sayısını sınırlar. Ayrı yardımcılar ortak bir sıra kullanmaz.
- **Kilit temizliği** için `sudo python3 -m firmae prune-locks 7` en az yedi günlük boşta kalan firmware kilitlerini temizler. Gün sayısı verilmezse yedi gün kullanılır. Her iş başında otomatik temizlik için `FIRMAE_LOCK_PRUNE_DAYS` değerini 0–3650 arasında ayarla. `0` tüm boşta kalan kilitleri kapsar. Otomatik temizlik varsayılan olarak kapalıdır.

## Bir koşunun sonucunu oku

Panelde aşama çıktısını canlı izleyebilirsin. Her imajın sayısal bir kimliği (IID) vardır. Aynı kimlik kullanılarak sonuçlara diskten de ulaşılabilir.

| Bakılacak yer | Ne gösterir? |
| --- | --- |
| `scratch/<IID>/` | Koşunun seri konsol kayıtları, ağ sonuçları ve aşama çıktıları |
| `scratch/<IID>/hw_profile.json` | Firmware’in başvurduğu veya erişirken hata aldığı çevre birimleri |
| `scratch/<IID>/hostfwd` | QEMU kullanıcı ağı kullanıldığında misafir servislerine ayrılan yerel portlar |
| [Çıkış kodları](firmae/errors.py) | Betiklerin çıkarım, imaj oluşturma veya ağ aşamasındaki başarısızlığı ayırt etmek için döndürdüğü kodlar |

## Kurulu bir kopyayı güncelliyorsan

Yeni konuk NVRAM kütüphanelerini kullanmak için çapraz derleyicilerin kurulu olduğu ortamda `make -C sources/libnvram guest` çalıştır ve ilgili konuk disk imajlarını yeniden oluştur. Eski Docker kurulumunda `./docker-init.sh` ile imajı yeniden derle. Eski Linux kurulumunda sistem Python’u için `python3-seccomp` paketini kur ve aşağıdaki hizmet hesaplarını kontrol et.

```sh
for account in firmae-extract firmae-qemu firmae-browser; do
    getent passwd "$account" >/dev/null || sudo useradd --system --user-group \
        --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin "$account"
done
sudo apt install python3-seccomp
```

Varsayılan çıkarım çalışanı Linux Landlock ABI 3 veya üzerini ve kota uygulanmış bir `tmpfs` bağlayabilen bir ortamı gerektirir. Bu, Linux 6.2 veya üzeri bir çekirdek ve `/sys/kernel/security/lsm` listesinde `landlock` girdisi demektir. Ubuntu 22.04 GA (5.15), Debian 12 (6.1) ve eski WSL2 (5.15) çekirdeklerinde root olarak çıkarım `Cannot isolate extraction worker…` hatasıyla reddedilir. Girdi kopyası, geçici dosyalar ve çıkarılan arşiv aynı kotayı paylaşır. Varsayılan sınır 1024 MiB’dir. Büyük bir imaj için `FIRMAE_EXTRACT_TMP_MIB` değişkenini 1 ile 4096 arasında ayarlayabilirsin. Docker yardımcısı bu ayarı konteynere iletir. Kalıcı `images/` ve `scratch/` dizinleri ayrı disk alanı kullanır.

### Güncelleme sonrası davranış

- QEMU disk ve ağ hazırlığından sonra konuk kodunu `firmae-qemu` hesabıyla çalıştırır. Bu hesabın UID ve GID değerleri sıfırdan farklı olmalıdır. Ana işlem ve aygıt hazırlığı yönetici yetkisi gerektirir.
- Debug yalnızca her imajın özel seri konsoluna bağlanır. Ağ kabukları kaldırıldı. Güncellemeden önce çalışan eski emülasyonları kapat. Eski imaj ve başlatma betiklerini yeniden oluştur.
- TAP için hem `iptables` hem `ip6tables` kuralları kurulmalıdır. Her kurulumun TAP adları ve kuralları kendi diziniyle imaj numarasına bağlıdır. Eski isimli aygıtlar otomatik silinmez.
- Docker yardımcısı tek bir boş loop aygıtı seçer. Proje ve firmware kaynakları salt okunur bağlanır. `scratch/` ve `images/` yazılabilir. `FIRMAE_DOCKER_PRIVILEGED=1` reddedilir.
- Chrome için root yetkisi ve `FIRMAE_CHROME_NO_SANDBOX=1` reddedilir. Sandbox başlatılamazsa tarayıcı aşaması başarısız olur.

## Doğrulama ve teknik belgeler

Önceki sürümde Docker’da D-Link DIR-868L için **Check** koşusu web servisine kadar tamamlandı. Konuk NVRAM yazma, okuma ve listeleme işlemleri ARM, MIPS big-endian ve MIPS little-endian firmware ortamlarında doğrulandı. Son NVRAM bellek ölçümü beş dakika sürdü. Daha önceki genel regresyon ve GUI testlerinin sonuçları da tarihleriyle kayıtlıdır. [Test raporu](TEST_REPORT.md)

| Belge | İçerik |
| --- | --- |
| [Mimari](ARCHITECTURE.md) | Çıkarım çalışanı, imaj oluşturma ve QEMU aşamaları |
| [Güvenlik değerlendirmesi](SECURITY.md) | Yetki sınırları, düzeltilen bulgular ve kalan riskler |
| [Değişiklik geçmişi](CHANGELOG.md) | Davranış değişiklikleri ve sürüm geçiş notları |
| [NVRAM kütüphanesi](sources/libnvram/README.md) | Konuk kütüphanelerinin desteklediği mimariler ve derleme |

## Özgün çalışma ve atıf

FirmAE’nin özgün araştırması Mingeun Kim, Dongkwan Kim, Eunsoo Kim, Suryeon Kim, Yeongjin Jang ve Yongdae Kim tarafından ACSAC 2020’de yayımlandı. Akademik kullanım için [FirmAE makalesi](https://syssec.kaist.ac.kr/pub/2020/kim_acsac2020.pdf) ve [özgün değerlendirme sonuçları](https://github.com/pr0v3rbs/FirmAE#evaluation) bulunuyor.
