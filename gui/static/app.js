/* FirmAE Web GUI Frontend (bilingual TR / EN, zero dependencies) */
(function () {
  "use strict";

  const CSRF_TOKEN =
    document.querySelector('meta[name="firmae-csrf"]')?.getAttribute("content") || "";

  // ------------------------------------------------------------------ i18n
  const I18N = {
    tr: {
      "app.subtitle": "Firmware Emülasyon Stüdyosu",
      "nav.dashboard": "Genel Bakış",
      "nav.run": "Emülasyon & Konsol",
      "nav.emulations": "Emülasyon Geçmişi",
      "nav.hwreport": "Donanım Raporu",
      "nav.docker": "Docker & Konteyner",
      "nav.settings": "Ayarlar (firmae.config)",
      "nav.guide": "Başlangıç Rehberi",
      "dash.openGuide": "✦ İlk Kullanım Rehberi",
      "guide.badge": "İlk Kullanım Rehberi",
      "guide.heroTitle": "FirmAE'ye Hoş Geldin — Adım Adım Başlangıç",
      "guide.heroDesc": "FirmAE, IoT cihazlarının (modem, router, IP kamera vb.) firmware dosyalarını otomatik olarak çıkarıp QEMU içinde çalıştırmanı ve güvenlik analizi yapmanı sağlar. Aşağıdaki 5 adımı takip ederek ilk emülasyonunu birkaç dakikada başlatabilirsin.",
      "guide.ctaRun": "▶ Emülasyon Ekranına Git",
      "guide.ctaDocker": "⬡ Docker Durumuna Bak",
      "guide.s1Title": "Ortamı Hazırla (Tek Seferlik Kurulum)",
      "guide.s1Sub": "FirmAE Linux tabanlı QEMU + PostgreSQL kullanır. İki yoldan birini seçebilirsin:",
      "guide.s1OptA": "Seçenek A: WSL2 / Ubuntu (Yerel Mod)",
      "guide.s1OptADesc": "WSL2 Ubuntu terminalinde proje klasörüne girip çekirdek/binary dosyalarını indir ve kurulumu yap:",
      "guide.s1OptB": "Seçenek B: Docker Modu (İzole Ortam)",
      "guide.s1OptBDesc": "Host sistemine paket kurmadan fcore:24.04 konteyner imajını oluştur (Docker & Konteyner sekmesinden tek tıkla da yapılabilir):",
      "guide.s2Title": "Test Edeceğin Firmware Dosyasını Yükle",
      "guide.s2Sub": "Üretici sitesinden indirdiğin .zip, .bin, .img, .tar veya .chk uzantılı firmware dosyasını ekle.",
      "guide.s2b1": "Sol menüden Emülasyon & Konsol sekmesine geç ve Firmware Yükle alanına dosyanı sürükleyip bırak (veya firmwares/ klasörüne kopyala).",
      "guide.s2b2": "Örnek bir cihazla hemen denemek istersen D-Link DIR-868L örnek firmware'ini indirebilirsin:",
      "guide.s3Title": "İlk Emülasyonu Check (-c) Modunda Başlat",
      "guide.s3Sub": "Yeni bir firmware için her zaman önce Check (-c) modu ile ağ ve web erişimini doğrula.",
      "guide.s3Btn": "Check Modunu Aç →",
      "guide.s3o1": "Çalıştırma Ortamı: WSL2/Linux üzerinde kurduysan Yerel / WSL2, Docker imajı oluşturduysan Docker seç.",
      "guide.s3o2": "Mod: Check (-c) seçili olsun (rootfs çıkarır, mimariyi bulur, QEMU imajı kurar, ağı test eder ve temizce kapanır).",
      "guide.s3o3": "Marka (Brand): Cihaz markasını seç veya yaz (ör. dlink, tp-link, netgear, asus; emin değilsen auto).",
      "guide.s3o4": "Emülasyonu Başlat butonuna tıkla. Sağdaki Canlı Pipeline Konsolu aşamaları (Extract → Arch → Image → HW Profile → Network → Web) anlık gösterir.",
      "guide.s4Title": "Sonuçları, Web Arayüzünü ve Donanım Profilini İncele",
      "guide.s4Sub": "İşlem bittiğinde konsoldaki IID İncele butonuna veya Emülasyon Geçmişi sekmesine tıkla.",
      "guide.s4Btn": "Geçmişi Gör →",
      "guide.legOk": "Emüle edilen web arayüzü erişilebilir veya çevre birimi FirmAE tarafından destekleniyor (libnvram, nandsim, UART).",
      "guide.legRef": "Çevre birimi firmware'de geçiyor ama hata görülmedi. DHCP modunda web arayüzü 127.0.0.1:<port> üzerinden açılır.",
      "guide.legFail": "Seri logda bu donanım (GPIO, watchdog vb.) yüzünden çalışma zamanı hatası tespit edildi.",
      "guide.legMock": "FIRMAE_HWMOCK=1 ile sahte yanıt verildi. Gerçek donanım emülasyonu yerine geçici atlatmadır.",
      "guide.s5Title": "Diğer Modlar ve İleri Analiz",
      "guide.s5Sub": "Check (-c) başarılı olduktan sonra ihtiyacına göre aşağıdaki modları kullanabilirsin:",
      "guide.mRun": "Emülasyonu açık bırakır. Cihazın web yönetim paneline tarayıcıdan bağlanıp manuel test yapabilirsin.",
      "guide.mAnalyze": "FirmAE'nin otomatik zafiyet analiz araçlarını (fuzzer, routersploit, nmap) çalıştırır.",
      "guide.mDebug": "Yalnızca yerel QEMU seri konsoluna bağlanır. Ağ üzerinden kabuk açmaz.",
      "guide.mBoot": "QEMU çekirdek açılış hata ayıklaması yapar (yalnızca Yerel / WSL2 modunda kullanılabilir).",
      "guide.errTitle": "Sık Karşılaşılan Çıkış Kodları ve Çözümleri",
      "guide.colCode": "Kod",
      "guide.colMeaning": "Anlamı",
      "guide.colFix": "Ne Yapmalısın?",
      "guide.e3m": "Root yetkisi, firmae.config veya firmae-qemu hizmet hesabı eksik",
      "guide.e3f": "Linux/WSL2'de GUI'yi sudo ./gui.sh ile başlat veya Windows'ta Yerel/WSL2 (wsl -u root) kullan. Hesap eksikse konsoldaki useradd komutunu çalıştır.",
      "guide.e10m": "Rootfs çıkarılamadı",
      "guide.e10f": "Firmware şifreli veya desteklenmeyen sıkıştırma biçiminde olabilir; önce binwalk ile kontrol et.",
      "guide.e12m": "PostgreSQL erişilemiyor",
      "guide.e12f": "WSL2/Linux'ta ./init.sh çalıştırıp PostgreSQL servisini başlat ve Ayarlar'dan PSQL_IP değerini kontrol et.",
      "guide.e50m": "Ağ çıkarılamadı veya web servisi açılmadı",
      "guide.e50f": "Emülasyon Geçmişi'nden qemu.final.serial.log ve hw_profile.json dosyalarını incele; gerekirse FIRMAE_HWMOCK=1 dene veya Ayarlar'dan TIMEOUT süresini artır.",
      "guide.e75m": "Aynı firmware başka bir işlemde kilitli",
      "guide.e75f": "Devam eden diğer FirmAE işleminin bitmesini bekle veya konsoldan durdur.",
      "guide.stepDone": "Tamamlandı",
      "guide.stepTodo": "Gerekli",
      "toast.cmdCopied": "Komut panoya kopyalandı",
      "status.loading": "Yükleniyor...",
      "status.ready": "Hazır",
      "common.refresh": "Yenile",
      "common.inspect": "İncele",
      "common.open": "Aç",
      "common.none": "Kayıt yok",
      "kpi.firmwares": "Firmware Dosyaları",
      "kpi.firmwaresSub": "firmwares/ dizini",
      "kpi.emulations": "Toplam Emülasyon",
      "kpi.emulationsSub": "scratch/<IID> kaydı",
      "kpi.webReachable": "Web Erişilebilir",
      "kpi.webReachableSub": "Başarılı web servisi",
      "kpi.activeJobs": "Aktif İşlemler",
      "kpi.activeJobsSub": "Çalışan pipeline / build",
      "dash.envTitle": "Ortam & Hazırlık Durumu",
      "dash.quickRun": "+ Yeni Emülasyon",
      "dash.recentJobs": "Son Çalıştırılan İşler",
      "dash.openConsole": "Konsolu Aç",
      "dash.recentEmulations": "Son Emülasyon Sonuçları (scratch/)",
      "dash.viewAll": "Tümünü Gör",
      "col.brand": "Marka",
      "col.firmware": "Firmware",
      "col.arch": "Mimari",
      "col.network": "Ağ / Web",
      "col.hw": "Donanım Profili",
      "col.action": "İşlem",
      "run.title": "Emülasyon Başlat",
      "run.runner": "Çalıştırma Ortamı",
      "run.runnerLocal": "Yerel / WSL2 (run.sh)",
      "run.runnerDocker": "Docker (docker-helper)",
      "run.mode": "Mod",
      "run.firmware": "Firmware Dosyası",
      "run.deleteFw": "Seçiliyi Sil",
      "run.uploadTitle": "Firmware Yükle",
      "run.uploadHint": "Dosyayı buraya sürükleyin veya tıklayıp seçin (.bin, .zip, .tar, .img...)",
      "run.brand": "Marka (Brand)",
      "run.advanced": "Gelişmiş Seçenekler (Hardware Profile, hwmock, Timeout, Docker)",
      "run.hwprofileHint": "Donanım bağımlılık profili oluştur (hw_profile.json)",
      "run.hwmockHint": "libhwmock önyüklemesi (binaries/libhwmock.so.<arch> gerekir)",
      "run.apparmorHint": "AppArmor aktif Docker daemon üzerinde mount için gerekli",
      "run.dockerDbHostHint": "Konteynerden görünen veritabanı adresi (Docker Desktop: host.docker.internal)",
      "run.wslDistro": "WSL Dağıtımı",
      "run.start": "Emülasyonu Başlat",
      "run.noFirmwares": "firmwares/ klasöründe dosya yok — aşağıdan yükleyin",
      "run.defaultConf": "(Varsayılan watchdog tablosu)",
      "mode.check": "Ağ ve web erişimini test eder, ardından emülasyonu temizleyip kapatır.",
      "mode.analyze": "FirmAE zafiyet analizini (fuzzer / routersploit / nmap) çalıştırır.",
      "mode.run": "Emülasyonu açık bırakır; web arayüzünü tarayıcıdan inceleyebilirsiniz.",
      "mode.debug": "Yerel QEMU seri konsolunda hata ayıklama.",
      "mode.boot": "QEMU çekirdek açılış hata ayıklama modu (yalnızca yerel/WSL2).",
      "runnerHint.localWin": "Windows algılandı: Yerel mod WSL2 (wsl -u root) üzerinden ./run.sh çalıştırır.",
      "runnerHint.localRoot": "Root olarak çalışıyor — ./run.sh doğrudan çalıştırılacak.",
      "runnerHint.localSudo": "Root değil — sudo -n ./run.sh kullanılacak (şifresiz sudo veya sudo ile başlatma gerekir).",
      "runnerHint.docker": "docker-helper.py kullanarak izole fcore:24.04 konteynerinde çalıştırır.",
      "console.title": "Canlı Pipeline Konsolu",
      "console.stop": "■ Durdur",
      "console.inspectIid": "IID İncele",
      "console.copy": "Kopyala",
      "console.download": "İndir",
      "console.idle": "Beklemede",
      "console.running": "Çalışıyor",
      "console.succeeded": "Başarılı",
      "console.failed": "Başarısız",
      "console.stopped": "Durduruldu",
      "console.filter": "Log ara...",
      "console.autoscroll": "Oto-kaydır",
      "console.empty": "Henüz aktif bir işlem yok. Soldan bir firmware seçip emülasyonu başlatın.",
      "console.noJobs": "İş seçin...",
      "emu.title": "Emülasyon Geçmişi (scratch/<IID>)",
      "emu.search": "IID, marka veya firmware ara...",
      "emu.filterAll": "Tüm Sonuçlar",
      "emu.filterWeb": "Web Erişilebilir",
      "emu.filterFail": "Web Erişilemiyor",
      "emu.filterHwFail": "Donanım Hatası Olanlar",
      "emu.tabHw": "Donanım Profili (hw_profile.json)",
      "emu.tabLogs": "Log Dosyaları",
      "emu.noProfile": "Bu emülasyon için hw_profile.json bulunamadı.",
      "emu.invalidProfile": "hw_profile.json okunamadı veya geçersiz.",
      "emu.noLogs": "Görüntülenebilir log dosyası yok.",
      "hwr.title": "Toplu Donanım Bağımlılık Raporu",
      "hwr.subtitle": "scratch/<IID>/hw_profile.json dosyalarının toplu özeti (firmae.hwreport ile uyumlu)",
      "hwr.peripheral": "Çevre Birimi",
      "hwr.profileOk": "Geçerli Profil",
      "hwr.profileMissing": "Eksik Profil",
      "docker.envTitle": "Docker Ortam Durumu",
      "docker.buildImage": "fcore:24.04 Oluştur (docker-init.sh)",
      "docker.guideTitle": "Güvenlik & Çalıştırma Notları",
      "docker.note1": "Varsayılan mod --privileged olmadan daraltılmış yetkilerle (SYS_ADMIN, NET_ADMIN, /dev/net/tun, loop) çalışır.",
      "docker.note2": "AppArmor aktif sistemlerde FIRMAE_DOCKER_APPARMOR=unconfined gerekebilir.",
      "docker.note3": "Windows üzerinde Docker Desktop WSL2 entegrasyonunun aktif olduğundan emin olun.",
      "docker.containers": "FirmAE Konteynerleri",
      "docker.colName": "Ad",
      "docker.colImage": "İmaj",
      "docker.colState": "Durum",
      "docker.noContainers": "Çalışan veya durdurulmuş FirmAE konteyneri yok.",
      "cfg.title": "FirmAE Yapılandırması (firmae.config)",
      "cfg.subtitle": "5 arbitration tekniğini ve zaman aşımı değerlerini güvenli şekilde düzenleyin.",
      "cfg.save": "Ayarları Kaydet",
      "cfg.arbitrations": "Arbitration Teknikleri",
      "cfg.bootDesc": "Boot arbitration — init ve açılış hatalarını gidermek için otomatik düzeltmeler uygular.",
      "cfg.netDesc": "Network arbitration — ağ arayüzlerini, IP ve köprü yapılandırmalarını çıkarır.",
      "cfg.nvramDesc": "NVRAM arbitration — libnvram ile varsayılan/eksik NVRAM anahtarlarını taklit eder.",
      "cfg.kernelDesc": "Kernel arbitration — uyumlu çekirdek (vmlinux.4) ve sistem çağrısı yamalarını kullanır.",
      "cfg.etcDesc": "Diğer arbitration'lar — genişletilmiş zaman aşımı (360s) ve ek emülasyon iyileştirmeleri.",
      "cfg.timeouts": "Zaman Aşımları & Veritabanı",
      "cfg.timeoutLabel": "TIMEOUT (saniye)",
      "cfg.timeoutHint": "İlk ağ çıkarımı (initial emulation) bekleme süresi.",
      "cfg.checkTimeoutLabel": "CHECK_TIMEOUT (saniye)",
      "cfg.checkTimeoutHint": "Emülasyon doğrulama (check_emulation) süresi.",
      "cfg.psqlLabel": "PSQL_IP (Yerel mod)",
      "cfg.psqlHint": "PostgreSQL sunucu adresi (varsayılan: 127.0.0.1; Docker modunda 172.17.0.1).",
      "toast.saved": "firmae.config kaydedildi",
      "toast.uploaded": "Firmware yüklendi: ",
      "toast.deleted": "Firmware silindi: ",
      "toast.copied": "Konsol çıktısı panoya kopyalandı",
      "toast.jobStarted": "İşlem başlatıldı",
      "toast.jobStopped": "Durdurma sinyali gönderildi",
      "confirm.deleteFw": "Bu firmware dosyasını silmek istediğinize emin misiniz?",
      "env.platform": "İşletim Sistemi / Çalışma Ortamı",
      "env.privilege": "Yetki (Root / WSL)",
      "env.binaries": "Çekirdek & Binary Dosyaları (binaries/)",
      "env.hwmock": "Donanım Mock Kütüphanesi (libhwmock)",
      "env.docker": "Docker Daemon & fcore İmajı",
      "env.ok": "Hazır",
      "env.missing": "Eksik",
      "env.warn": "Dikkat",
    },
    en: {
      "app.subtitle": "Firmware Emulation Studio",
      "nav.dashboard": "Overview",
      "nav.run": "Emulation & Console",
      "nav.emulations": "Emulation History",
      "nav.hwreport": "Hardware Report",
      "nav.docker": "Docker & Containers",
      "nav.settings": "Settings (firmae.config)",
      "nav.guide": "Getting Started",
      "dash.openGuide": "✦ First-Time Guide",
      "guide.badge": "Getting Started Guide",
      "guide.heroTitle": "Welcome to FirmAE — Step-by-Step Walkthrough",
      "guide.heroDesc": "FirmAE automatically extracts IoT firmware images (routers, modems, IP cameras), emulates them inside QEMU, and helps you run dynamic security analysis. Follow the 5 steps below to launch your first emulation in minutes.",
      "guide.ctaRun": "▶ Go to Emulation",
      "guide.ctaDocker": "⬡ Check Docker Status",
      "guide.s1Title": "Prepare Your Environment (One-Time Setup)",
      "guide.s1Sub": "FirmAE uses Linux QEMU + PostgreSQL. Choose one of the two supported setups:",
      "guide.s1OptA": "Option A: WSL2 / Ubuntu (Local Mode)",
      "guide.s1OptADesc": "Open your WSL2 Ubuntu terminal inside the repo folder, download kernels/binaries, and install dependencies:",
      "guide.s1OptB": "Option B: Docker Mode (Isolated Container)",
      "guide.s1OptBDesc": "Build the fcore:24.04 container image without installing host packages (you can also click Build in the Docker tab):",
      "guide.s2Title": "Upload a Firmware Image",
      "guide.s2Sub": "Add any vendor firmware archive or binary (.zip, .bin, .img, .tar, .chk).",
      "guide.s2b1": "Open Emulation & Console from the sidebar and drag & drop your file onto Upload Firmware (or copy it into firmwares/).",
      "guide.s2b2": "Want to test with a known working sample right away? Download the D-Link DIR-868L firmware:",
      "guide.s3Title": "Run Your First Check (-c) Emulation",
      "guide.s3Sub": "Always start a new firmware with Check (-c) mode to verify network and web reachability.",
      "guide.s3Btn": "Open Check Mode →",
      "guide.s3o1": "Execution Backend: Pick Local / WSL2 if installed on Ubuntu/WSL2, or Docker if using fcore:24.04.",
      "guide.s3o2": "Mode: Keep Check (-c) selected (extracts rootfs, detects arch, builds QEMU image, tests network/web, then cleans up).",
      "guide.s3o3": "Brand: Pick or enter the vendor (e.g. dlink, tp-link, netgear, asus; or auto if unsure).",
      "guide.s3o4": "Click Start Emulation. Watch the Live Pipeline Console step through Extract → Arch → Image → HW Profile → Network → Web in real time.",
      "guide.s4Title": "Inspect Results, Web UI & Hardware Profile",
      "guide.s4Sub": "When finished, click Inspect IID in the console or open Emulation History.",
      "guide.s4Btn": "View History →",
      "guide.legOk": "Emulated web service is reachable, or the peripheral is supported by FirmAE (libnvram, nandsim, UART).",
      "guide.legRef": "Peripheral is referenced in firmware with no runtime failure. In DHCP mode, open the web UI via 127.0.0.1:<port>.",
      "guide.legFail": "Runtime error detected in the serial log for this hardware class (GPIO, watchdog, etc.).",
      "guide.legMock": "Fake replies returned via FIRMAE_HWMOCK=1 (workaround, not true hardware emulation).",
      "guide.s5Title": "Advanced Modes & Analysis",
      "guide.s5Sub": "Once Check (-c) succeeds, use the other modes depending on your goal:",
      "guide.mRun": "Keeps the emulation running so you can browse and manually test the emulated device web panel.",
      "guide.mAnalyze": "Runs FirmAE's automated vulnerability analyzers (fuzzer, routersploit, nmap).",
      "guide.mDebug": "Connects only to the local QEMU serial console. No network shell is started.",
      "guide.mBoot": "QEMU kernel boot debugging (available in Local / WSL2 mode only).",
      "guide.errTitle": "Common Exit Codes & How to Fix Them",
      "guide.colCode": "Code",
      "guide.colMeaning": "Meaning",
      "guide.colFix": "What To Do",
      "guide.e3m": "Root privilege, firmae.config or the firmae-qemu service account missing",
      "guide.e3f": "Start the GUI with sudo ./gui.sh on Linux/WSL2, or use Local/WSL2 mode on Windows (wsl -u root). If the account is missing, run the useradd command shown in the console.",
      "guide.e10m": "Rootfs extraction failed",
      "guide.e10f": "The firmware may be encrypted or packed in an unsupported format; inspect it with binwalk first.",
      "guide.e12m": "PostgreSQL unreachable",
      "guide.e12f": "Run ./init.sh in WSL2/Linux to start PostgreSQL and verify PSQL_IP in Settings.",
      "guide.e50m": "Network inference failed or web unreachable",
      "guide.e50f": "Inspect qemu.final.serial.log and hw_profile.json in Emulation History; try enabling FIRMAE_HWMOCK=1 or increasing TIMEOUT in Settings.",
      "guide.e75m": "Same firmware locked by another run",
      "guide.e75f": "Wait for the other FirmAE job to finish or stop it from the console.",
      "guide.stepDone": "Done",
      "guide.stepTodo": "Needed",
      "toast.cmdCopied": "Command copied to clipboard",
      "status.loading": "Loading...",
      "status.ready": "Ready",
      "common.refresh": "Refresh",
      "common.inspect": "Inspect",
      "common.open": "Open",
      "common.none": "No records",
      "kpi.firmwares": "Firmware Files",
      "kpi.firmwaresSub": "firmwares/ directory",
      "kpi.emulations": "Total Emulations",
      "kpi.emulationsSub": "scratch/<IID> records",
      "kpi.webReachable": "Web Reachable",
      "kpi.webReachableSub": "Reachable web services",
      "kpi.activeJobs": "Active Jobs",
      "kpi.activeJobsSub": "Running pipeline / build",
      "dash.envTitle": "Environment & Readiness",
      "dash.quickRun": "+ New Emulation",
      "dash.recentJobs": "Recent Jobs",
      "dash.openConsole": "Open Console",
      "dash.recentEmulations": "Recent Emulation Results (scratch/)",
      "dash.viewAll": "View All",
      "col.brand": "Brand",
      "col.firmware": "Firmware",
      "col.arch": "Arch",
      "col.network": "Network / Web",
      "col.hw": "Hardware Profile",
      "col.action": "Action",
      "run.title": "Launch Emulation",
      "run.runner": "Execution Backend",
      "run.runnerLocal": "Local / WSL2 (run.sh)",
      "run.runnerDocker": "Docker (docker-helper)",
      "run.mode": "Mode",
      "run.firmware": "Firmware File",
      "run.deleteFw": "Delete Selected",
      "run.uploadTitle": "Upload Firmware",
      "run.uploadHint": "Drag & drop a file here or click to browse (.bin, .zip, .tar, .img...)",
      "run.brand": "Brand",
      "run.advanced": "Advanced Options (Hardware Profile, hwmock, Timeouts, Docker)",
      "run.hwprofileHint": "Generate hardware dependency profile (hw_profile.json)",
      "run.hwmockHint": "Preload libhwmock (requires binaries/libhwmock.so.<arch>)",
      "run.apparmorHint": "Required for mounts on AppArmor-enabled Docker daemons",
      "run.dockerDbHostHint": "Database address as seen from the container (Docker Desktop: host.docker.internal)",
      "run.wslDistro": "WSL Distribution",
      "run.start": "Start Emulation",
      "run.noFirmwares": "No files in firmwares/ — upload one below",
      "run.defaultConf": "(Default watchdog table)",
      "mode.check": "Tests network & web reachability, then cleans up and exits.",
      "mode.analyze": "Runs FirmAE vulnerability analyzers (fuzzer / routersploit / nmap).",
      "mode.run": "Keeps emulation running so you can browse the emulated web UI.",
      "mode.debug": "Debug using the local QEMU serial console.",
      "mode.boot": "QEMU kernel boot debugging (local/WSL2 only).",
      "runnerHint.localWin": "Windows detected: Local mode executes ./run.sh inside WSL2 (wsl -u root).",
      "runnerHint.localRoot": "Running as root — ./run.sh will execute directly.",
      "runnerHint.localSudo": "Not root — uses sudo -n ./run.sh (requires passwordless sudo or running GUI with sudo).",
      "runnerHint.docker": "Runs inside isolated fcore:24.04 container via docker-helper.py.",
      "console.title": "Live Pipeline Console",
      "console.stop": "■ Stop",
      "console.inspectIid": "Inspect IID",
      "console.copy": "Copy",
      "console.download": "Download",
      "console.idle": "Idle",
      "console.running": "Running",
      "console.succeeded": "Succeeded",
      "console.failed": "Failed",
      "console.stopped": "Stopped",
      "console.filter": "Filter logs...",
      "console.autoscroll": "Auto-scroll",
      "console.empty": "No active job yet. Select a firmware on the left and start an emulation.",
      "console.noJobs": "Select job...",
      "emu.title": "Emulation History (scratch/<IID>)",
      "emu.search": "Search IID, brand or firmware...",
      "emu.filterAll": "All Results",
      "emu.filterWeb": "Web Reachable",
      "emu.filterFail": "Web Unreachable",
      "emu.filterHwFail": "With HW Failures",
      "emu.tabHw": "Hardware Profile (hw_profile.json)",
      "emu.tabLogs": "Log Files",
      "emu.noProfile": "No hw_profile.json found for this emulation.",
      "emu.invalidProfile": "hw_profile.json could not be parsed or is invalid.",
      "emu.noLogs": "No viewable log files found.",
      "hwr.title": "Aggregate Hardware Dependency Report",
      "hwr.subtitle": "Summary across all scratch/<IID>/hw_profile.json files (aligned with firmae.hwreport)",
      "hwr.peripheral": "Peripheral",
      "hwr.profileOk": "Valid Profiles",
      "hwr.profileMissing": "Missing Profiles",
      "docker.envTitle": "Docker Environment",
      "docker.buildImage": "Build fcore:24.04 (docker-init.sh)",
      "docker.guideTitle": "Security & Runtime Notes",
      "docker.note1": "Default mode runs without --privileged using narrowed capabilities (SYS_ADMIN, NET_ADMIN, /dev/net/tun, loop).",
      "docker.note2": "On AppArmor-enabled hosts, FIRMAE_DOCKER_APPARMOR=unconfined may be needed.",
      "docker.note3": "On Windows, make sure Docker Desktop WSL2 integration is enabled.",
      "docker.containers": "FirmAE Containers",
      "docker.colName": "Name",
      "docker.colImage": "Image",
      "docker.colState": "State",
      "docker.noContainers": "No running or stopped FirmAE containers.",
      "cfg.title": "FirmAE Configuration (firmae.config)",
      "cfg.subtitle": "Safely toggle the 5 arbitration techniques and adjust timeout values.",
      "cfg.save": "Save Settings",
      "cfg.arbitrations": "Arbitration Techniques",
      "cfg.bootDesc": "Boot arbitration — automatically resolves init and boot failures.",
      "cfg.netDesc": "Network arbitration — infers guest network interfaces, IPs, and bridges.",
      "cfg.nvramDesc": "NVRAM arbitration — emulates default/missing NVRAM keys via libnvram.",
      "cfg.kernelDesc": "Kernel arbitration — uses compatible kernel (vmlinux.4) and syscall hooks.",
      "cfg.etcDesc": "Extra arbitrations — extended timeouts (360s) and additional fixes.",
      "cfg.timeouts": "Timeouts & Database",
      "cfg.timeoutLabel": "TIMEOUT (seconds)",
      "cfg.timeoutHint": "Initial network inference emulation timeout.",
      "cfg.checkTimeoutLabel": "CHECK_TIMEOUT (seconds)",
      "cfg.checkTimeoutHint": "Emulation verification (check_emulation) timeout.",
      "cfg.psqlLabel": "PSQL_IP (Local mode)",
      "cfg.psqlHint": "PostgreSQL host address (default: 127.0.0.1; Docker mode uses 172.17.0.1).",
      "toast.saved": "firmae.config saved",
      "toast.uploaded": "Firmware uploaded: ",
      "toast.deleted": "Firmware deleted: ",
      "toast.copied": "Console output copied to clipboard",
      "toast.jobStarted": "Job started",
      "toast.jobStopped": "Stop signal sent",
      "confirm.deleteFw": "Are you sure you want to delete this firmware file?",
      "env.platform": "OS / Runtime",
      "env.privilege": "Privilege (Root / WSL)",
      "env.binaries": "Kernels & Binaries (binaries/)",
      "env.hwmock": "Hardware Mock Library (libhwmock)",
      "env.docker": "Docker Daemon & fcore Image",
      "env.ok": "Ready",
      "env.missing": "Missing",
      "env.warn": "Attention",
    },
  };

  // ------------------------------------------------------------------ state
  const state = {
    lang: localStorage.getItem("firmae_gui_lang") || "tr",
    activeTab: "dashboard",
    status: null,
    firmwares: [],
    hwmockConfigs: [],
    scratch: [],
    hwreport: null,
    jobs: [],
    selectedRunner: "local",
    selectedMode: "check",
    activeJobId: null,
    activeJob: null,
    consoleLines: [],
    sse: null,
    inspectedItem: null,
    activeLogContent: "",
    activeLogName: "",
  };

  function t(key) {
    return (I18N[state.lang] && I18N[state.lang][key]) || I18N.en[key] || key;
  }

  function applyI18n() {
    document.documentElement.lang = state.lang;
    document.querySelectorAll("[data-i18n]").forEach((el) => {
      el.textContent = t(el.dataset.i18n);
    });
    document.querySelectorAll("[data-i18n-placeholder]").forEach((el) => {
      el.placeholder = t(el.dataset.i18nPlaceholder);
    });
    document.querySelectorAll(".lang-btn").forEach((b) => {
      b.classList.toggle("active", b.dataset.lang === state.lang);
    });
    const navKey = `nav.${state.activeTab}`;
    document.getElementById("pageTitle").textContent = t(navKey);
    updateModeHint();
    updateRunnerHint();
    if (state.status) {
      renderDashboard();
      renderGuideReadiness();
    }
    if (state.scratch) renderEmulationsTable();
    if (state.hwreport) renderHwReport();
  }

  // ------------------------------------------------------------------ helpers
  function toast(msg, kind = "info") {
    const stack = document.getElementById("toastStack");
    const div = document.createElement("div");
    div.className = `toast ${kind}`;
    div.textContent = msg;
    stack.appendChild(div);
    setTimeout(() => div.remove(), 3800);
  }

  function formatBytes(n) {
    if (n == null || isNaN(n)) return "0 B";
    const units = ["B", "KB", "MB", "GB"];
    let idx = 0;
    let v = Number(n);
    while (v >= 1024 && idx < units.length - 1) {
      v /= 1024;
      idx++;
    }
    return `${v.toFixed(idx === 0 ? 0 : 1)} ${units[idx]}`;
  }

  function el(tag, attrs = {}, children = []) {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (k === "class") node.className = v;
      else if (k === "text") node.textContent = v;
      else if (k.startsWith("on") && typeof v === "function") {
        node.addEventListener(k.slice(2), v);
      } else if (v !== null && v !== undefined) {
        node.setAttribute(k, String(v));
      }
    }
    for (const ch of Array.isArray(children) ? children : [children]) {
      if (ch == null) continue;
      node.appendChild(typeof ch === "string" ? document.createTextNode(ch) : ch);
    }
    return node;
  }

  async function api(path, options = {}) {
    const headers = Object.assign({}, options.headers || {});
    const method = (options.method || "GET").toUpperCase();
    if (method !== "GET" && method !== "HEAD") {
      headers["X-FirmAE-Token"] = CSRF_TOKEN;
      if (options.body && typeof options.body === "object" && !(options.body instanceof Blob)) {
        headers["Content-Type"] = "application/json";
        options.body = JSON.stringify(options.body);
      }
    }
    const res = await fetch(path, Object.assign({}, options, { headers }));
    let data = {};
    try {
      data = await res.json();
    } catch (_) {
      data = {};
    }
    if (!res.ok) {
      throw new Error(data.error || `HTTP ${res.status}`);
    }
    return data;
  }

  function hwStatusPillClass(st) {
    switch (st) {
      case "failing": return "pill-rose";
      case "unsupported": return "pill-amber";
      case "mocked": return "pill-violet";
      case "covered": return "pill-green";
      case "referenced": return "pill-cyan";
      default: return "pill-muted";
    }
  }

  function jobStatusPill(status) {
    const map = {
      running: ["pill-cyan", t("console.running")],
      succeeded: ["pill-green", t("console.succeeded")],
      failed: ["pill-rose", t("console.failed")],
      stopped: ["pill-amber", t("console.stopped")],
    };
    const [cls, label] = map[status] || ["pill-muted", status || t("console.idle")];
    return el("span", { class: `pill ${cls}`, text: label });
  }

  // ------------------------------------------------------------------ navigation
  function switchTab(tabName) {
    state.activeTab = tabName;
    document.querySelectorAll(".nav-item").forEach((b) => {
      b.classList.toggle("active", b.dataset.tab === tabName);
    });
    document.querySelectorAll(".tab-panel").forEach((p) => {
      p.classList.toggle("active", p.id === `tab-${tabName}`);
    });
    document.getElementById("pageTitle").textContent = t(`nav.${tabName}`);

    if (tabName === "emulations") loadScratch();
    else if (tabName === "hwreport") loadHwReport();
    else if (tabName === "docker") loadDocker();
    else if (tabName === "settings") loadConfig();
    else if (tabName === "run") {
      loadFirmwares();
      loadJobs();
    }
  }

  // ------------------------------------------------------------------ data loaders
  async function loadAll() {
    await Promise.allSettled([
      loadStatus(),
      loadFirmwares(),
      loadScratch(),
      loadJobs(),
      loadConfig(),
    ]);
  }

  async function loadStatus() {
    try {
      const data = await api("/api/status");
      state.status = data;
      document.getElementById("guiVersion").textContent = data.version || "1.0.0";
      document.getElementById("workspaceChip").textContent = data.env?.root || "";

      const activeBadge = document.getElementById("navActiveJobs");
      const active = data.counts?.active_jobs || 0;
      activeBadge.textContent = String(active);
      activeBadge.classList.toggle("hidden", active === 0);

      document.getElementById("navScratchCount").textContent = String(data.counts?.scratch || 0);

      // Sidebar mini indicator
      const mini = document.getElementById("sidebarEnvStatus");
      mini.innerHTML = "";
      const ready = Boolean(data.binaries?.has_kernels || data.docker?.daemon_running);
      mini.appendChild(el("span", { class: `dot ${ready ? "dot-green" : "dot-amber"}` }));
      const label = data.env?.is_wsl
        ? "WSL2 Linux"
        : data.env?.is_windows
        ? "Windows" + (data.env?.has_wsl ? " + WSL2" : "")
        : data.env?.os || "Linux";
      mini.appendChild(el("span", { text: label }));

      // Populate WSL distro dropdown on Windows
      const wslWrap = document.getElementById("wslDistroWrap");
      const wslSel = document.getElementById("optWslDistro");
      if (data.env?.is_windows && data.env?.wsl_distros?.length) {
        wslWrap.classList.remove("hidden");
        const prev = wslSel.value;
        wslSel.innerHTML = "";
        data.env.wsl_distros.forEach((d) => {
          wslSel.appendChild(el("option", { value: d, text: d }));
        });
        if (prev && data.env.wsl_distros.includes(prev)) wslSel.value = prev;
      } else {
        wslWrap.classList.add("hidden");
      }

      updateRunnerHint();
      renderDashboard();
      renderGuideReadiness();
      renderDocker(data.docker);
    } catch (e) {
      toast(e.message, "err");
    }
  }

  async function loadFirmwares() {
    try {
      const data = await api("/api/firmwares");
      state.firmwares = data.firmwares || [];
      state.hwmockConfigs = data.hwmock_configs || [];
      renderFirmwareSelect();
    } catch (e) {
      toast(e.message, "err");
    }
  }

  async function loadScratch() {
    try {
      const data = await api("/api/scratch");
      state.scratch = data.items || [];
      document.getElementById("navScratchCount").textContent = String(state.scratch.length);
      renderEmulationsTable();
      renderDashboardScratch();
    } catch (e) {
      toast(e.message, "err");
    }
  }

  async function loadHwReport() {
    try {
      state.hwreport = await api("/api/hwreport");
      renderHwReport();
    } catch (e) {
      toast(e.message, "err");
    }
  }

  async function loadDocker() {
    try {
      const data = await api("/api/docker");
      renderDocker(data.docker);
    } catch (e) {
      toast(e.message, "err");
    }
  }

  async function loadConfig() {
    try {
      const data = await api("/api/config");
      const cfg = data.config;
      if (!cfg) return;
      document.getElementById("cfgBoot").checked = Boolean(cfg.FIRMAE_BOOT);
      document.getElementById("cfgNet").checked = Boolean(cfg.FIRMAE_NET);
      document.getElementById("cfgNvram").checked = Boolean(cfg.FIRMAE_NVRAM);
      document.getElementById("cfgKernel").checked = Boolean(cfg.FIRMAE_KERNEL);
      document.getElementById("cfgEtc").checked = Boolean(cfg.FIRMAE_ETC);
      document.getElementById("cfgTimeout").value = cfg.TIMEOUT;
      document.getElementById("cfgCheckTimeout").value = cfg.CHECK_TIMEOUT;
      document.getElementById("cfgPsqlIp").value = cfg.PSQL_IP || "127.0.0.1";
    } catch (e) {
      toast(e.message, "err");
    }
  }

  async function loadJobs() {
    try {
      const data = await api("/api/jobs");
      state.jobs = data.jobs || [];
      renderJobSelector();
      renderDashboardJobs();
    } catch (e) {
      toast(e.message, "err");
    }
  }

  // ------------------------------------------------------------------ Dashboard rendering
  function renderDashboard() {
    const d = state.status;
    if (!d) return;
    document.getElementById("kpiFirmwares").textContent = String(d.counts?.firmwares ?? 0);
    document.getElementById("kpiScratch").textContent = String(d.counts?.scratch ?? 0);
    document.getElementById("kpiWeb").textContent = String(d.counts?.web_reachable ?? 0);
    document.getElementById("kpiJobs").textContent = String(d.counts?.active_jobs ?? 0);

    const list = document.getElementById("envChecklist");
    list.innerHTML = "";

    const env = d.env || {};
    const bins = d.binaries || {};
    const dock = d.docker || {};

    const rows = [
      {
        title: t("env.platform"),
        sub: `${env.os || "?"}${env.is_wsl ? " (WSL2)" : ""} · Python ${env.python || "?"}`,
        ok: true,
        badge: t("env.ok"),
        cls: "pill-green",
      },
      {
        title: t("env.privilege"),
        sub: env.is_windows
          ? env.has_wsl
            ? `WSL2: ${(env.wsl_distros || []).join(", ") || "ready"}`
            : "WSL2 not found"
          : env.is_root
          ? "root (UID 0)"
          : env.sudo_nopasswd
          ? "sudo -n OK"
          : "non-root (sudo password required)",
        cls: env.is_root || env.sudo_nopasswd || env.has_wsl ? "pill-green" : "pill-amber",
        badge: env.is_root || env.sudo_nopasswd || env.has_wsl ? t("env.ok") : t("env.warn"),
      },
      {
        title: t("env.binaries"),
        sub: bins.has_kernels
          ? `${bins.count} files (kernels present)`
          : "Run ./download.sh to download kernels & binaries",
        cls: bins.has_kernels ? "pill-green" : "pill-amber",
        badge: bins.has_kernels ? t("env.ok") : t("env.missing"),
      },
      {
        title: t("env.hwmock"),
        sub: bins.has_hwmock
          ? `Arch: ${(bins.hwmock_archs || []).join(", ")}`
          : "Optional — make -C sources/libhwmock install",
        cls: bins.has_hwmock ? "pill-violet" : "pill-muted",
        badge: bins.has_hwmock ? t("env.ok") : "Opt-in",
      },
      {
        title: t("env.docker"),
        sub: dock.daemon_running
          ? dock.image_ready
            ? `Daemon OK · ${dock.image_name}`
            : "Daemon OK · fcore:24.04 not built yet"
          : dock.error || "Docker unavailable",
        cls: dock.daemon_running && dock.image_ready ? "pill-green" : dock.daemon_running ? "pill-amber" : "pill-muted",
        badge: dock.daemon_running && dock.image_ready ? t("env.ok") : dock.daemon_running ? t("env.warn") : t("env.missing"),
      },
    ];

    rows.forEach((r) => {
      list.appendChild(
        el("div", { class: "check-row" }, [
          el("div", { class: "check-row-left" }, [
            el("strong", { text: r.title }),
            el("small", { text: r.sub }),
          ]),
          el("span", { class: `pill ${r.cls}`, text: r.badge }),
        ])
      );
    });

    renderDashboardScratch();
    renderDashboardJobs();
  }

  function renderGuideReadiness() {
    const d = state.status;
    if (!d) return;
    const bar = document.getElementById("guideLiveBar");
    if (!bar) return;
    bar.innerHTML = "";

    const envReady = Boolean(d.binaries?.has_kernels || (d.docker?.daemon_running && d.docker?.image_ready));
    const fwReady = (d.counts?.firmwares || 0) > 0;
    const ranOnce = (d.counts?.scratch || 0) > 0;

    const s1 = document.getElementById("guideStep1Badge");
    if (s1) {
      s1.className = `pill ${envReady ? "pill-green" : "pill-amber"}`;
      s1.textContent = envReady ? t("guide.stepDone") : t("guide.stepTodo");
    }
    const s2 = document.getElementById("guideStep2Badge");
    if (s2) {
      s2.className = `pill ${fwReady ? "pill-green" : "pill-amber"}`;
      s2.textContent = fwReady ? `${d.counts.firmwares} ${t("guide.stepDone")}` : t("guide.stepTodo");
    }

    const chips = [
      { ok: envReady, text: `1. ${t("guide.s1Title")}` },
      { ok: fwReady, text: `2. ${t("guide.s2Title")}` },
      { ok: ranOnce, text: `3. ${t("guide.s3Title")}` },
    ];
    chips.forEach((c) => {
      bar.appendChild(
        el("span", {
          class: `pill ${c.ok ? "pill-green" : "pill-muted"}`,
          text: `${c.ok ? "✓" : "○"} ${c.text}`,
        })
      );
    });
  }

  function renderDashboardJobs() {
    const wrap = document.getElementById("dashJobsList");
    wrap.innerHTML = "";
    const recent = state.jobs.slice(0, 5);
    if (!recent.length) {
      wrap.appendChild(el("div", { class: "empty-cell", text: t("common.none") }));
      return;
    }
    recent.forEach((j) => {
      const row = el(
        "div",
        {
          class: "job-row",
          onclick: () => {
            switchTab("run");
            selectJob(j.id);
          },
        },
        [
          el("div", { class: "check-row-left" }, [
            el("strong", { text: j.label }),
            el("small", { class: "mono", text: `${j.id} · ${j.duration_s}s${j.iid ? ` · IID #${j.iid}` : ""}` }),
          ]),
          jobStatusPill(j.status),
        ]
      );
      wrap.appendChild(row);
    });
  }

  function renderHwSummaryPill(hp) {
    if (!hp || hp.state === "missing") {
      return el("span", { class: "pill pill-muted", text: "—" });
    }
    if (hp.state === "invalid") {
      return el("span", { class: "pill pill-amber", text: "invalid" });
    }
    if (hp.failing?.length) {
      return el("span", { class: "pill pill-rose", text: `failing: ${hp.failing.join(", ")}` });
    }
    if (hp.unsupported?.length) {
      return el("span", { class: "pill pill-amber", text: `unsupported: ${hp.unsupported.join(", ")}` });
    }
    if (hp.mocked?.length) {
      return el("span", { class: "pill pill-violet", text: `mocked: ${hp.mocked.join(", ")}` });
    }
    return el("span", { class: "pill pill-green", text: "ok" });
  }

  function renderDashboardScratch() {
    const body = document.getElementById("dashScratchBody");
    body.innerHTML = "";
    const recent = state.scratch.slice(0, 6);
    if (!recent.length) {
      body.appendChild(el("tr", {}, el("td", { colspan: "7", class: "empty-cell", text: t("common.none") })));
      return;
    }
    recent.forEach((item) => {
      body.appendChild(
        el("tr", {}, [
          el("td", { class: "mono", text: `#${item.iid}` }),
          el("td", { text: item.brand || "—" }),
          el("td", { class: "mono", text: item.name || "—" }),
          el("td", {}, el("span", { class: "pill pill-blue", text: item.architecture })),
          el("td", {}, [
            el("span", {
              class: `pill ${item.web ? "pill-green" : item.ping ? "pill-amber" : "pill-rose"}`,
              text: item.web ? "Web OK" : item.ping ? "Ping only" : "Unreachable",
            }),
          ]),
          el("td", {}, renderHwSummaryPill(item.hw_profile)),
          el(
            "td",
            {},
            el("button", {
              class: "btn btn-ghost btn-sm",
              text: t("common.inspect"),
              onclick: () => {
                switchTab("emulations");
                inspectIid(item.iid);
              },
            })
          ),
        ])
      );
    });
  }

  // ------------------------------------------------------------------ Run & Console
  function renderFirmwareSelect() {
    const sel = document.getElementById("firmwareSelect");
    const prev = sel.value;
    sel.innerHTML = "";
    if (!state.firmwares.length) {
      sel.appendChild(el("option", { value: "", text: t("run.noFirmwares") }));
    } else {
      state.firmwares.forEach((fw) => {
        sel.appendChild(
          el("option", {
            value: fw.path,
            text: `${fw.path} (${formatBytes(fw.size)})`,
          })
        );
      });
      if (prev && state.firmwares.some((f) => f.path === prev)) {
        sel.value = prev;
      }
    }

    const confSel = document.getElementById("optHwmockConf");
    confSel.innerHTML = "";
    confSel.appendChild(el("option", { value: "", text: t("run.defaultConf") }));
    state.hwmockConfigs.forEach((c) => {
      confSel.appendChild(el("option", { value: c, text: c }));
    });
  }

  function updateModeHint() {
    document.getElementById("modeHint").textContent = t(`mode.${state.selectedMode}`);
    const bootBtn = document.querySelector('.mode-pill[data-mode="boot"]');
    if (bootBtn) {
      const disableBoot = state.selectedRunner === "docker";
      bootBtn.disabled = disableBoot;
      if (disableBoot && state.selectedMode === "boot") {
        setSelectedMode("check");
      }
    }
  }

  function updateRunnerHint() {
    const hint = document.getElementById("runnerHint");
    const dockerOpts = document.getElementById("dockerOptsGroup");
    dockerOpts.classList.toggle("hidden", state.selectedRunner !== "docker");

    if (state.selectedRunner === "docker") {
      hint.textContent = t("runnerHint.docker");
      return;
    }
    const env = state.status?.env;
    if (!env) {
      hint.textContent = "";
      return;
    }
    if (env.is_windows) hint.textContent = t("runnerHint.localWin");
    else if (env.is_root) hint.textContent = t("runnerHint.localRoot");
    else hint.textContent = t("runnerHint.localSudo");
  }

  function setSelectedMode(mode) {
    state.selectedMode = mode;
    document.querySelectorAll(".mode-pill").forEach((b) => {
      b.classList.toggle("active", b.dataset.mode === mode);
    });
    updateModeHint();
  }

  function setSelectedRunner(runner) {
    state.selectedRunner = runner;
    document.querySelectorAll("#runnerToggle .seg-btn").forEach((b) => {
      b.classList.toggle("active", b.dataset.runner === runner);
    });
    updateRunnerHint();
    updateModeHint();
  }

  async function uploadFirmwareFile(file) {
    if (!file) return;
    const wrap = document.getElementById("uploadProgressWrap");
    const fill = document.getElementById("uploadProgressFill");
    const txt = document.getElementById("uploadProgressText");
    wrap.classList.remove("hidden");
    fill.style.width = "0%";
    txt.textContent = "0%";

    const brand = document.getElementById("brandInput").value.trim();

    await new Promise((resolve, reject) => {
      const xhr = new XMLHttpRequest();
      xhr.open("POST", "/api/firmwares/upload");
      xhr.setRequestHeader("X-FirmAE-Token", CSRF_TOKEN);
      xhr.setRequestHeader("X-Firmware-Filename", encodeURIComponent(file.name));
      if (brand && brand !== "auto") {
        xhr.setRequestHeader("X-Firmware-Brand", brand);
      }
      xhr.upload.onprogress = (ev) => {
        if (ev.lengthComputable) {
          const pct = Math.round((ev.loaded / ev.total) * 100);
          fill.style.width = `${pct}%`;
          txt.textContent = `${pct}%`;
        }
      };
      xhr.onload = () => {
        try {
          const data = JSON.parse(xhr.responseText || "{}");
          if (xhr.status >= 200 && xhr.status < 300) {
            resolve(data);
          } else {
            reject(new Error(data.error || `Upload failed (${xhr.status})`));
          }
        } catch (err) {
          reject(err);
        }
      };
      xhr.onerror = () => reject(new Error("Network error during upload"));
      xhr.send(file);
    })
      .then(async (res) => {
        toast(t("toast.uploaded") + res.path, "ok");
        await loadFirmwares();
        document.getElementById("firmwareSelect").value = res.path;
        loadStatus();
      })
      .catch((err) => {
        toast(err.message, "err");
      })
      .finally(() => {
        setTimeout(() => wrap.classList.add("hidden"), 700);
      });
  }

  function renderJobSelector() {
    const sel = document.getElementById("jobSelector");
    sel.innerHTML = "";
    if (!state.jobs.length) {
      sel.appendChild(el("option", { value: "", text: t("console.noJobs") }));
      return;
    }
    state.jobs.forEach((j) => {
      sel.appendChild(el("option", { value: j.id, text: `[${j.status}] ${j.label}` }));
    });
    if (state.activeJobId && state.jobs.some((j) => j.id === state.activeJobId)) {
      sel.value = state.activeJobId;
    }
  }

  function closeSse() {
    if (state.sse) {
      state.sse.close();
      state.sse = null;
    }
  }

  function updateConsoleHeader(job) {
    state.activeJob = job;
    const pill = document.getElementById("jobStatusPill");
    const exitEl = document.getElementById("jobExitInfo");
    const durEl = document.getElementById("jobDurationInfo");
    const stopBtn = document.getElementById("btnStopJob");
    const iidBtn = document.getElementById("btnInspectJobIid");

    if (!job) {
      pill.className = "pill pill-muted";
      pill.textContent = t("console.idle");
      exitEl.classList.add("hidden");
      durEl.classList.add("hidden");
      stopBtn.classList.add("hidden");
      iidBtn.classList.add("hidden");
      updateStepper(null);
      return;
    }

    const statusCls = {
      running: "pill-cyan",
      succeeded: "pill-green",
      failed: "pill-rose",
      stopped: "pill-amber",
    }[job.status] || "pill-muted";
    pill.className = `pill ${statusCls}`;
    pill.textContent = t(`console.${job.status}`) || job.status;

    stopBtn.classList.toggle("hidden", job.status !== "running");
    if (job.iid) {
      iidBtn.classList.remove("hidden");
      iidBtn.textContent = `${t("console.inspectIid")} #${job.iid}`;
    } else {
      iidBtn.classList.add("hidden");
    }

    durEl.classList.remove("hidden");
    durEl.textContent = `⏱ ${job.duration_s}s`;

    if (job.exit_info) {
      exitEl.classList.remove("hidden");
      const desc = state.lang === "tr" ? job.exit_info.tr : job.exit_info.en;
      exitEl.textContent = `Exit ${job.exit_info.code} (${job.exit_info.name}): ${desc}`;
    } else {
      exitEl.classList.add("hidden");
    }

    updateStepper(job);
  }

  function updateStepper(job) {
    const order = ["extract", "arch", "image", "hwprofile", "network", "check"];
    document.querySelectorAll("#stageStepper .step").forEach((stepEl) => {
      stepEl.classList.remove("active", "done");
      if (!job) return;
      const st = stepEl.dataset.stage;
      const seen = job.stages_seen || [];
      if (job.status === "succeeded" && seen.includes(st)) {
        stepEl.classList.add("done");
      } else if (job.stage === st || (st === "check" && (job.stage === "analyze" || job.stage === "debug"))) {
        stepEl.classList.add(job.status === "running" ? "active" : "done");
      } else if (seen.includes(st)) {
        stepEl.classList.add("done");
      } else {
        const curIdx = order.indexOf(job.stage);
        const myIdx = order.indexOf(st);
        if (curIdx > myIdx && curIdx !== -1) {
          stepEl.classList.add("done");
        }
      }
    });
  }

  function classifyLogLine(entry) {
    if (entry.stream === "system") return "lv-sys";
    const txt = entry.text || "";
    if (/\[hw\]/i.test(txt)) return "lv-hw";
    if (/\[\+\]|true$|reachable|succeeded/i.test(txt)) return "lv-ok";
    if (/\[-\]|error|failed|fatal|traceback/i.test(txt)) return "lv-err";
    if (/\[!\]|warn/i.test(txt)) return "lv-warn";
    return "";
  }

  function renderConsoleLines() {
    const out = document.getElementById("consoleOutput");
    const filter = document.getElementById("consoleFilter").value.trim().toLowerCase();
    out.innerHTML = "";
    const lines = filter
      ? state.consoleLines.filter((l) => (l.text || "").toLowerCase().includes(filter))
      : state.consoleLines;

    if (!lines.length) {
      out.appendChild(el("div", { class: "terminal-empty", text: t("console.empty") }));
      return;
    }

    const frag = document.createDocumentFragment();
    lines.forEach((entry) => {
      frag.appendChild(
        el("div", { class: `log-line ${classifyLogLine(entry)}` }, [
          el("span", { class: "log-ts", text: entry.ts || "" }),
          el("span", { class: "log-text", text: entry.text || "" }),
        ])
      );
    });
    out.appendChild(frag);
    if (document.getElementById("autoScrollCheck").checked) {
      out.scrollTop = out.scrollHeight;
    }
  }

  function appendConsoleLine(entry) {
    state.consoleLines.push(entry);
    if (state.consoleLines.length > 5000) {
      state.consoleLines.shift();
    }
    const filter = document.getElementById("consoleFilter").value.trim().toLowerCase();
    if (filter && !(entry.text || "").toLowerCase().includes(filter)) return;

    const out = document.getElementById("consoleOutput");
    const empty = out.querySelector(".terminal-empty");
    if (empty) empty.remove();

    out.appendChild(
      el("div", { class: `log-line ${classifyLogLine(entry)}` }, [
        el("span", { class: "log-ts", text: entry.ts || "" }),
        el("span", { class: "log-text", text: entry.text || "" }),
      ])
    );
    if (document.getElementById("autoScrollCheck").checked) {
      out.scrollTop = out.scrollHeight;
    }
  }

  function selectJob(jobId) {
    closeSse();
    state.activeJobId = jobId;
    state.consoleLines = [];
    renderConsoleLines();
    if (!jobId) {
      updateConsoleHeader(null);
      return;
    }
    document.getElementById("jobSelector").value = jobId;

    const sse = new EventSource(`/api/jobs/${encodeURIComponent(jobId)}/stream`);
    state.sse = sse;

    sse.addEventListener("status", (ev) => {
      try {
        updateConsoleHeader(JSON.parse(ev.data));
      } catch (_) {}
    });

    sse.addEventListener("log", (ev) => {
      try {
        appendConsoleLine(JSON.parse(ev.data));
      } catch (_) {}
    });

    sse.addEventListener("done", (ev) => {
      try {
        updateConsoleHeader(JSON.parse(ev.data));
      } catch (_) {}
      closeSse();
      loadJobs();
      loadScratch();
      loadStatus();
    });

    sse.onerror = () => {
      // EventSource may close normally after done
      if (state.activeJob && state.activeJob.status !== "running") {
        closeSse();
      }
    };
  }

  // ------------------------------------------------------------------ Emulations & Inspector
  function renderEmulationsTable() {
    const body = document.getElementById("emuTableBody");
    body.innerHTML = "";
    const q = document.getElementById("emuSearch").value.trim().toLowerCase();
    const flt = document.getElementById("emuFilterWeb").value;

    const rows = state.scratch.filter((item) => {
      if (flt === "web" && !item.web) return false;
      if (flt === "fail" && item.web) return false;
      if (flt === "hwfail" && !(item.hw_profile?.failing?.length)) return false;
      if (q) {
        const hay = `${item.iid} ${item.brand} ${item.name} ${item.architecture} ${item.ip}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    if (!rows.length) {
      body.appendChild(el("tr", {}, el("td", { colspan: "9", class: "empty-cell", text: t("common.none") })));
      return;
    }

    rows.forEach((item) => {
      const addrCell = el("td", { class: "mono" });
      if (item.web_urls?.length) {
        item.web_urls.forEach((u, idx) => {
          if (idx > 0) addrCell.appendChild(document.createTextNode(" "));
          addrCell.appendChild(el("a", { href: u, target: "_blank", rel: "noopener noreferrer", class: "pill pill-cyan", text: u }));
        });
      } else {
        addrCell.textContent = item.ip || "—";
      }

      body.appendChild(
        el("tr", {}, [
          el("td", { class: "mono", text: `#${item.iid}` }),
          el("td", { text: item.brand || "—" }),
          el("td", { class: "mono", text: item.name || "—" }),
          el("td", {}, el("span", { class: "pill pill-blue", text: item.architecture })),
          addrCell,
          el("td", {}, el("span", { class: `pill ${item.ping ? "pill-green" : "pill-muted"}`, text: item.ping ? "true" : "false" })),
          el("td", {}, el("span", { class: `pill ${item.web ? "pill-green" : "pill-rose"}`, text: item.web ? "true" : "false" })),
          el("td", {}, renderHwSummaryPill(item.hw_profile)),
          el(
            "td",
            {},
            el("button", {
              class: "btn btn-ghost btn-sm",
              text: t("common.inspect"),
              onclick: () => inspectIid(item.iid),
            })
          ),
        ])
      );
    });
  }

  async function inspectIid(iid) {
    try {
      const data = await api(`/api/scratch/${encodeURIComponent(iid)}`);
      const item = data.item;
      state.inspectedItem = item;

      const card = document.getElementById("iidInspectorCard");
      card.classList.remove("hidden");
      document.getElementById("inspectorTitle").textContent = `IID #${item.iid} — ${item.name || "Firmware"}`;
      document.getElementById("inspectorSubtitle").textContent =
        `${item.brand || "unknown"} · ${item.architecture} · ${item.mtime || ""}`;

      // Badges
      const badges = document.getElementById("inspectorBadges");
      badges.innerHTML = "";
      badges.appendChild(el("span", { class: "pill pill-blue", text: `arch: ${item.architecture}` }));
      badges.appendChild(el("span", { class: `pill ${item.ping ? "pill-green" : "pill-muted"}`, text: `ping: ${item.ping}` }));
      badges.appendChild(el("span", { class: `pill ${item.web ? "pill-green" : "pill-rose"}`, text: `web: ${item.web}` }));
      if (item.ip) badges.appendChild(el("span", { class: "pill pill-muted mono", text: `ip: ${item.ip}` }));
      if (item.result) badges.appendChild(el("span", { class: "pill pill-amber", text: `result: ${item.result}` }));
      if (item.hwmock_enabled) badges.appendChild(el("span", { class: "pill pill-violet", text: "libhwmock active" }));

      // Web URLs / hostfwd
      const links = document.getElementById("inspectorLinks");
      links.innerHTML = "";
      if (item.web_urls?.length || item.hostfwd?.length) {
        links.classList.remove("hidden");
        (item.web_urls || []).forEach((u) => {
          links.appendChild(
            el("a", {
              href: u,
              target: "_blank",
              rel: "noopener noreferrer",
              class: "btn btn-accent btn-sm",
              text: `↗ ${u}`,
            })
          );
        });
        (item.hostfwd || []).forEach((h) => {
          links.appendChild(
            el("span", {
              class: "pill pill-muted mono",
              text: `${h.proto} guest:${h.guest_port} → 127.0.0.1:${h.host_port}`,
            })
          );
        });
      } else {
        links.classList.add("hidden");
      }

      // Timings
      const timings = document.getElementById("inspectorTimings");
      timings.innerHTML = "";
      const tEntries = Object.entries(item.timings || {});
      if (tEntries.length) {
        timings.classList.remove("hidden");
        tEntries.forEach(([k, v]) => {
          timings.appendChild(el("span", { class: "pill pill-muted mono", text: `${k}: ${v}s` }));
        });
      } else {
        timings.classList.add("hidden");
      }

      renderInspectorHw(item.hw_profile);
      renderInspectorLogs(item);
      card.scrollIntoView({ behavior: "smooth", block: "start" });
    } catch (e) {
      toast(e.message, "err");
    }
  }

  function renderInspectorHw(hp) {
    const bar = document.getElementById("hwSummaryBar");
    const grid = document.getElementById("hwPeripheralGrid");
    bar.innerHTML = "";
    grid.innerHTML = "";

    if (!hp || hp.state === "missing") {
      grid.appendChild(el("div", { class: "empty-cell", text: t("emu.noProfile") }));
      return;
    }
    if (hp.state !== "ok") {
      grid.appendChild(el("div", { class: "empty-cell", text: t("emu.invalidProfile") }));
      return;
    }

    Object.entries(hp.counts || {}).forEach(([st, cnt]) => {
      if (cnt > 0) {
        bar.appendChild(el("span", { class: `pill ${hwStatusPillClass(st)}`, text: `${st}: ${cnt}` }));
      }
    });
    if (hp.truncated) {
      bar.appendChild(el("span", { class: "pill pill-amber", text: `truncated (${(hp.limits_hit || []).join(", ")})` }));
    }

    const peripherals = hp.peripherals || {};
    Object.entries(hp.statuses || {}).forEach(([kind, st]) => {
      const detail = peripherals[kind] || {};
      const evidence = Array.isArray(detail.evidence) ? detail.evidence : [];
      const card = el("div", { class: "hw-card" }, [
        el("div", { class: "hw-card-top" }, [
          el("span", { class: "hw-card-name", text: kind }),
          el("span", { class: `pill ${hwStatusPillClass(st)}`, text: st }),
        ]),
      ]);
      if (detail.mechanism) {
        card.appendChild(el("div", { class: "field-hint", text: `FirmAE: ${detail.mechanism}` }));
      }
      if (evidence.length) {
        const evWrap = el("div", { class: "hw-evidence" });
        evidence.slice(0, 12).forEach((evStr) => {
          evWrap.appendChild(el("div", { text: `• ${evStr}` }));
        });
        card.appendChild(evWrap);
      }
      grid.appendChild(card);
    });
  }

  function renderInspectorLogs(item) {
    const list = document.getElementById("inspectorLogList");
    const pre = document.getElementById("activeLogPre");
    const nameEl = document.getElementById("activeLogName");
    list.innerHTML = "";
    pre.textContent = "";
    nameEl.textContent = "—";
    state.activeLogContent = "";
    state.activeLogName = "";

    const logs = item.logs || [];
    if (!logs.length) {
      list.appendChild(el("div", { class: "empty-cell", text: t("emu.noLogs") }));
      return;
    }

    logs.forEach((lg, idx) => {
      const btn = el(
        "button",
        {
          class: `log-file-btn ${idx === 0 ? "active" : ""}`,
          onclick: () => {
            list.querySelectorAll(".log-file-btn").forEach((b) => b.classList.remove("active"));
            btn.classList.add("active");
            loadScratchLog(item.iid, lg.name);
          },
        },
        [
          el("span", { text: lg.name }),
          el("small", { text: formatBytes(lg.size) }),
        ]
      );
      list.appendChild(btn);
    });
    loadScratchLog(item.iid, logs[0].name);
  }

  async function loadScratchLog(iid, filename) {
    const pre = document.getElementById("activeLogPre");
    const nameEl = document.getElementById("activeLogName");
    pre.textContent = t("status.loading");
    try {
      const data = await api(`/api/scratch/${encodeURIComponent(iid)}/logs/${encodeURIComponent(filename)}`);
      state.activeLogName = filename;
      state.activeLogContent = data.content || "";
      nameEl.textContent = `${filename} (${formatBytes(data.size)}${data.truncated ? " · tail" : ""})`;
      renderActiveLogContent();
    } catch (e) {
      pre.textContent = e.message;
    }
  }

  function renderActiveLogContent() {
    const pre = document.getElementById("activeLogPre");
    const q = document.getElementById("logSearchInput").value.trim().toLowerCase();
    if (!q) {
      pre.textContent = state.activeLogContent;
      return;
    }
    const filtered = state.activeLogContent
      .split("\n")
      .filter((line) => line.toLowerCase().includes(q))
      .join("\n");
    pre.textContent = filtered || "(no matches)";
  }

  // ------------------------------------------------------------------ Hardware Report
  function renderHwReport() {
    const r = state.hwreport;
    if (!r) return;
    const kpis = document.getElementById("hwrKpis");
    kpis.innerHTML = "";
    const cards = [
      { label: t("kpi.emulations"), val: r.total_runs, cls: "" },
      { label: t("kpi.webReachable"), val: r.web_reachable, cls: "accent-green" },
      { label: t("hwr.profileOk"), val: r.profile_ok, cls: "accent-cyan" },
      { label: t("hwr.profileMissing"), val: r.profile_missing + r.profile_invalid, cls: "accent-amber" },
    ];
    cards.forEach((c) => {
      kpis.appendChild(
        el("div", { class: `kpi-card ${c.cls}` }, [
          el("div", { class: "kpi-label", text: c.label }),
          el("div", { class: "kpi-value", text: String(c.val) }),
        ])
      );
    });

    const body = document.getElementById("hwrMatrixBody");
    body.innerHTML = "";
    const cols = ["failing", "unsupported", "mocked", "covered", "referenced", "not-referenced"];
    (r.peripherals || []).forEach((kind) => {
      const row = r.matrix?.[kind] || {};
      const cells = [el("td", { class: "mono", text: kind.toUpperCase() })];
      cols.forEach((st) => {
        const n = row[st] || 0;
        cells.push(
          el("td", {}, n > 0 ? el("span", { class: `pill ${hwStatusPillClass(st)}`, text: String(n) }) : el("span", { class: "text-dim", text: "0" }))
        );
      });
      body.appendChild(el("tr", {}, cells));
    });
  }

  function downloadBlob(filename, content, mime) {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  function exportHwReport(fmt) {
    const r = state.hwreport;
    if (!r) return;
    const cols = ["failing", "unsupported", "mocked", "covered", "referenced", "not-referenced"];
    if (fmt === "json") {
      downloadBlob("firmae-hwreport.json", JSON.stringify(r, null, 2), "application/json");
    } else if (fmt === "csv") {
      const lines = [["peripheral", ...cols].join(",")];
      (r.peripherals || []).forEach((k) => {
        const row = r.matrix?.[k] || {};
        lines.push([k, ...cols.map((c) => row[c] || 0)].join(","));
      });
      downloadBlob("firmae-hwreport.csv", lines.join("\n"), "text/csv");
    } else {
      const lines = [
        "# FirmAE Hardware Report",
        "",
        `Total runs: ${r.total_runs} | Web reachable: ${r.web_reachable} | Valid profiles: ${r.profile_ok}`,
        "",
        `| Peripheral | ${cols.join(" | ")} |`,
        `| --- | ${cols.map(() => "---:").join(" | ")} |`,
      ];
      (r.peripherals || []).forEach((k) => {
        const row = r.matrix?.[k] || {};
        lines.push(`| ${k} | ${cols.map((c) => row[c] || 0).join(" | ")} |`);
      });
      downloadBlob("firmae-hwreport.md", lines.join("\n"), "text/markdown");
    }
  }

  // ------------------------------------------------------------------ Docker
  function renderDocker(dock) {
    if (!dock) return;
    const list = document.getElementById("dockerStatusList");
    list.innerHTML = "";
    const rows = [
      {
        title: "Docker CLI",
        sub: dock.cli_installed ? "Installed" : "Not found in PATH",
        cls: dock.cli_installed ? "pill-green" : "pill-rose",
      },
      {
        title: "Docker Daemon",
        sub: dock.daemon_running ? "Running" : dock.error || "Stopped / unreachable",
        cls: dock.daemon_running ? "pill-green" : "pill-amber",
      },
      {
        title: "FirmAE Image (fcore)",
        sub: dock.image_ready ? dock.image_name : "Not built (run docker-init.sh)",
        cls: dock.image_ready ? "pill-green" : "pill-amber",
      },
      {
        title: "AppArmor",
        sub: dock.apparmor ? "Active (use FIRMAE_DOCKER_APPARMOR=unconfined)" : "Not confining",
        cls: dock.apparmor ? "pill-amber" : "pill-muted",
      },
    ];
    rows.forEach((r) => {
      list.appendChild(
        el("div", { class: "check-row" }, [
          el("div", { class: "check-row-left" }, [
            el("strong", { text: r.title }),
            el("small", { text: r.sub }),
          ]),
          el("span", { class: `pill ${r.cls}`, text: r.cls === "pill-green" ? "OK" : r.cls === "pill-rose" ? "NO" : "INFO" }),
        ])
      );
    });

    const body = document.getElementById("dockerContainersBody");
    body.innerHTML = "";
    const containers = dock.containers || [];
    if (!containers.length) {
      body.appendChild(el("tr", {}, el("td", { colspan: "5", class: "empty-cell", text: t("docker.noContainers") })));
      return;
    }
    containers.forEach((c) => {
      const acts = el("div", { class: "toolbar" }, [
        el("button", {
          class: "btn btn-ghost btn-sm",
          text: "Logs",
          onclick: () => viewContainerLogs(c.id),
        }),
        el("button", {
          class: "btn btn-ghost btn-sm",
          text: "Stop",
          onclick: () => doContainerAction(c.id, "stop"),
        }),
        el("button", {
          class: "btn btn-danger btn-sm",
          text: "Remove",
          onclick: () => doContainerAction(c.id, "remove"),
        }),
      ]);
      body.appendChild(
        el("tr", {}, [
          el("td", { class: "mono", text: c.id.slice(0, 12) }),
          el("td", { class: "mono", text: c.name }),
          el("td", { class: "mono", text: c.image }),
          el("td", {}, el("span", { class: `pill ${c.state === "running" ? "pill-green" : "pill-muted"}`, text: c.status || c.state })),
          el("td", {}, acts),
        ])
      );
    });
  }

  async function doContainerAction(cid, action) {
    try {
      await api(`/api/docker/containers/${encodeURIComponent(cid)}/${action}`, { method: "POST" });
      toast(`${cid}: ${action} OK`, "ok");
      loadDocker();
    } catch (e) {
      toast(e.message, "err");
    }
  }

  async function viewContainerLogs(cid) {
    try {
      const data = await api(`/api/docker/containers/${encodeURIComponent(cid)}/logs?tail=300`);
      const card = document.getElementById("dockerLogsCard");
      card.classList.remove("hidden");
      document.getElementById("dockerLogsTitle").textContent = `Logs: ${cid}`;
      document.getElementById("dockerLogsPre").textContent = data.logs || "(empty)";
      card.scrollIntoView({ behavior: "smooth" });
    } catch (e) {
      toast(e.message, "err");
    }
  }

  // ------------------------------------------------------------------ Event bindings
  function bindEvents() {
    document.querySelectorAll(".nav-item").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.dataset.tab));
    });

    document.querySelectorAll(".lang-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.lang = btn.dataset.lang;
        localStorage.setItem("firmae_gui_lang", state.lang);
        applyI18n();
      });
    });

    document.getElementById("btnRefreshAll").addEventListener("click", () => {
      loadAll();
      toast(t("common.refresh"), "info");
    });

    document.getElementById("btnQuickRun").addEventListener("click", () => switchTab("run"));
    document.getElementById("btnOpenGuide").addEventListener("click", () => switchTab("guide"));
    document.getElementById("btnGuideJumpRun").addEventListener("click", () => switchTab("run"));
    document.getElementById("btnGuideJumpDocker").addEventListener("click", () => switchTab("docker"));
    document.getElementById("btnGuideJumpEmu").addEventListener("click", () => switchTab("emulations"));
    document.getElementById("btnGuideTryCheck").addEventListener("click", () => {
      setSelectedMode("check");
      switchTab("run");
    });
    document.querySelectorAll(".btn-copy-cmd").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const target = document.getElementById(btn.dataset.copyTarget);
        if (!target) return;
        try {
          await navigator.clipboard.writeText(target.textContent.trim());
          toast(t("toast.cmdCopied"), "ok");
        } catch (_) {}
      });
    });
    document.getElementById("btnGoConsole").addEventListener("click", () => switchTab("run"));
    document.getElementById("btnGoEmulations").addEventListener("click", () => switchTab("emulations"));

    // Runner & mode toggles
    document.querySelectorAll("#runnerToggle .seg-btn").forEach((btn) => {
      btn.addEventListener("click", () => setSelectedRunner(btn.dataset.runner));
    });
    document.querySelectorAll("#modeGrid .mode-pill").forEach((btn) => {
      btn.addEventListener("click", () => setSelectedMode(btn.dataset.mode));
    });

    // Brand chips
    document.querySelectorAll("#brandChips .chip").forEach((chip) => {
      chip.addEventListener("click", () => {
        document.getElementById("brandInput").value = chip.dataset.brand;
      });
    });

    // Auto-fill guessed brand on firmware selection
    document.getElementById("firmwareSelect").addEventListener("change", (ev) => {
      const fw = state.firmwares.find((f) => f.path === ev.target.value);
      if (fw && fw.guessed_brand) {
        document.getElementById("brandInput").value = fw.guessed_brand;
      }
    });

    // Delete selected firmware
    document.getElementById("btnDeleteSelectedFw").addEventListener("click", async () => {
      const path = document.getElementById("firmwareSelect").value;
      if (!path) return;
      if (!window.confirm(`${t("confirm.deleteFw")}\n\n${path}`)) return;
      try {
        await api(`/api/firmwares?path=${encodeURIComponent(path)}`, { method: "DELETE" });
        toast(t("toast.deleted") + path, "ok");
        await loadFirmwares();
        loadStatus();
      } catch (e) {
        toast(e.message, "err");
      }
    });

    // Upload dropzone
    const dz = document.getElementById("uploadDropzone");
    const fileInput = document.getElementById("firmwareFileInput");
    dz.addEventListener("click", () => fileInput.click());
    fileInput.addEventListener("change", () => {
      if (fileInput.files?.[0]) uploadFirmwareFile(fileInput.files[0]);
      fileInput.value = "";
    });
    dz.addEventListener("dragover", (e) => {
      e.preventDefault();
      dz.classList.add("dragover");
    });
    dz.addEventListener("dragleave", () => dz.classList.remove("dragover"));
    dz.addEventListener("drop", (e) => {
      e.preventDefault();
      dz.classList.remove("dragover");
      if (e.dataTransfer?.files?.[0]) uploadFirmwareFile(e.dataTransfer.files[0]);
    });

    // hwmock toggle
    document.getElementById("optHwmock").addEventListener("change", (ev) => {
      document.getElementById("hwmockConfWrap").classList.toggle("hidden", !ev.target.checked);
    });

    // Run form submit
    document.getElementById("runForm").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const firmware = document.getElementById("firmwareSelect").value;
      if (!firmware) {
        toast(t("run.noFirmwares"), "err");
        return;
      }
      const payload = {
        runner: state.selectedRunner,
        mode: state.selectedMode,
        brand: document.getElementById("brandInput").value.trim() || "auto",
        firmware,
        hwprofile: document.getElementById("optHwprofile").checked,
        hwmock: document.getElementById("optHwmock").checked,
        hwmock_conf: document.getElementById("optHwmockConf").value,
        timeout_tar2db: document.getElementById("optToTar2db").value,
        timeout_image: document.getElementById("optToImage").value,
        timeout_network: document.getElementById("optToNetwork").value,
        timeout_hwprofile: document.getElementById("optToHwprofile").value,
        db_port: document.getElementById("optDbPort").value,
        docker_apparmor_unconfined: document.getElementById("optDockerApparmor").checked,
        docker_db_host: document.getElementById("optDockerDbHost").value,
        wsl_distro: document.getElementById("optWslDistro").value,
      };
      try {
        const res = await api("/api/jobs", { method: "POST", body: payload });
        toast(t("toast.jobStarted"), "ok");
        await loadJobs();
        selectJob(res.job.id);
        loadStatus();
      } catch (e) {
        toast(e.message, "err");
      }
    });

    // Console controls
    document.getElementById("jobSelector").addEventListener("change", (ev) => {
      selectJob(ev.target.value);
    });
    document.getElementById("consoleFilter").addEventListener("input", renderConsoleLines);
    document.getElementById("btnStopJob").addEventListener("click", async () => {
      if (!state.activeJobId) return;
      try {
        await api(`/api/jobs/${encodeURIComponent(state.activeJobId)}/stop`, { method: "POST" });
        toast(t("toast.jobStopped"), "info");
      } catch (e) {
        toast(e.message, "err");
      }
    });
    document.getElementById("btnInspectJobIid").addEventListener("click", () => {
      if (state.activeJob?.iid) {
        switchTab("emulations");
        inspectIid(state.activeJob.iid);
      }
    });
    document.getElementById("btnCopyConsole").addEventListener("click", async () => {
      const text = state.consoleLines.map((l) => `[${l.ts}] ${l.text}`).join("\n");
      try {
        await navigator.clipboard.writeText(text);
        toast(t("toast.copied"), "ok");
      } catch (_) {}
    });
    document.getElementById("btnDownloadConsole").addEventListener("click", () => {
      const text = state.consoleLines.map((l) => `[${l.ts}] ${l.text}`).join("\n");
      downloadBlob(`firmae-job-${state.activeJobId || "log"}.log`, text, "text/plain");
    });

    // Emulations search & inspector sub-tabs
    document.getElementById("emuSearch").addEventListener("input", renderEmulationsTable);
    document.getElementById("emuFilterWeb").addEventListener("change", renderEmulationsTable);
    document.getElementById("btnCloseInspector").addEventListener("click", () => {
      document.getElementById("iidInspectorCard").classList.add("hidden");
    });
    document.querySelectorAll("#inspectorSubTabs .sub-tab").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.querySelectorAll("#inspectorSubTabs .sub-tab").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        document.getElementById("inspectorPaneHw").classList.toggle("active", btn.dataset.subtab === "hw");
        document.getElementById("inspectorPaneLogs").classList.toggle("active", btn.dataset.subtab === "logs");
      });
    });
    document.getElementById("logSearchInput").addEventListener("input", renderActiveLogContent);
    document.getElementById("btnDownloadLog").addEventListener("click", () => {
      if (!state.activeLogName) return;
      downloadBlob(state.activeLogName, state.activeLogContent, "text/plain");
    });

    // HW Report exports
    document.getElementById("btnExportHwJson").addEventListener("click", () => exportHwReport("json"));
    document.getElementById("btnExportHwCsv").addEventListener("click", () => exportHwReport("csv"));
    document.getElementById("btnExportHwMd").addEventListener("click", () => exportHwReport("md"));

    // Docker actions
    document.getElementById("btnRefreshDocker").addEventListener("click", loadDocker);
    document.getElementById("btnCloseDockerLogs").addEventListener("click", () => {
      document.getElementById("dockerLogsCard").classList.add("hidden");
    });
    document.getElementById("btnBuildDocker").addEventListener("click", async () => {
      try {
        const res = await api("/api/docker/build", { method: "POST", body: {} });
        toast(t("toast.jobStarted"), "ok");
        switchTab("run");
        await loadJobs();
        selectJob(res.job.id);
      } catch (e) {
        toast(e.message, "err");
      }
    });

    // Settings save
    document.getElementById("btnSaveConfig").addEventListener("click", async () => {
      const payload = {
        FIRMAE_BOOT: document.getElementById("cfgBoot").checked,
        FIRMAE_NET: document.getElementById("cfgNet").checked,
        FIRMAE_NVRAM: document.getElementById("cfgNvram").checked,
        FIRMAE_KERNEL: document.getElementById("cfgKernel").checked,
        FIRMAE_ETC: document.getElementById("cfgEtc").checked,
        TIMEOUT: parseInt(document.getElementById("cfgTimeout").value, 10),
        CHECK_TIMEOUT: parseInt(document.getElementById("cfgCheckTimeout").value, 10),
        PSQL_IP: document.getElementById("cfgPsqlIp").value.trim(),
      };
      try {
        await api("/api/config", { method: "PUT", body: payload });
        toast(t("toast.saved"), "ok");
      } catch (e) {
        toast(e.message, "err");
      }
    });
  }

  // ------------------------------------------------------------------ init
  bindEvents();
  applyI18n();
  loadAll();
})();
