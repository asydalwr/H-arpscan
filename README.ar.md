# H-arpscan (أداة فحص الشبكات عبر ARP لنظام Windows)

**H-arpscan** هو تطبيق مستقل واحترافي لنظام Windows 10 وWindows 11 (64-bit) يعمل كبديل متقدم لأداة `arp-scan` في Linux، مبني باستخدام **C# / .NET 10 / WPF (MVVM)** وتقنية **Npcap**.

يقوم البرنامج بإرسال طلبات ARP حقيقية على مستوى طبقة البيانات (Ethernet `0x0806`) واستقبال الردود وتحليلها مباشرة دون الاعتماد على أمر `ping` أو قراءة جدول ARP المؤقت، مع واجهة عربية وإنجليزية حديثة، وقاعدة بيانات OUI محلية، وسجل تاريخي في SQLite، وتقارير قابلة للتصدير.

---

## معلومات المطور والتواصل

- **المطور**: `asydalwr`
- **GitHub**: <https://github.com/asydalwr>
- **الهاتف / واتساب**: `+967776797221`
- **تيليجرام**: [@riv_m4](https://t.me/riv_m4)
- **إنستغرام**: [@riv.m4](https://instagram.com/riv.m4)
- **فيسبوك**: [riv.m4](https://facebook.com/riv.m4)

---

## المزايا الرئيسية

- **محرك ARP حقيقي عبر Npcap**: يبني إطارات Ethernet ARP Request حقيقية ويرسلها ويلتقط الردود عبر `wpcap.dll` مع مرشح BPF (`arp`) على مستوى النواة.
- **أداء سريع وواجهة لا تتجمد**: تنفيذ الفحص والاستقبال وحفظ SQLite بالكامل خارج خيط الواجهة، مع تجميع التحديثات وإعادة استخدام مخزن الحزم دون تخصيصات متكررة.
- **اكتشاف دقيق لبطاقات الشبكة**: يربط بطاقات Windows بمعرفات Npcap (`\Device\NPF_{GUID}`), ويميّز بين Ethernet وWi-Fi والمحولات الافتراضية وVPN وBluetooth، ويمنع اختيار المحولات غير المناسبة مع توضيح السبب.
- **حساب ذكي لنطاقات IPv4**: يدعم الاكتشاف التلقائي للشبكة المحلية، وإدخال CIDR يدويًا (من `/16` إلى `/32` بما في ذلك `/31` و`/32`)، ومدى عناوين IP، وعنوان IP مفرد.
- **كشف تعارض العناوين (IP Conflict)**: يسجل جميع عناوين MAC التي ترد على نفس عنوان IP بدل إخفائها، مع قياس زمن الاستجابة (RTT) بدقة.
- **التعرف على الشركة المصنعة (OUI)**: قاعدة OUI محلية مدمجة، وكشف العناوين العشوائية، ودعم استيراد ملفات OUI محليًا أو تحديثها من مصدر IEEE الرسمي عند طلب المستخدم.
- **حل أسماء الأجهزة اختياريًا**: دعم Reverse DNS (PTR) غير الهجومي والقابل للتعطيل.
- **السجل التاريخي والمقارنة**: حفظ عمليات الفحص محليًا في SQLite (`winsqlite3.dll`) ومقارنة آخر فحص بالفحص السابق لتمييز الأجهزة الجديدة والمختفية والمتغيرة.
- **التصدير والتقارير**: تصدير إلى **CSV** (يدعم العربية في Excel) و**JSON** وتقرير **HTML** منسق ونسخ للحافظة.
- **ثنائية اللغة والمظهر**: تبديل فوري بين العربية (RTL) والإنجليزية (LTR)، والوضع الداكن والفاتح.
- **واجهة CLI اختيارية**: أداة `h-arpscan-cli.exe` لتنفيذ عمليات الفحص المصرح بها وأتمتتها.

---

## المتطلبات والتثبيت

- **نظام التشغيل**: Windows 10 أو Windows 11 (معمارية 64-bit).
- **بيئة التشغيل**: .NET 10 Desktop Runtime (أو .NET 10 SDK للبناء من المصدر).
- **تعريف التقاط الحزم**: تثبيت **Npcap** من الموقع الرسمي <https://npcap.com/#download>.
  - **تنبيه ترخيص**: لا يقوم هذا المشروع بتضمين أو تثبيت Npcap بصمت احترامًا لشروط ترخيصه.

لتثبيت البرنامج مباشرة: شغّل ملف المثبت **`dist\installer\setup.exe`** *(ملاحظة: البناء المحلي يوقّع بشهادة ذاتية ما لم يُمرَّر `-CertThumbprint`، لذا قد يعرض Windows SmartScreen تحذيراً على الأجهزة الأخرى)*.

---

## البناء من المصدر والتشغيل

```powershell
dotnet restore WinArpExplorer.sln -p:Platform=x64
dotnet run --project tests\WinArpExplorer.Tests\WinArpExplorer.Tests.csproj -c Release -p:Platform=x64
dotnet build WinArpExplorer.sln -c Release -p:Platform=x64 --no-restore
```

### سطر الأوامر (`h-arpscan-cli.exe`)
```powershell
h-arpscan-cli --check-npcap
h-arpscan-cli --list-adapters
h-arpscan-cli --scan --timeout 1000 --retries 2 --rate 300 --strict-conflicts
h-arpscan-cli --scan --no-history --json-out scan.json --csv scan.csv --html report.html
h-arpscan-cli --about
```

---

## الترخيص

البرنامج مرخص بموجب رخصة MIT — راجع ملف [LICENSE](LICENSE). تعريف Npcap يتبع ترخيصه المستقل من <https://npcap.com/>.
