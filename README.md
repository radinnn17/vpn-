# راهنمای نصب و استفاده (Auto VPN Subscription)

این پروژه **اپ iOS نیست**. چون با حساب رایگان اپل نمی‌شود Network Extension ساخت، تونل VPN را اپ‌های آماده‌ی شما (NapsternetV و V2Box) می‌سازند. کار این پروژه این است که **خودکار سرورهای رایگان را پیدا، تست و رتبه‌بندی کند** و یک لینک اشتراک (subscription) بدهد که فقط یک بار در اپ اضافه می‌کنید.

## چه کاری انجام می‌شود

هر ۶ ساعت (GitHub Actions، رایگان):

1. چند منبع عمومی (`sources.json`) دانلود می‌شود. منبع خراب فقط رد می‌شود.
2. لینک‌های `vless` / `vmess` / `trojan` / `ss` پارس می‌شوند، ورودی‌های خراب و تکراری حذف می‌شوند.
3. اتصال TCP مستقیم به هر سرور تست می‌شود.
4. خود sing-box هر کانفیگ را بررسی می‌کند (`sing-box check`).
5. هر سرور **واقعاً** از داخل یک تونل sing-box تست می‌شود: کشور خروجی، زمان درخواست HTTPS، ۳ تکرار برای پایداری، و دانلود ۱ مگابایتی.
6. رتبه‌بندی و انتشار سه فایل اشتراک:
   - `auto.txt`: تعادل بین تأخیر، پایداری و سرعت (پیشنهاد من)
   - `fastest.txt`: کمترین تأخیر
   - `stable.txt`: بیشترین پایداری (با تاریخچه‌ی اجراهای قبلی)

نام هر سرور در اپ شبیه این است: `🇩🇪 DE · VLESS · 142ms · 8.5Mbps · auto`

## نصب (از روی گوشی، بدون Mac و Xcode)

۱. ریپوی Public بسازید.
۲. در Safari، Add file ← Upload files: فایل‌های `autovpn.py`، `sources.json`، `test_autovpn.py` و `README.md` را انتخاب و Commit کنید.
۳. فایل ورک‌فلو را دستی بسازید: Add file ← Create new file. در کادر نام دقیقاً `.github/workflows/update.yml` را تایپ کنید (با تایپ `/` پوشه‌ها خودکار ساخته می‌شوند). محتوای فایل `update.yml` را بچسبانید و Commit کنید.
۴. Settings ← Pages ← Source را روی **GitHub Actions** بگذارید.
۵. تب Actions ← `update-subscriptions` ← Run workflow.

بعد از موفقیت، لینک‌ها:

```
https://USERNAME.github.io/REPO/auto.txt
https://USERNAME.github.io/REPO/fastest.txt
https://USERNAME.github.io/REPO/stable.txt
```

## افزودن به اپ‌ها

نام منوها ممکن است در نسخه‌ها فرق کند.

- **V2Box:** تب Configs ← بخش Subscriptions ← علامت `+` ← لینک `auto.txt` را بچسبانید ← ذخیره ← Update.
- **NapsternetV:** بخش Config/Subscription ← افزودن اشتراک ← لینک را بچسبانید ← Update.

بعد از آن هر چند ساعت یک بار «Update subscription» بزنید تا لیست تازه شود. در هر دو اپ می‌توانید «تست تأخیر» داخل خود اپ را هم بزنید؛ آن عدد از **اینترنت خود شما** است و از عددهای این پروژه معتبرتر.

اگر github.io از اینترنت شما باز نمی‌شود، لینک را یک بار با VPN روشن اضافه کنید، یا فایل را از طریق گوشی دیگری کپی کنید.

## محدودیت‌های صادقانه

- همه‌ی اعداد (تأخیر، سرعت) از دیتاسنتر GitHub در آمریکا اندازه‌گیری می‌شوند، نه از گوشی شما. سرور «سالم» ممکن است برای شما کند یا فیلتر باشد.
- سرورهای رایگان عمومی می‌توانند ترافیک رمزنگاری‌نشده را ببینند. برای بانک، ایمیل و هر چیز حساس استفاده نکنید.
- کانفیگ‌های `allowInsecure` (TLS ناامن) به‌طور پیش‌فرض رد می‌شوند. با `--allow-insecure` می‌شود فعالشان کرد، پیشنهاد نمی‌شود.
- فقط VLESS، VMess، Trojan و Shadowsocks با انتقال TCP، WebSocket، gRPC، HTTPUpgrade، TLS و REALITY پشتیبانی می‌شوند. Hysteria2، TUIC، mKCP، XHTTP و پلاگین‌های SS رد می‌شوند (در `stats.json` شمرده می‌شوند).
- GitHub اگر ۶۰ روز هیچ فعالیتی در ریپو نباشد، اجرای زمان‌بندی‌شده را متوقف می‌کند. یک بار Run workflow بزنید تا ادامه یابد.
- منابع در `sources.json` را من فقط از صفحه‌ی خود ریپوها کپی کرده‌ام و از محیط خودم نتوانستم دانلود و بررسی‌شان کنم. کیفیت واقعی هر منبع بعد از اولین اجرا در `stats.json` (بخش `sources`) دیده می‌شود. منبع بد را `"enabled": false` کنید یا منبع جدید اضافه کنید.

## اگر اجرا شکست خورد

- **Install sing-box خطا داد:** نسخه در `update.yml` (متغیر `SING_BOX_VERSION`) را با آخرین نسخه‌ی پایدار از صفحه‌ی Releases پروژه‌ی SagerNet/sing-box عوض کنید.
- **«no working server found»:** در آن اجرا هیچ سرور سالمی پیدا نشده. خروجی قبلی دست‌نخورده می‌ماند. دوباره Run workflow بزنید یا منبع اضافه کنید.
- **خطای Pages:** مطمئن شوید Source روی GitHub Actions است و ریپو Public است.

## ساختار

```
autovpn.py        کل برنامه: پارس، دانلود منابع، تست واقعی با sing-box، رتبه‌بندی، انتشار
sources.json      فهرست منابع
test_autovpn.py   ۲۵ تست واحد
update.yml        ورک‌فلو (باید در .github/workflows/ باشد)
```

اجرای محلی (با sing-box نصب‌شده): `python autovpn.py run`
تست: `python -m unittest -v test_autovpn`
