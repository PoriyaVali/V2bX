<div align="center">

# V2bX

**سرویس نود چندهسته‌ای برای پنل‌های Irboard و V2board**

A multi-core node server for Irboard and V2board panels

[![Release](https://img.shields.io/github/v/release/PoriyaVali/V2bX?color=blue&label=Release)](https://github.com/PoriyaVali/V2bX/releases)
[![Build](https://img.shields.io/github/actions/workflow/status/PoriyaVali/V2bX/release.yml?label=Build)](https://github.com/PoriyaVali/V2bX/actions)
[![License](https://img.shields.io/github/license/PoriyaVali/V2bX)](LICENSE)

[معرفی](#-معرفی) · [نصب](#-نصب) · [امکانات](#-امکانات) · [هسته و پروتکل](#-هسته-و-پروتکل) · [DNS هوشمند](#-dns-هوشمند) · [تنظیمات](#-تنظیمات) · [دستورها](#-دستورها) · [English](#-english)

</div>

---

<div dir="rtl">

## 📖 معرفی

این برنامه روی سرور نود نصب می‌شود، تنظیمات نود و فهرست کاربران را از پنل می‌گیرد و مصرف هر کاربر را به پنل گزارش می‌کند.

- **شش هسته در یک برنامه:** Xray، Sing، Mihomo، Hysteria2، mdns و TrustTunnel. هر نود روی هسته‌ای اجرا می‌شود که برای پروتکلش مناسب‌تر است و نودهای چند هسته کنار هم روی یک سرور کار می‌کنند.
- **آزموده با کلاینت واقعی:** هر نوعی از نود که فرم‌های Irboard می‌سازند، روی هر هسته‌ای که آن را سرویس می‌دهد، با کلاینت‌های Mihomo، sing-box و Xray آزموده می‌شود: اتصال، صورت‌حساب، حذف کاربر و محدودیت سرعت.
- **منشعب از** [wyx2685/V2bX](https://github.com/wyx2685/V2bX)، با هسته‌های به‌روز و منوی فارسی و انگلیسی.

## 🚀 نصب

### نصب سریع

این دستور را با دسترسی root اجرا کنید:

<div dir="ltr">

```bash
bash <(curl -Ls https://raw.githubusercontent.com/PoriyaVali/V2bX/dev_new/install.sh) setup
```

</div>

اگر V2bX از قبل نصب باشد، به‌روزرسانی می‌کند؛ وگرنه نصب کامل انجام می‌دهد و ویزارد تنظیم را باز می‌کند. ویزارد فقط چهار چیز می‌پرسد: آدرس پنل، کلید ارتباط (API Key)، شناسهٔ نود و هسته. نوع پروتکل، TLS و دامنه را خودش از پنل می‌خواند. جزئیات در [راهنمای ویزارد](docs/automated-setup.md).

### به‌روزرسانی و برگشت نسخه

<div dir="ltr">

```bash
v2bx update           # آخرین نسخه
v2bx update 1.12.3    # یک نسخهٔ مشخص، برای برگشت به عقب هم
```

</div>

- فایل‌های تنظیم و گواهی‌ها دست نمی‌خورند.
- سرویسِ روشن دوباره راه‌اندازی می‌شود و سرویسِ خاموش، خاموش می‌ماند.
- اگر دانلود ناقص باشد یا نسخه پیدا نشود، نسخهٔ نصب‌شده تغییری نمی‌کند.

### نصب دستی

<details>
<summary>گام‌به‌گام، بدون اسکریپت نصب</summary>

#### گام ۱: دانلود

فایل مناسب معماری سرور را از [صفحهٔ انتشارها](https://github.com/PoriyaVali/V2bX/releases/latest) بردارید:

| معماری (`uname -m`) | فایل |
|---|---|
| `x86_64` | `V2bX-linux-64.zip` |
| `aarch64` | `V2bX-linux-arm64-v8a.zip` |
| `armv7l` | `V2bX-linux-arm32-v7a.zip` |
| `riscv64` | `V2bX-linux-riscv64.zip` |
| `s390x` | `V2bX-linux-s390x.zip` |

<div dir="ltr">

```bash
mkdir -p /usr/local/V2bX /etc/V2bX
wget -O /tmp/V2bX.zip https://github.com/PoriyaVali/V2bX/releases/latest/download/V2bX-linux-64.zip
unzip -o /tmp/V2bX.zip -d /usr/local/V2bX
chmod +x /usr/local/V2bX/V2bX
ln -sf /usr/local/V2bX/V2bX /usr/bin/v2bx
```

</div>

#### گام ۲: فایل تنظیم

ساده‌ترین راه اجرای ویزارد است: `v2bx configure`. برای نوشتن دستی، این نمونه را در `/etc/V2bX/config.json` بگذارید و فایل‌های `sing_origin.json`، `dns.json` و `route.json` را از پوشهٔ [example](example/) به `/etc/V2bX` کپی کنید:

<div dir="ltr">

```json
{
  "Log": { "Level": "info" },
  "Cores": [
    { "Type": "sing", "OriginalPath": "/etc/V2bX/sing_origin.json" }
  ],
  "Nodes": [
    {
      "Core": "sing",
      "ApiHost": "https://panel.example.com",
      "ApiKey": "YOUR_PANEL_API_KEY",
      "NodeID": 1,
      "NodeType": "vless",
      "ListenIP": "0.0.0.0",
      "CertConfig": {
        "CertMode": "http",
        "CertDomain": "node.example.com",
        "CertFile": "/etc/V2bX/node.example.com.crt",
        "KeyFile": "/etc/V2bX/node.example.com.key"
      }
    }
  ]
}
```

</div>

#### گام ۳: سرویس systemd

<div dir="ltr">

```bash
cat > /etc/systemd/system/V2bX.service <<'EOF'
[Unit]
Description=V2bX Service
After=network.target nss-lookup.target

[Service]
User=root
WorkingDirectory=/usr/local/V2bX
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
ExecStart=/usr/local/V2bX/V2bX server -c /etc/V2bX/config.json
Restart=on-failure
RestartSec=5s
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now V2bX
```

</div>

#### گام ۴: بررسی

دستور `v2bx status` وضعیت سرویس و `v2bx log` گزارش آن را نشان می‌دهد. چون دستور `v2bx` همان باینری است، منو و همهٔ دستورها با پیوند گام ۱ در دسترس‌اند.

نودهای TrustTunnel به برنامهٔ endpoint جدا هم نیاز دارند که اسکریپت نصب خودش دانلود می‌کند.

</details>

### ساخت از سورس

<details>
<summary>با Go 1.27.1</summary>

<div dir="ltr">

```bash
git clone https://github.com/PoriyaVali/V2bX.git && cd V2bX
mkdir -p .dart_tool
python3 scripts/prepare_tls_dependencies.py --allow-download > .dart_tool/prepared.json
MODFILE=$(python3 -c 'import json; print(json.load(open(".dart_tool/prepared.json"))["audit_mod"])')
GOEXPERIMENT=jsonv2 go build -mod=readonly -modfile="$MODFILE" -v -o V2bX \
  -tags "sing xray hysteria2 with_quic with_grpc with_utls with_wireguard with_acme with_gvisor mdns trusttunnel mihomo" \
  -trimpath -ldflags "-s -w -buildid="
```

</div>

</details>

## ✨ امکانات

### کاربران و مصرف

- **صورت‌حساب دقیق:** مصرف هر کاربر به پنل گزارش می‌شود، حتی ترافیکی که درست پیش از حذف کاربر مصرف شده است.
- **قطع کاربر حذف‌شده:** اتصال‌های باز کاربری که پنل حذف می‌کند هم بسته می‌شود.
- **محدودیت سرعت** برای هر کاربر و هر نود، روی آپلود و دانلود.
- **محدودیت دستگاه و اتصال** برای هر کاربر، و گزارش دستگاه‌های آنلاین.
- **تغییر کاربران بدون قطع دیگران:** افزودن و حذف کاربر اتصال بقیه را قطع نمی‌کند.

### امنیت و فیلترینگ

- **قوانین پنل** (دامنه، آدرس، پورت و پروتکل مسدود) روی هر اتصال و هر بستهٔ UDP.
- **مسدودسازی آدرس‌های خصوصی:** کاربر به سرویس‌های خود سرور و شبکهٔ داخلی آن نمی‌رسد.
- **سایت پوششی:** کاوشگر یک سایت واقعی می‌بیند، نه خطای پروکسی. ([توضیحات](docs/censorship-countermeasures.md) · [امنیت سایت پوششی](docs/cover-site-security.md))
- **مسدودسازی کشور** با GeoIP روی هستهٔ Sing.
- **سپر حمله:** دفع خودکار فلود، مسدود کردن ربات‌های اسکنر، حمله‌های از کار انداختن سرور، و بستن خودکار پورت‌های بی‌استفاده. ([بخش سپر حمله](#️-سپر-حمله))

### شبکه و پایداری

- **گواهی TLS خودکار:** صدور و تمدید با HTTP یا DNS، و جایگزینی گواهی بدون قطع نود.
- **DNS هوشمند:** اگر UDP سرور بسته گم کند، پرس‌وجوهای DNS خودکار روی TCP می‌روند. ([بخش DNS هوشمند](#-dns-هوشمند))
- **بارگذاری دوبارهٔ خودکار** با تغییر فایل تنظیم.
- **مناسب شبکه‌های ضعیف**، با کنترل مصرف حافظه. ([توضیحات](docs/performance-stability.md))

### راه‌اندازی و نگهداری

- **ویزارد دوزبانه** که نوع نود را از پنل می‌خواند و هسته را خودش انتخاب می‌کند.
- **چند نود و چند هسته** در یک برنامه.
- **به‌روزرسانی امن:** نسخهٔ جدید فقط پس از دانلود و بررسی کامل جایگزین می‌شود.
- **خروجی metrics** به قالب Prometheus، به‌دلخواه.

## 🧩 هسته و پروتکل

### ۱. شش هسته در یک نگاه

| هسته | بر پایهٔ | پروتکل‌ها | ویزارد کِی انتخابش می‌کند |
|---|---|---|---|
| **Xray** | xray-core | VLESS · VMess · Trojan · Shadowsocks | XHTTP، mKCP، رمزنگاری VLESS، و VLESS یا Trojan روی TCP + TLS |
| **Sing** | sing-box | VLESS · VMess · Trojan · Shadowsocks · Hysteria · Hysteria2 · TUIC · AnyTLS | بیشتر نودها |
| **Mihomo** | mihomo | ۱۳ ورودی و ۷ سرویس قابل استفاده از راه درگاه TLS | پروتکل‌هایی که فقط Mihomo دارد |
| **Hysteria2** | سرور رسمی Hysteria2 | Hysteria2 | هیچ‌وقت؛ خودتان باید انتخابش کنید |
| **mdns** | MasterDnsVPN | تونل DNS | نودهای mdns |
| **TrustTunnel** | endpoint رسمی TrustTunnel، به‌صورت برنامهٔ جدا | TrustTunnel | نودهای TrustTunnel |

### ۲. انتخاب خودکار هسته

اگر در ویزارد هسته را روی `auto` بگذارید، این مسیر را می‌رود:

<div dir="ltr">

```mermaid
flowchart TD
    A([نوع نود در پنل]) --> B{پروتکل}
    B -->|HTTP · SOCKS5 · Mieru<br>ShadowQUIC · Sudoku · Snell| M[Mihomo]
    B -->|mdns| D[mdns]
    B -->|TrustTunnel| T[TrustTunnel]
    B -->|Hysteria · Hysteria2<br>TUIC · AnyTLS · Shadowsocks| S[Sing]
    B -->|VLESS · VMess · Trojan| C{شرایط نود}
    C -->|XHTTP · mKCP · رمزنگاری VLESS<br>یا TCP + TLS| X[Xray]
    C -->|بقیهٔ حالت‌ها<br>WS · gRPC · REALITY| S

    classDef xray fill:#1f6feb,stroke:#1f6feb,color:#fff
    classDef sing fill:#8250df,stroke:#8250df,color:#fff
    classDef mihomo fill:#bf8700,stroke:#bf8700,color:#fff
    classDef other fill:#1a7f37,stroke:#1a7f37,color:#fff
    class X xray
    class S sing
    class M mihomo
    class D,T other
```

</div>

اگر نودی را روی هسته‌ای بگذارید که آن را سرویس نمی‌دهد، ویزارد همان لحظه می‌گوید و هسته‌های ممکن را نام می‌برد.

### ۳. پروتکل‌ها در هر هسته

⭐ دارد و ویزارد خودکار همین را انتخاب می‌کند · ✅ دارد · ➖ ندارد

| پروتکل | Xray | Sing | Mihomo | Hysteria2 | mdns | TrustTunnel | شرط |
|---|:-:|:-:|:-:|:-:|:-:|:-:|---|
| **VLESS** | ✅ | ⭐ | ✅ | ➖ | ➖ | ➖ | جدول ۴ را ببینید |
| **VMess** | ✅ | ⭐ | ✅ | ➖ | ➖ | ➖ | جدول ۴ را ببینید |
| **Trojan** | ✅ | ⭐ | ✅ | ➖ | ➖ | ➖ | روی TCP + TLS ویزارد Xray را برمی‌دارد |
| **Shadowsocks** | ✅ | ⭐ | ➖ | ➖ | ➖ | ➖ | شامل Shadowsocks 2022 |
| **Hysteria2** | ➖ | ⭐ | ✅ | ✅ | ➖ | ➖ | |
| **Hysteria (v1)** | ➖ | ⭐ | ➖ | ➖ | ➖ | ➖ | |
| **TUIC** | ➖ | ⭐ | ✅ | ➖ | ➖ | ➖ | |
| **AnyTLS** | ➖ | ⭐ | ✅ | ➖ | ➖ | ➖ | |
| **HTTP · SOCKS5** | ➖ | ➖ | ⭐ | ➖ | ➖ | ➖ | نود مدیریت‌شده در Irboard |
| **Mieru** | ➖ | ➖ | ⭐ | ➖ | ➖ | ➖ | روی TCP یا UDP |
| **ShadowQUIC** | ➖ | ➖ | ⭐ | ➖ | ➖ | ➖ | برای HTTP/3 «UDP روی stream» را روشن کنید |
| **Sudoku** | ➖ | ➖ | ⭐ | ➖ | ➖ | ➖ | |
| **Snell** | ➖ | ➖ | ⭐ | ➖ | ➖ | ➖ | با ShadowTLS v3 |
| **TrustTunnel** | ➖ | ➖ | ✅ | ➖ | ➖ | ⭐ | [نکات TrustTunnel](#۷-نکات-trusttunnel) |
| **تونل DNS** | ➖ | ➖ | ➖ | ➖ | ⭐ | ➖ | [نکات mdns](#۶-نکات-mdns) |

### ۴. انتقال و امنیت برای VLESS و VMess

| انتقال یا امنیت | Xray | Sing | Mihomo |
|---|:-:|:-:|:-:|
| TCP | ✅ | ✅ | ✅ |
| WebSocket | ✅ | ✅ | ✅ |
| gRPC | ✅ | ✅ | ✅ |
| HTTPUpgrade | ✅ | ✅ | ➖ |
| XHTTP | ✅ | ➖ | ➖ |
| mKCP | ✅ | ➖ | ➖ |
| TCP با هدر HTTP (پیش‌فرض فرم VMess) | ✅ | ➖ | ➖ |
| HTTP/2 و QUIC | ➖ | ✅ | ➖ |
| TLS | ✅ | ✅ | ✅ |
| REALITY | ✅ | ✅ | ➖ |
| Vision (`xtls-rprx-vision`) | ✅ | ✅ | ✅ |
| رمزنگاری VLESS | ✅ | ➖ | ➖ |
| ECH | ✅ | ✅ | ➖ |

### ۵. امکانات مدیریتی در هر هسته

✅ دارد · 🟡 با محدودیت (یادداشت زیر جدول) · ➖ ندارد · ❔ آزموده نشده

| امکان | Xray | Sing | Mihomo | Hysteria2 | mdns | TrustTunnel |
|---|:-:|:-:|:-:|:-:|:-:|:-:|
| گزارش مصرف هر کاربر | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| ردِ کاربر حذف‌شده | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| بستن اتصال‌های باز کاربر حذف‌شده | ✅ | ✅ | ✅ | ✅ | ✅ | ❔ |
| محدودیت سرعت | ✅ | ✅ | ✅ | ✅ | ✅ | ➖ |
| محدودیت دستگاه و دستگاه‌های آنلاین | ✅ | ✅ | ✅ | ✅ | ✅ | ➖ |
| تغییر کاربران بدون قطع دیگران | ✅ | ✅ | 🟡 | ✅ | ✅ | ✅ |
| قوانین مسدودسازی پنل | ✅ | ✅ | ✅ | ✅ | ➖ | ➖ |
| مسدودسازی آدرس‌های خصوصی | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| مسیرها و DNS سفارشی پنل | ✅ | ➖ | ➖ | ➖ | ➖ | ➖ |
| DNS هوشمند | ✅ | ✅ | ✅ | ✅ | ✅ | 🟡 |
| آزمون سرتاسری با کلاینت واقعی | ✅ | ✅ | ✅ | ✅ | ➖ | ➖ |

- **هستهٔ Mihomo:** پروتکل‌های HTTP، SOCKS5، Mieru، ShadowQUIC، Sudoku، Snell و TrustTunnel کاربران را درجا تغییر می‌دهند. پروتکل‌های دیگرش با هر تغییر در فهرست کاربران listener نود را از نو می‌سازند و همهٔ کاربران آن نود دوباره وصل می‌شوند.
- **هستهٔ TrustTunnel:** endpoint رسمی با کتابخانهٔ C سیستم resolve می‌کند. اگر هنگام شروع آن UDP خراب تشخیص داده شده باشد، DNS هوشمند فقط آن را به پرسیدن با TCP وامی‌دارد.
- **درگاه V2bX** برای WireGuard، GOST Relay، SSH، OpenVPN، Tailscale / Headscale، ZeroTier و EasyTier در دسترس است. پنل برای هر کاربر اتصال SOCKS5 با TLS می‌سازد و نود از سرویس انتخابی به عنوان خروجی استفاده می‌کند. سرویس بیرونی و مجوز آن را از قبل آماده کنید. برای ساخت از سورس، مرحلهٔ آماده‌سازی وابستگی‌ها در دستور بالا ضروری است.
- **جزئیات** هستهٔ Mihomo در [راهنمای Mihomo](docs/mihomo-server.md) است.

### ۶. نکات mdns

هستهٔ mdns ترافیک کاربر را داخل پرس‌وجوهای DNS می‌برد، با [MasterDnsVPN](https://github.com/PoriyaVali/MasterDnsVPN). برای شبکه‌هایی ساخته شده که جز DNS تقریباً همه‌چیز در آن‌ها بسته است. سرعتش از پروتکل‌های دیگر کمتر است، ولی وقتی هیچ راه دیگری کار نمی‌کند، کار می‌کند.

- **دامنه:** یک یا چند دامنه که در پنل برای نود تعریف می‌شود و پرس‌وجوهایش باید به همین سرور برسد، معمولاً با رکورد NS.
- **پورت:** پورت UDP نود (معمولاً 53) باید روی آدرس عمومی سرور باز و آزاد باشد.
- **گواهی:** لازم نیست؛ کلید رمزنگاری و رمز نود را پنل می‌فرستد.
- **سرور DNS محلی:** اگر روی همین سرور Unbound یا مشابه آن دارید، باید فقط روی `127.0.0.1:53` گوش دهد و `ListenIP` نود mdns آدرس عمومی سرور باشد؛ وگرنه هر دو پورت 53 را می‌خواهند.

### ۷. نکات TrustTunnel

این پروتکل روی دو هسته اجرا می‌شود. ستون TrustTunnel در جدول ۵ مربوط به هستهٔ TrustTunnel است؛ اگر TrustTunnel را روی Mihomo اجرا کنید، امکانات ستون Mihomo را دارد.

- **هستهٔ TrustTunnel** (انتخاب خودکار ویزارد): برنامهٔ رسمی endpoint. تغییر کاربران هیچ اتصالی را قطع نمی‌کند، ولی محدودیت سرعت، محدودیت دستگاه و قوانین پنل ندارد. برنامهٔ endpoint را اسکریپت نصب دانلود می‌کند. فقط نام‌هایی را در TLS می‌پذیرد که پنل به مشترک‌ها داده است: `hostname` نود، SNI سفارشی آن و نام نودهای زیرمجموعه‌اش. اگر `hostname` یک IP باشد، کلاینت‌های Clash/Mihomo هیچ نامی نمی‌فرستند و وصل نمی‌شوند؛ دامنه بگذارید یا هستهٔ Mihomo را انتخاب کنید.
- **هستهٔ Mihomo:** همهٔ آن محدودیت‌ها و قوانین را دارد و تغییر کاربران در آن هم کسی را قطع نمی‌کند. HTTP/2 و HTTP/3 را روی یک پورت سرویس می‌دهد، با کلاینت‌های رسمی TrustTunnel و Mihomo کار می‌کند، به غریبه‌ها سایت پوششی نشان می‌دهد و به برنامهٔ جداگانه نیاز ندارد. گواهی را از `CertConfig` نود می‌گیرد و ICMP (ping) را عبور نمی‌دهد. برای انتخابش در تنظیم نود `"Core": "mihomo"` بگذارید.

### ۸. نسخهٔ هسته‌ها

| هسته | نسخه |
|---|---|
| xray-core | v26.9.9 (fork: `v1.260909.1`) |
| sing-box | v1.13.21 (fork: `v1.13.21-v2bx.2`) |
| Mihomo | v1.19.32 (fork: `3de39671cc05`) |
| Hysteria2 | v2.11.0 |
| MasterDnsVPN | fork: `d581f1f1d7ed` |
| TrustTunnel endpoint | آخرین انتشار [fork](https://github.com/PoriyaVali/TrustTunnel) |

## 🌐 DNS هوشمند

روی سرورهایی که بسته‌های UDP را گم می‌کنند، هر پرس‌وجوی DNS گم‌شده یعنی چند ثانیه انتظار برای کاربر. V2bX یک DNS داخلی دارد که همهٔ هسته‌ها از آن استفاده می‌کنند:

- **مسابقهٔ UDP و TCP:** پرس‌وجو با UDP می‌رود؛ اگر جواب دیر کند، همان پرس‌وجو با TCP هم فرستاده می‌شود و اولین جواب پذیرفته می‌شود.
- **تشخیص خرابی:** با گم شدن دست‌کم ۳ پرس‌وجو و ۵٪ از ۵۰ پرس‌وجوی آخر، آن resolver فقط با TCP پرسیده می‌شود. پس از ۵۰ آزمایش موفق پشت‌سرهم به UDP برمی‌گردد.
- **حافظهٔ پاسخ:** جواب‌ها به اندازهٔ TTL خودشان نگه داشته می‌شوند.
- **بی‌دردسر:** پورت 53 را نمی‌گیرد و `/etc/resolv.conf` را تغییر نمی‌دهد. اگر resolver محلی مثل Unbound دارید، کنار می‌ایستد.

تنظیم لازم ندارد. برای تغییر رفتارش، در `config.json`:

<div dir="ltr">

```json
{ "DNS": { "Mode": "auto", "Servers": ["1.1.1.1", "9.9.9.9"] } }
```

</div>

مقدار `Mode` یکی از `auto` (پیش‌فرض)، `tcp` (همیشه TCP) یا `system` (خاموش) است. جزئیات در [راهنمای DNS هوشمند](docs/smart-dns.md).

## 🛡️ سپر حمله

V2bX خودش از نودها در برابر حمله دفاع می‌کند؛ روی همهٔ هسته‌ها، بدون تنظیم، و بدون اینکه کاربر چیزی حس کند. فقط به `nftables` نیاز دارد که اسکریپت نصب آن را نصب می‌کند.

- **دفع فلود:** آدرسی که سریع‌تر از حد اتصال تازه بسازد (۲۰ در ثانیه) یا بیش از ۴۰۰ اتصال هم‌زمان باز کند، مسدود می‌شود. تکرار حمله مسدودی طولانی‌تری دارد (۱۰ دقیقه، ۴۰ دقیقه، … تا ۲۴ ساعت). بسته‌های آدرس مسدود پیش از ثبت در جدول اتصال‌ها دور ریخته می‌شوند.
- **بستن خودکار پورت‌ها:** فقط پورت نودها (TCP و UDP روی همهٔ هسته‌ها)، SSH، وب‌سرورها، برنامه‌های پروکسی و VPN دیگر روی سرور، پورت 80 برای گواهی HTTP و `OpenPorts` باز می‌مانند. هر برنامهٔ دیگری که روی اینترنت گوش بدهد (مثل پایگاه داده) بسته و با نامش در گزارش ثبت می‌شود. اگر سرور فایروال خودش را دارد (ufw، firewalld)، کنار می‌ایستد.
- **مسدود کردن ربات‌های اسکنر:** آدرسی که در یک روز روی چهار پورت مختلف که هیچ برنامه‌ای پشتش نیست در بزند، یا بستهٔ TCP دست‌کاری‌شدهٔ اسکنرها (NULL، FIN، Xmas) بفرستد، به‌عنوان اسکنر مسدود می‌شود: جز SSH به هیچ پورتی اتصال تازه نمی‌سازد و جواب پینگ نمی‌گیرد. کاربران، CDNها و `AllowList` هیچ‌وقت شمرده نمی‌شوند و تکرار یک پورت اشتباه کسی را مسدود نمی‌کند. با `"BlockScanners": false` خاموش می‌شود.
- **IPv6:** مسدودی، حدها و اعتماد برای کل /64 هر آدرس IPv6 اعمال می‌شود، پس عوض کردن آدرس درون همان /64 راه فرار نیست.
- **MDNS بیرون از جدول اتصال‌ها:** پرس‌وجوهای DNS نود MDNS و پاسخشان در جدول اتصال‌های کرنل ثبت نمی‌شوند، پس دیگر جدول را پر نمی‌کنند و نودهای دیگر را به حالت قرنطینه نمی‌برند. اگر NAT یا فایروال دیگری روی همان پورت باشد، به جای آن فقط ۵ ثانیه (به جای ۳۰) می‌مانند. با `"UntrackMDNS": false` خاموش می‌شود.
- **پنل همیشه مجاز:** آدرس پنل (از `ApiHost`) هیچ‌وقت محدود یا مسدود نمی‌شود تا بررسی پورت پنل همیشه کار کند.
- **قطع نکردن مشترک‌ها:** آدرسی که کاربری از آن وارد شده، آدرسی که چند کاربر مشترک دارند (NAT اپراتور موبایل، رله) و لبه‌های CDN مثل Cloudflare هیچ‌وقت محدود نمی‌شوند.
- **سخت‌تر شدن هنگام حمله:** با تشخیص حمله، حدها سه برابر سخت‌تر می‌شوند. اگر منابع سرور (توصیف‌گر فایل، جدول اتصال‌ها، حافظه) رو به اتمام باشد، فقط کاربران شناخته‌شده اتصال تازه می‌سازند تا حمله سرور را از کار نیندازد و نیاز به ریستارت نباشد. اتصال‌های برقرار قطع نمی‌شوند.

وضعیت: `V2bX shield status` (یا گزینهٔ ۱۷ منو). رفع مسدودی: `V2bX shield unban <IP>`.

<div dir="ltr">

```json
{ "Shield": { "Firewall": "auto", "OpenPorts": ["8080/tcp", "5000-5100/udp"], "AllowList": ["203.0.113.10"] } }
```

</div>

`Firewall` یکی از `auto` (پیش‌فرض)، `on` یا `off` است و `"Enable": false` کل سپر را خاموش می‌کند. هیچ نرم‌افزاری روی سرور جلوی حمله‌ای بزرگ‌تر از پهنای باند خط را نمی‌گیرد؛ برای آن محافظت DDoS دیتاسنتر یا CDN لازم است. جزئیات در [راهنمای سپر حمله](docs/shield.md).

## 🔧 تنظیمات

فایل اصلی `/etc/V2bX/config.json` است. ساده‌ترین راه ساختنش ویزارد است (`v2bx configure`)؛ نمونه‌ها در پوشهٔ [example](example/) هستند.

| بخش | کار |
|---|---|
| `Log` | سطح و مقصد گزارش‌ها |
| `Cores` | هسته‌هایی که اجرا می‌شوند و تنظیم هر کدام |
| `Nodes` | نودها: آدرس پنل، کلید، شناسه، هسته و گواهی |
| `DNS` | [DNS هوشمند](#-dns-هوشمند) |
| `Shield` | [سپر حمله](#️-سپر-حمله) |
| `Metrics` | آدرس اختیاری metrics برای Prometheus |
| `Memory` | سقف مصرف حافظه |

## 💻 دستورها

| دستور | کار |
|---|---|
| `v2bx menu` | منوی مدیریت |
| `v2bx start` · `stop` · `restart` | روشن، خاموش و راه‌اندازی دوبارهٔ سرویس |
| `v2bx status` · `log` | وضعیت و گزارش سرویس |
| `v2bx update [نسخه]` | به‌روزرسانی، یا نصب یک نسخهٔ مشخص |
| `v2bx version` | نسخهٔ نصب‌شده |
| `v2bx configure` | ویزارد تنظیم نود از روی پنل |
| `v2bx edit` · `check` | ویرایش و بررسی فایل تنظیم |
| `v2bx cert` | تاریخ انقضای گواهی‌ها |
| `v2bx x25519` | ساخت کلید برای REALITY |
| `v2bx bbr` | روشن کردن BBR |
| `v2bx synctime` | هماهنگ کردن ساعت سرور |
| `V2bX shield status` · `unban <IP>` | وضعیت سپر حمله، رفع مسدودی یک آدرس |
| `v2bx uninstall` | حذف |

## 📚 مستندات

- [ویزارد و تنظیم خودکار](docs/automated-setup.md)
- [DNS هوشمند](docs/smart-dns.md)
- [سپر حمله](docs/shield.md)
- [هستهٔ Mihomo](docs/mihomo-server.md)
- [مقابله با فیلترینگ و سایت پوششی](docs/censorship-countermeasures.md)
- [پایداری و کارایی](docs/performance-stability.md)
- [بررسی نودهای Irboard روی همهٔ هسته‌ها](docs/served-nodes-review-2026-11-07.md)
- [بررسی صورت‌حساب، حذف کاربر و محدودیت سرعت](docs/billing-and-removal-review-2026-11-12.md)
- [یادداشت‌های هر نسخه](docs/releases/)

</div>

---

## 🌍 English

V2bX runs on a node server. It takes the node's settings and user list from an Irboard or V2board panel and reports each user's traffic back. One binary carries six cores: Xray, sing-box, Mihomo, Hysteria2, mdns and TrustTunnel. Each node runs on the core that suits its protocol, and nodes on different cores run side by side.

**Install or update** as root:

```bash
bash <(curl -Ls https://raw.githubusercontent.com/PoriyaVali/V2bX/dev_new/install.sh) setup
```

Afterwards, `v2bx menu` manages the service and `v2bx update` upgrades it (`v2bx update 1.12.3` installs a given version). The manual installation steps above use the same commands in any language.

**Highlights**

- Per-user accounting, speed limits, device limits, and cut-off of removed users.
- Panel block rules and a private-address block, applied to every connection and every UDP datagram.
- A built-in DNS forwarder that switches to TCP while UDP queries are being lost ([docs/smart-dns.md](docs/smart-dns.md)).
- Automatic TLS certificates, a cover site for active probes, and hot config reload.
- An attack shield: floods and attempts to exhaust the server are banned automatically, scanner bots are banned after knocking on empty ports, unused ports are closed, IPv6 is handled per /64, and subscribers, shared addresses and CDN edges are never limited ([docs/shield.md](docs/shield.md)).
- Every node type the panel creates is tested end to end on every core that serves it, with Mihomo, sing-box and Xray clients.

**Cores.** Tables 3 to 5 above show which protocols, transports and management features each core has. Two cores differ from the rest:

- **mdns** carries traffic inside DNS queries. It needs a domain delegated to the server and the node's UDP port (usually 53). It has accounting, speed and device limits, and the private-address block, but no panel rules.
- **TrustTunnel** runs on its own core (the official endpoint) or on Mihomo. Neither disconnects users on a user-list change. The TrustTunnel core has no speed limit, device limit or panel rules; Mihomo has all of those, serves HTTP/2 and HTTP/3 to TrustTunnel's own clients and to Mihomo's, shows strangers a cover site and needs no separate program, but does not carry ICMP. The TrustTunnel core answers only to the TLS names the panel gives subscribers (the node's hostname, its custom SNI and those of its child nodes); a node whose hostname is an IP address does not work there with Clash/Mihomo clients, which send no name for one.

## Credits

[wyx2685/V2bX](https://github.com/wyx2685/V2bX) · [XTLS](https://github.com/XTLS/) · [sing-box](https://github.com/SagerNet/sing-box) · [mihomo](https://github.com/MetaCubeX/mihomo) · [hysteria](https://github.com/apernet/hysteria) · [XrayR](https://github.com/XrayR/XrayR) · [V2Fly](https://github.com/v2fly)

## Disclaimer

Provided as-is with no warranty. Use at your own risk.

بدون هیچ ضمانتی ارائه می‌شود؛ مسئولیت استفاده با کاربر است.
