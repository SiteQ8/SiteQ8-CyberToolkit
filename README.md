<!-- logo -->
<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="about/logo-dark.svg">
    <img src="about/logo.svg" height="84" alt="SiteQ8 CyberToolkit">
  </picture>
</p>
<!-- /logo -->

# SiteQ8 CyberToolkit

Eleven command-line checks for a domain, a server or a log, written in Bash. Each check is a script of its own, and one menu runs them all.

It is for learning, and for systems you own or have written permission to test. Testing a system without permission is a crime in Kuwait and across the Gulf, whatever the intention.

## Run it

You need Linux, Bash 4 or later, `curl` and `dig`. Check 4 also needs `openssl`. `nmap`, `whois` and `traceroute` are used when they are installed.

```bash
git clone https://github.com/SiteQ8/SiteQ8-CyberToolkit.git
cd SiteQ8-CyberToolkit
bash toolkit.sh
```

Choose a check by its number. To go straight to one, give the number and then the target:

```bash
bash toolkit.sh --module 4 example.com
```

## The checks

| No. | Check | What it does |
|---|---|---|
| 1 | Network recon | Pings a host and traces the route to it, then lists the neighbors, interfaces, routes and connections of your own machine |
| 2 | Port scanner | Finds open TCP ports with `nmap`, or with Bash alone when `nmap` is missing: common ports, all of them, or a range |
| 3 | DNS enumerator | Reads the A, AAAA, MX, NS, TXT, CNAME and SOA records, looks at SPF and DMARC, and tries a zone transfer |
| 4 | SSL/TLS analyzer | Reads the certificate and its expiry date, tries each protocol version, and names the cipher the server chose |
| 5 | HTTP header inspector | Looks for nine security headers and judges their values, checks the flags of the cookies, and shows what the server says about itself |
| 6 | Subdomain finder | Tries 130 common names, then reads the certificates recorded at crt.sh |
| 7 | Whois and IP intel | Shows who registered a domain, and the owner and location of an address |
| 8 | Web tech fingerprinter | Recognizes the CMS, frameworks, JavaScript libraries and CDN behind a page, and asks for six known files such as `.env` |
| 9 | Password auditor | Measures one password or a file of them: length, kinds of character, entropy, and an estimate of the time to guess it |
| 10 | Log analyzer | Counts the signs of SQL injection, XSS, path traversal, scanners and password guessing in a web log, and the logins in an auth log |
| 11 | Full recon suite | Runs checks 2 to 8 on one target, after you confirm that you have permission |

Every check except the password auditor writes a dated report in `reports/`, a folder that Git ignores. To see only the findings:

```bash
grep '\[FINDING\]' reports/*.txt
```

The checks have a test of their own. It runs them against a small server on your machine and asks nothing outside it:

```bash
bash tests/checks.sh
```

## What it prints

The log analyzer has a demo that needs no log of your own: choose 10, then 4. This is part of its answer.

```text
── Attack Pattern Detection ────────────────────────────────

  [!] Path Traversal: 2 events [LOW]
    ↳ 10.0.0.1 - - [01/Mar/2024:10:00:02 +0000] "GET /../../../etc/passwd HTTP/1.1" 404 567
    ↳ 10.0.0.1 - - [01/Mar/2024:10:00:03 +0000] "GET /../../../etc/shadow HTTP/1.1" 404 567
  [!] Brute Force (401): 4 events [LOW]
    ↳ 192.0.2.156 - - [01/Mar/2024:10:00:05 +0000] "POST /login.php HTTP/1.1" 401 89
    ↳ 192.0.2.156 - - [01/Mar/2024:10:00:06 +0000] "POST /login.php HTTP/1.1" 401 89
```

## Limits

- Checks 6 and 7 send the name or the address you give them to crt.sh and ipinfo.io.
- When a name points to another name, check 6 shows that other name where it says IP.
- Check 8 goes by the answer 200, so a site that gives 200 to every address looks as if all six files were there.
- When the password auditor reads a file, it shows each password on the screen.
- The header score counts a header when its value protects, so `max-age=0` or `unsafe-url` earns nothing. In version 1.0.0 any value counted, so a site can score lower now without having changed.
- An old protocol is tried only if your own `openssl` still speaks it. Where it does not, the TLS check says that the protocol was not tested.
- The scripts are written for Linux. On macOS install a newer Bash first, and leave out check 1, which reads the network with `ip` and `ss`.

<!-- about -->
## The author and the book

<a href="https://cyberingulf.3li.info/"><img src="about/books-en.webp" width="360" align="right" alt="The two books standing side by side, the English textbook in front and the Arabic reference behind it"></a>

SiteQ8 CyberToolkit is by [Ali AlEnezi](https://3li.info), a senior security architect in Kuwait who leads security architecture at one of the largest financial institutions in the country and chairs cybersecurity risk committees in the financial sector in Kuwait and the Arabian Gulf.

Its information is used to update his textbook, [Cybersecurity in the Gulf](https://cyberingulf.3li.info/). The marks the log check looks for are examples of what the book says about logs, and there is one more whenever a new way of attacking web sites becomes common. It adds:

- How the strength of a password is worked out, and why length counts for more than symbols (chapter 6, Identity, Access and National Digital Identity)
- Nine headers that protect a web page, and what goes wrong without each one (chapter 9, Application Security and Open Banking)
- What attacks look like in the log of a web server, and how to count them on the command line (chapter 19, Security Operations, Threat Intelligence and Incident Response)

<br clear="both">

<div dir="rtl">

## عن الأداة والكتاب

<a href="https://gulfcyber.3li.info/"><img src="about/books-ar.webp" width="360" align="left" alt="الكتابان واقفان جنبا إلى جنب، المرجع العربي في الأمام والكتاب الإنجليزي خلفه"></a>

&rlm;SiteQ8 CyberToolkit أحد عشر فحصا من سطر الأوامر لنطاق أو خادم أو سجل، كل فحص منها ملف مستقل بلغة Bash وتجمعها قائمة واحدة.

الأداة من إعداد [علي العنزي](https://3li.info)، وهو مهندس وقيادي في أمن المعلومات يقود هندسة الأمن في إحدى كبرى المؤسسات المالية في الكويت، ويرأس لجانا لمخاطر الأمن السيبراني في القطاع المالي في الكويت والخليج العربي.

تستخدم معلومات الأداة في تحديث كتابه [«المرجع الخليجي الشامل في الأمن السيبراني»](https://gulfcyber.3li.info/).

العلامات التي يبحث عنها فاحص السجلات أمثلة لما يقوله الكتاب عن السجلات، وتزيد واحدة كلما شاع أسلوب جديد في مهاجمة المواقع.

- حساب قوة كلمة المرور من طولها وتنوعها، ويظهر منه لماذا يغلب الطول التعقيد (الفصل 6، الهوية والمصادقة وإدارة الصلاحيات)
- تسع ترويسات تحمي صفحة الويب، وما يحدث إذا غابت إحداها (الفصل 9، أمن التطبيقات والتطوير الآمن)
- علامات الهجوم في سجل خادم الويب وكيف تحصى من سطر الأوامر (الفصل 14، مراقبة الأمن والعمليات الأمنية)

<br clear="both">

</div>
<!-- /about -->

## License

MIT, see [LICENSE](LICENSE).
