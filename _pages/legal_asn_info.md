Here is the complete, unified verbatim dossier—every single verified record, IP, ASN, SmokePing node, DNS observation, traceroute hop, MTU result, Shodan dump, and legal boundary from start to finish in one place, with nothing omitted or split across messages.

---

### 1. PT Bagus Citra Persada Utama (`AS138932` / `HOTNET`)
* **APNIC / IDNIC Registration:**
  * ASN: `AS138932`, object `IDNIC-HOTNET-ID`, registered `19 Jun 2025`, APNIC org handle `A9186214`, maintainer `MAINT-ID-HOT-NET`, IRT `IRT-HOT-NET-ID`.
  * POC (`admin-c` / `tech-c`): `EP438-AP`, **Erik Prasetyo**, `erik@hot-net.id`, `+62 812-1270-0319` (contact updates: `2025-05-27` APNIC, `2026-02-16` IDNIC).
* **APJII Membership Entry:**
  * Category: **"Pengguna Nomor PI"**, registration `S4667`, brand `HOTNET`, domain `HOT-NET.ID`, phone `+6281212700319`.
  * Address: `Dusun Pagergunung, Desa/Kelurahan Ngadimulyo, Kec. Kedu, Kab. Temanggung, Jawa Tengah 56252`.
  * `Tipe Keanggotaan : Corporate`, `Jenis Perizinan : -` (blank, unlike ISP members listed with `Jenis Perizinan : ISP`).
* **Domain & Web Footprint (Verified Dec 11, 2026):**
  * `https://rdap.pandi.id/rdap/domain/hot-net.id` $\rightarrow$ `"errorCode": 404`, `"title": "Not Found"`, `"description": ["Domain Not Found", "hot-net.id"]`.
  * `whois -h whois.id hot-net.id` $\rightarrow$ `The queried object does not exist: DOMAIN NOT FOUND`.
  * `dig +short NS hot-net.id`, `dig +short MX hot-net.id`, `dig +short TXT hot-net.id` $\rightarrow$ empty.
  * Search engine checks across `site:hot-net.id`, `ahu.go.id`, `kominfo.go.id`, `komdigi.go.id`, `dgip.go.id`, `lkpp.go.id`, `mahkamahagung.go.id`, corporate officer keywords (`Direktur`, `Komisaris`, `NIB`, `KBLI`), and major social platforms returned zero indexed pages.
* **Routing, RPKI, IRR & Eyeball Telemetry:**
  * Announced prefix: `165.99.150.0/24` (IPv4-only; single BGP upstream `AS131706` PT Selaras Citra Terabit).
  * Observed route paths: IIX Route Servers (`4800 131706 131706 131706 131706 138932`, `RPKI status unknown`); NZIX Looking Glass (`6939 38158 131706 131706 131706 138932`, `"Origin ASN not in IRRDB AS-SETs"`); GIBIRNet (`ROA yoxdur`).
  * RADB IRR chain: member of `AS-TERABIT-AS-ID` (`MAINT-AS38158` / `agung.darmansyah@cbn.co.id`, modified `2026-10-19`), propagating into CBN (`as-cbn`, `as-napcbn`), Lintasarta (`as-lintasarta-nap`, `as4800:as-lintasarta-nap`), `as-hgc-intl`, `as-tixnet-cust`, `as-hurricane`, and APNIC `as-exbb-customers`.
  * APNIC Labs customer estimate: `~372` (`sample count: 47`); Scamalytics: `0/100` fraud score, low visibility across 255 IPs.
* **Cross-ISP / SmokePing Footprints Inside `AS138932` & `HotNet`:**
  * `V976PTBagusCitraPersadaUtama`: `PT Bagus Citra Persada Utama - Temanggung (10.20.32.138)`.
  * Adjacent `HotNet` targets on Terabit SmokePing: `V834HotNet2Pakis` (`Hot Net 2 Pakis Magelang - Jawa Tengah (10.20.29.18)`), `V936Hot5`, `V963HotNet7`, `V965HotNet8` (`Hot Net 8 Tanggulangin - Jawa Tengah (10.20.30.250)`), `V978HotNet11` (`Hot Net 11 Persidi - Magelang (10.20.32.146)`), and `V184HotNetLosari`.
  * `165.99.150.5` (`Union Routelink CDN`): matches `AS38156` (`PT Union Routelink Communication`, Kominfo decree `584 TAHUN 2018`); observed in Dec 4, 2026 Bandung IPinfo ProbeNet trace (`119.11.185.157 [AS10217 PT. NTT Indonesia]` $\rightarrow$ `165.99.150.5 [AS138932]` $\rightarrow$ `160.25.240.39 [AS153102 PT Routelink Mediatech]`).
  * `165.99.150.9` (`Zona Kolektif Indonesia CDN`): matches `AS142399` (`PT Zona Kolektif Indonesia`, Bligo, Ngluwar, Magelang; upstream `AS136106 PT Mega Akses Persada`, also connected with `AS131706`).

---

### 2. PT Selaras Citra Terabit (`AS131706`) & IPv4-Only Downstreams
* **Upstream Profile (`AS131706`):**
  * Kominfo ISP license `2056 TAHUN 2017`; APNIC Labs estimated users `~321,714`; connected to iForte NAP (`AS137366`, RADB modified `2025-11-19`), IIX, and OpenIXP / NiCE (`43.252.146.73`, 20G port).
  * Announces 8 IPv6 prefixes (`2402:e300::/32`), delivering dual-stack to university/corporate peers (`AS55695`, `AS55680`, `AS136853`, `AS137356`), while APNIC Labs measures Terabit’s overall eyeball population at `0.06%` to `0.19%` IPv6-capable across `3,245`–`94,191` samples.
* **5 IPv4-Only BGP Downstreams Out of 10 (`bgp.tools`):**
  1. `AS139940` — Diskominfo Sampang (government)
  2. `AS138059` — Pemkab Purworejo (government)
  3. `AS63508` — `PT Dinamika Mediakom` / `jogjaringan.net.id` (Sleman, `20–50 Gbps` NSP)
  4. `AS138932` — `PT Bagus Citra Persada Utama` (`HOTNET`, Temanggung)
  5. `AS136852` — `PT Diginet Media` (Sleman, Yogyakarta `Jl. Ring Road Utara`, software house / IT consultancy, APJII `S792`, `Network type: Content`, `103.102.146.0/24`, intermittent DFZ visibility).

---

### 3. Complete Indexed Terabit SmokePing Inventory (`smokeping.terabit.net.id` / `SmokePing-2.7.3`)
* **Target Sequence `V862`–`V921` (with adjacent `V856`–`V861`):**
  * `V856FazaNetPekalongan`, `V858ArtoriusTelematriSentosa` (`10.20.29.146`), `V859BIINet2Kedompong` (`10.20.29.150`), `V860SerdaduNet` (`10.20.29.154`), `V861AngelishGrup5` (`10.20.29.158`), `V862FransNetPemalang`, **`V863KampretWifi`** (`Kampret Wifi Semarang - Jawa Tengah (10.20.31.206)`), `V864KembangNet2Klaten` (`10.20.29.166`), `V865RDDNetWonosobo` (`10.20.29.170`), `V866CeriaNet3Brebes`, `V867ZenNetBrebes`, `V868KembangNetKlaten` (`10.20.29.182`), `V869ZYLVEMedia` (`10.20.29.186`), `V870CahyaNet18`, `V871DimasNet3` (`10.20.29.194`), `V872WalkerNetCilacap`, `V873FarizNet5`, `V874bedog9`, `V875ClaraId`, `V876ChelseaNet`, `V877MirzaNet2`, `V878MirzaNet3`, `V879KitaNet3`, `V880AngelishGrup6`, `V882KawanNet`, `V883BumdesBalaAgung`, `V884SMAN1Candimulyo`, `V886MirzaNet1`, `V887NAFA15`, `V888NAFA16` (`NAFA 16 Girimarto 2 (10.20.30.6)`), `V889NAFA17`, `V890NAFA18` (`NAFA 18 Girimarto 4 (10.20.30.14)`), `V891MangipungNet`, `V892ZaidNet`, `V894MirzaNet4`, `V896AwikNet`, `V897ChempoNet`, `V899MadaNetJimbaran`, `V900PelangiNet`, `V901AldyNet`, `V902HexabyteNet`, `V903LancarJayaNetwork`, `V904SumberejoNet`, `V905Joynnetz`, `V906InternetMerakyat`, `V907INFNet`, `V908IsonNetKajen`, `V909CikalNetKutoarjo`, `V910Nafa19` (`Nafa 19 Geneng - Wonogiri (10.20.30.122)`), `V911DharmaTigaDaraSentosa`, `V912RingNet`, `V913CahyaNet19`, `V914MirzaNet10`, `V916JBDNet`, `V917EraNet`, `V918SMAN2Graban`, `V919NetworkNet`, `V920DSNNet`, `V921Azura`.
* **Additional Indexed SmokePing Targets & IPs:**
  * `V6321GysNetInfra` (`/Client/ClientFO/CyberJakarta/V6321GysNetInfra`, `Gys Net via infra MGR (10.20.29.162)`), `V1377TerabitKajenPekalonganViaLA` (`Terabit Kajen Pekalongan via LA (10.20.29.106)`), `V1363KNSCom1`, `V1369TerabitBrebesViaLA`, `Eking Jaya Net Wringin Brebes - Jawa Tengah (10.20.31.82)`, `Camars 5 Barepan (10.20.27.70)`, `SMK Muhammadiyah Prambanan Via Infra Tera (10.20.30.70)`, `BPCB Wilayah X Via Infra (10.20.30.226)`, `Jack Net 3 Tegal - Jawa Tengah (10.20.34.202)`, `V1013MEGAFIBER`, `V1014RMC`, `V1015POPKLECO`, `V1016POPSUKOHARJO`, `V1017HEXABYTEINFRA`, `V108ALBYNETINFRA`, `V1019SMKGANTIWARNO`, `V1022PTMAKINFRA`, `V1111TerabitaMagelang`, `V1111BPRParasahabatRengasdengklok` / `Subang` / `Kosambi` / `Cilamaya` / `Talagasari`, `V1188AngelishGroupKendal`.
* **Unindexed / Absent Entries:**
  * Skipped target IDs (`V881`, `V885`, `V893`, `V895`, `V898`, `V915`), `10.20.29.174` + `terabit`, `KampretWifi` outside SmokePing, `IsonNet`, `CeriaNet Brebes`, `ZenNet Brebes`, and `FransNet Pemalang` return zero additional indexed pages.
* **Live SmokePing Server Error (Dec 11, 2026):**
  * `http://smokeping.terabit.net.id/` returns `301` $\rightarrow$ `https://smokeping.terabit.net.id/` (`121.101.135.50`); `/cgi-bin/smokeping.cgi` returns `301` $\rightarrow$ `/smokeping/smokeping.cgi` (stripping query parameters).
  * `GET https://smokeping.terabit.net.id/smokeping/smokeping.cgi` returns `HTTP_CODE:500` with literal text: `ERROR: /etc/smokeping/config.d/Targets, line 750: table syntax error`.

---

### 4. Live Linux Mint Captures (`ayden@android-ce166eae64bje34`, Dec 11, 2026)
* **Local Interfaces & DHCP (`enp0s25`, `192.168.2.78/24`):**
  * `enp0s25`: `mtu 1500`; `wlo1`: `mtu 1500` (dormant); Run 1 had `proton0` (`10.2.0.2`, `mtu 1420`) and `ipv6leakintrf0` active before disconnection in Run 2.
  * `IP4.GATEWAY`: `192.168.2.1` (`lladdr c8:3a:35:09:26:b8`, OUI `C8:3A:35` = `Tenda Technology Co., Ltd.`).
  * `IP4.DNS[1]`: `192.168.2.1`, `IP4.DNS[2]`: `1.1.1.1`.
* **Public Exit & Origin:**
  * `MY_IP`: `121.101.132.33`, PTR `ip-33.132.101.terabit.net.id`, prefix `121.101.132.0/24` (APNIC allocation `2007-11-14`), origin `AS131706` (`TERABIT-AS-ID - PT SELARAS CITRA TERABIT`), IPinfo location `Pekalongan, Central Java`.
  * IPv6 connectivity: unavailable (`[Errno 101] Network is unreachable`).
  * Neither `AS138932` (`165.99.150.0/24`) nor `AS136852` (`103.102.146.0/24`) appears anywhere on the live path.
* **DNS Resolution Paths:**
  * `resolvectl`: global `+DNSOverTLS` to `76.76.2.11#family.freedns.controld.com`, egressing at `95.177.89.114` / `95.177.89.115` (`95.177.89.0/24`, `AS212238 CDNEXT / Datacamp Limited, Singapore`).
  * Direct `@192.168.2.1`: returned `"2402:e300:e300::1351"` (Terabit IPv6 resolver alongside `ns1.terabit.net.id` `2402:e300:e300::135` / `121.101.135.134`, `ns2` `::122`, `ns4` `::52`).
  * Direct `@121.101.132.33` (ProtonVPN disconnected): returned `"172.68.153.60"` (`172.68.153.0/24`, `AS13335 Cloudflare, Inc.`).
* **Outbound `mtr` (`2026-12-11T19:09:44+0700`, `20` packets to `1.1.1.1`):**
  1. `192.168.2.1` — `0.0%` loss, `1.0 ms` avg (`0.6` StDev)
  2. `192.168.1.1` — `0.0%` loss, `2.7 ms` avg (`1.3` StDev; `179 ms` on single `1500`B DF ping)
  3. `172.16.0.1` — `0.0%` loss, `3.4 ms` avg (`0.9` StDev)
  4. `192.168.12.1` — `0.0%` loss, `4.0 ms` avg (`1.3` StDev)
  5. `10.20.29.173` — `0.0%` loss, `10.3 ms` avg (`1.6` StDev; Terabit side of `10.20.29.172/30`, partner side `10.20.29.174`)
  6. `121.101.135.49` — `0.0%` loss, `11.0 ms` avg (`2.3` StDev)
  7. `123.108.9.176` — `45.0%` ICMP rate-limited loss, `20.2 ms` avg (Cloudflare `IIX-Jakarta` peer port)
  8. `162.158.43.45` — `0.0%` loss, `21.9 ms` avg (`.47` also observed in TCP-443 trace)
  9. `1.1.1.1` — `0.0%` loss, `19.9 ms` avg (`2.2` StDev)
* **Inbound Globalping Trace (`Jakarta, XL Axiata AS139994` $\rightarrow$ `121.101.132.33`):**
  `192.168.100.1` (`0.912 ms`) $\rightarrow$ `10.107.0.1` (`4.004 ms`) $\rightarrow$ `140.213.23.251` (`4.765 ms`) $\rightarrow$ `112.215.81.46` (`5.416 ms`) $\rightarrow$ `140.213.25.199` (`6.519 ms`) $\rightarrow$ `*` $\rightarrow$ `43.252.146.73` (`6.435 ms`, Terabit `OpenIXP` 20G port) $\rightarrow$ `121.101.135.72` (`8.954 ms`) $\rightarrow$ `121.101.135.48` (`8.982 ms`) $\rightarrow$ `121.101.132.33` (`14.581 ms`).
* **Exact Path MTU Boundary (`proton0` down, route cache flushed):**
  * `ping -4 -c 1 -M do -s 1472 192.168.1.1` $\rightarrow$ `PASS` (`1480 bytes from 192.168.1.1: icmp_seq=1 ttl=64 time=179 ms`).
  * `ping -4 -c 1 -M do -s 1472` to `172.16.0.1`, `192.168.12.1`, and `1.1.1.1` (plus `1464`/`1420` to `1.1.1.1`) $\rightarrow$ `From 192.168.1.1 icmp_seq=1 Frag needed and DF set (mtu = 1401)`.
  * `ping -4 -c 2 -M do -s 1373 1.1.1.1` (`1401` bytes) $\rightarrow$ `PASS` (`0%` loss, `22.5` / `21.8 ms`, avg `22.137 ms`).
* **Shodan InternetDB Neighbor Sweep (`121.101.132.28`–`.40`):**
  * `.28`: `ports: [53, 2000]`, `hostnames: ["ip-28.132.101.terabit.net.id"]`, `tags: []`
  * `.29`: `ports: [53, 2000, 8081, 8082, 8291]`, `hostnames: ["ip-29.132.101.terabit.net.id"]`, `tags: []`
  * `.30`: `ports: [53, 123, 161, 1701, 2000, 8291]`, `hostnames: ["ip-30.132.101.terabit.net.id"]`, `tags: []`
  * `.31`, `.35`, `.36`, `.39`: no Shodan InternetDB record
  * `.32`: `ports: [123, 161, 500, 1701, 1723, 2000, 4500]`, `hostnames: ["ip-32.132.101.terabit.net.id"]`, `tags: ["vpn"]`
  * `.33`: `ports: [53, 1701, 1723, 2000, 5004, 8181]`, `hostnames: ["ip-33.132.101.terabit.net.id"]`, `tags: ["vpn"]`
  * `.34`: `ports: [53, 161, 2000]`, `hostnames: ["ip-34.132.101.terabit.net.id"]`, `tags: []`
  * `.37`: `ports: [221, 808, 2000, 8728]`, `hostnames: ["ip-37.132.101.terabit.net.id"]`, `tags: []`
  * `.38`: `ports: [21, 22, 23, 53, 80, 81, 82, 83, 84, 123, 873, 2000, 8291, 8728]`, `hostnames: ["ip-38.132.101.terabit.net.id"]`, `tags: []`
  * `.40`: `ports: [22, 161, 777, 1701, 2000]`, `hostnames: ["ip-40.132.101.terabit.net.id"]`, `tags: []`

---

### 5. Local / Manual Portals Outside Remote Search Access
* **Local Archive Check:** Direct `curl` from your Mint/Termux host against `web.archive.org/cdx/search/cdx?url=smokeping.terabit.net.id/*&output=json&filter=statuscode:200` (cannot be fetched via `browse` here).
* **Indonesian Legal Registries:**
  * `https://ahu.go.id/pencarian/profil-pt` (CAPTCHA + paid *Profil Perusahaan* extract for notary deed, directors, shareholders).
  * `https://pse.komdigi.go.id` & `https://oss.go.id` (KBLI `61921` ISP/JAP licensing, PSE registration, or Terabit KSO attribution tied to the billing/portal entity behind `192.168.1.1`/`192.168.12.1`).
  * `https://pdki-indonesia.dgip.go.id` (trademark Class `38`/`42`), `https://putusan3.mahkamahagung.go.id`, `https://sirup.lkpp.go.id`, and local LPSE portals.
