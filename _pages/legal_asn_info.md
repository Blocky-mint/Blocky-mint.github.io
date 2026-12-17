Report:    inxi-style (-z local-PII redacted | -FxxxZ target/ISP/subnet unredacted)

System-Local (-z PII-Shielded):
  User/Host: <redacted> OS: Linux Mint / Ubuntu 24.04 base
  Session-Timestamps: <redacted>
  Local-IF: enp0s25 (UP, mtu 1500) | wlo1 (DORMANT, mtu 1500) | VPN-Tun (Run-1 only): active (mtu 1420)
  Local-LAN: 192.168.2.x/24 (<redacted>) gw: 192.168.2.1 dhcp-dns: 192.168.2.1, 1.1.1.1
  Local-MACs: NIC-IF/perm-MAC: <redacted> | gw-ARP: c8:3a:35:xx:xx:xx (OUI C8:3A:35 Tenda) -> <redacted-clone>

Network-Exit (-Z):
  Public-Egress-v4: 121.101.132.33 PTR: ip-33.132.101.terabit.net.id
    Prefix: 121.101.132.0/24 Origin: AS131706 (TERABIT-AS-ID - PT SELARAS CITRA TERABIT)
    Geo (IPinfo): Pekalongan, Central Java v6-Egress: none ([Errno 101] Network is unreachable)
    Shodan-33 (Pass 1): ports: 53,1701,1723,2000,5004,8181 tags: vpn
    Shodan-33 (Pass 2): ports: 53,1701,1723,2000,5004,8181,8282 tags: vpn

DNS (-Z):
  Local-DoT: Control D -> AS212238 (CDNEXT/Datacamp): 95.177.89.114 / .115 (95.177.89.0/24),
    2a02:6ea0:2113::2 (2a02:6ea0:2100::/40)
  GW-Exit (@192.168.2.1, AS131706): Pass-1: 2402:e300:e300::1351 | Pass-2: 2402:e300:e300::122 (ns2.terabit.net.id)
  Public-Exit (@121.101.132.33, AS13335): VPN-UP: timed out | Bare: 172.68.153.60 (172.68.153.0/24)
  Terabit-NS: ns0 121.101.134.134 | ns1 121.101.135.134 / 2402:e300:e300::135
    ns2 2402:e300:e300::122 | ns4 2402:e300:e300::52

Paths & PMTU (-Z):
  Outbound-mtr-1 (5pkts -> 1.1.1.1):
    1:192.168.2.1(1.1ms) 2:192.168.1.1(2.1ms) 3:172.16.0.1(4.4ms) 4:192.168.12.1(3.5ms)
    5:10.20.29.173(11.1ms avg/8.6-16.7) 6:121.101.135.49(10.1ms/8.5-11.6)
    7:123.108.9.176(31.8ms/19.9-62.1) 8:162.158.43.45(21.3ms/18.2-25.2) 9:1.1.1.1(24.1ms/16.5-37.6)
  Outbound-TCP443 (-> 1.1.1.1):
    1:192.168.2.1(0.819-1.591ms) 2:192.168.1.1(4.909-9.736ms) 3:172.16.0.1(9.812-9.926ms)
    4:192.168.12.1(9.945-10.560ms) 5:* * 10.20.29.173(18.440ms) 6:121.101.135.49(23.954-24.512ms)
    7:123.108.9.176(27.889-32.611ms) 8:162.158.43.45/.47(69.488-72.798ms) 9:1.1.1.1(69.248-70.387ms)
  Outbound-mtr-2 (20pkts -> 1.1.1.1):
    1:192.168.2.1(0.0% 1.0ms sd=0.6) 2:192.168.1.1(0.0% 2.7ms sd=1.3)
    3:172.16.0.1(0.0% 3.4ms sd=0.9) 4:192.168.12.1(0.0% 4.0ms sd=1.3)
    5:10.20.29.173(0.0% 10.3ms sd=1.6) 6:121.101.135.49(0.0% 11.0ms sd=2.3)
    7:123.108.9.176(45.0% rate-limit 20.2ms IIX-Jakarta) 8:162.158.43.45(0.0% 21.9ms)
    9:1.1.1.1(0.0% 19.9ms sd=2.2)
  Outbound-pathcheck (-> 1.1.1.1):
    1:192.168.2.1 2:192.168.1.1 3:172.16.0.1 4:192.168.12.1 5:10.20.29.173(10.20.29.172/30->partner .174)
    6:121.101.135.49 7:121.101.135.73(NEU IDC-D3 VIA LINTASARTA) 8:119.11.184.14(Cloudflare JKT-IX)
    9:162.158.43.45 10:1.1.1.1(22.5ms / 19.1ms)
  Inbound-Globalping-1 (Jakarta XL Axiata AS139994 -> 121.101.132.33):
    1:192.168.100.1(0.912) 2:10.107.0.1(4.004) 3:140.213.23.251(4.765) 4:112.215.81.46(5.416)
    5:140.213.25.199(6.519) 6:* 7:43.252.146.73(6.435 Terabit OpenIXP 20G) 8:121.101.135.72(14.712)
    9:121.101.135.48(15.393) 10:121.101.132.33(21.396)
  Inbound-Globalping-2 (ID Probe -> 121.101.132.33):
    1:10.0.42.1(0.142) 2:10.0.6.149(0.469) 3:10.0.5.13(1.914) 4:10.0.12.46(1.133)
    5:10.0.12.50(0.748) 6:119.11.187.37(0.616) 7:121.101.135.72(8.954) 8:121.101.135.48(8.982)
    9:121.101.132.33(14.581)
  Inbound-Globalping-3 (ID Probe Biznet->CBN -> 121.101.132.33):
    1:192.168.18.1(1.068) 2:10.109.0.1(3.334) 3:112.78.158.94(3.987 AS17451 Biznet)
    4:172.20.3.106(4.563) 5:* 6:172.20.2.93(23.325) 7:218.100.41.96(22.294 AS4787 CBN BIX 10G)
    8:210.210.161.149(22.769 cbn.net.id) 9:202.158.31.62(24.102 AS4787)
    10:103.86.160.194(31.843 AS4787 PT Cyberindo Aditama) 11:121.101.135.48(30.756)
    12:121.101.132.33(34.995)
  PMTU: 192.168.1.1 -s1472: PASS (1500B ttl=64 179ms)
    172.16.0.1 / 192.168.12.1 / 1.1.1.1 -s1472/1464/1420: From 192.168.1.1 Frag needed (mtu = 1401)
    1.1.1.1 -s1373 (1401B): PASS (0% loss 22.5/21.8ms avg=22.137ms) culprit: hop_3|172.16.0.1

Target-1 (AS138932):
  Name: PT Bagus Citra Persada Utama Brand: HOTNET APNIC-Org: A9186214 Obj: IDNIC-HOTNET-ID
  Reg: 19 Jun 2025 Mnt: MAINT-ID-HOT-NET IRT: IRT-HOT-NET-ID
  POC: EP438-AP (Erik Prasetyo, erik@hot-net.id, +62 812-1270-0319; upd 2025-05-27/2026-02-16)
  APJII: Pengguna Nomor PI S4667 Domain: HOT-NET.ID Phone: +6281212700319 Type: Corporate License: -
  Address: Dusun Pagergunung, Ngadimulyo, Kedu, Kab. Temanggung, Jawa Tengah 56252
  Domain-Check: rdap.pandi.id=404 Not Found | whois.id=DOMAIN NOT FOUND | NS/MX/TXT=empty
    Google/AHU/Komdigi/DJKI/LKPP/MA/Socials=0 hits
  Prefix: 165.99.150.0/24 (v4-only, upstream AS131706)
  RPKI/IRR: IIX 4800 131706x4 138932 (RPKI unknown) | NZIX 6939 38158 131706x3 138932 (not in IRRDB AS-SETs)
    GIBIRNet (ROA yoxdur) | RADB: AS-TERABIT-AS-ID (MAINT-AS38158 agung.darmansyah@cbn.co.id 2026-10-19)
    -> as-cbn, as-napcbn, as-lintasarta-nap, as4800:as-lintasarta-nap, as-hgc-intl, as-tixnet-cust, as-hurricane, as-exbb-customers
  Telemetry: APNIC-Labs ~372 users (samples=47) | Scamalytics 0/100 (255 IPs)
  SmokePing-HotNet: V976PTBagusCitraPersadaUtama(10.20.32.138) V834HotNet2Pakis(10.20.29.18)
    V936Hot5 V963HotNet7 V965HotNet8(10.20.30.250) V978HotNet11(10.20.32.146) V184HotNetLosari
  Cross-ISP IPs in /24: 165.99.150.5 (Union Routelink CDN, AS38156 decree 584 TAHUN 2018;
    Bandung ProbeNet -> AS153102: 119.11.185.157[AS10217 NTT] -> 165.99.150.5[AS138932] -> 160.25.240.39[AS153102])
    165.99.150.9 (Zona Kolektif Indonesia CDN, AS142399 Magelang; upstream AS136106)

Target-2 (AS131706):
  Name: PT SELARAS CITRA TERABIT Net: TERABIT-ID Address: Jl Mahakam III No 66B, Magelang 56114
  License: Kominfo 2056 TAHUN 2017 IRT: IRT-TERABIT-ID (abuse@terabit.net.id 2026-03-09T15:39:22Z)
  Mnt: MNT-APJII-ID / MAINT-ID-TERABIT
  POC-1: RAR4-AP (Rozaq Arif Rofian, arif@terabit.net.id, +62-293-5530644, Mungkid, Magelang 56551)
  POC-2: PM454-AP (Pieter Maharia, pieter@terabit.net.id, +62-275-324609, Bener, Purworejo 54183)
  PeeringDB: TERABIT type: Cable/DSL/ISP traffic: 200-300Gbps web: http://www.terabit.net.id
  Telemetry: APNIC-Labs ~321,714 users (0.06%-0.19% IPv6 over 3,245-94,191 samples)
    Scamalytics 0/100 (Terabit, Terabit Solo, CyberNet)
  Upstreams/IX: AS38158 (CBN), AS7713 (Telkom), AS7632 (Link Net), AS4800 (Lintasarta)
    AS137366 (iForte NAP 2025-11-19), IIX, OpenIXP/NiCE (43.252.146.73 20G)
  Prefixes-v4 (22): 103.146.132.0/23 103.247.13.0/24 103.247.14.0/23 103.247.14.0/24 103.247.15.0/24
    110.76.150.0/24 110.76.151.0/24 117.103.174.0/23 117.103.174.0/24 117.103.175.0/24 (PT Pika Media Komunika)
    121.101.128.0/21 (.128 Neucentrix | .129 PT Terabit | .130/.130/23 Jakarta | .131 Magelang |
    .132/.132/23 PT Terabit [2007-11-14] | .133 Jawa Tengah | .134/.134/23 Jawa | .135 Data Center)
  Prefixes-v6 (8): 2402:e300::/32 2402:e300::/48 ::2::/48 ::3::/48 ::4::/48 ::e400::/48 ::e500::/48 ::ffff::/48
  Downstreams-v4Only (5/10): AS139940(Diskominfo Sampang) AS138059(Pemkab Purworejo)
    AS63508(PT Dinamika Mediakom/jogjaringan.net.id Sleman 20-50Gbps NSP)
    AS138932(PT Bagus Citra Persada Utama)
    AS136852(PT Diginet Media Sleman Jl. Ring Road Utara, APJII S792, Content, 103.102.146.0/24)
  Downstreams-DualStack (sample): AS55695 AS55680 AS136853 AS137356

SmokePing (smokeping.terabit.net.id / 121.101.135.50 / SmokePing-2.7.3):
  State: http->https 301 | /cgi-bin/smokeping.cgi->/smokeping/smokeping.cgi (301)
    HEAD->500 | GET->500 ERROR: /etc/smokeping/config.d/Targets, line 750: table syntax error
  Sequence-V856..V921: V856FazaNetPekalongan V858ArtoriusTelematriSentosa(10.20.29.146)
    V859BIINet2Kedompong(10.20.29.150) V860SerdaduNet(10.20.29.154) V861AngelishGrup5(10.20.29.158)
    V862FransNetPemalang V863KampretWifi(Kampret Wifi Semarang - Jawa Tengah 10.20.31.206)
    V864KembangNet2Klaten(10.20.29.166) V865RDDNetWonosobo(10.20.29.170) V866CeriaNet3Brebes
    V867ZenNetBrebes V868KembangNetKlaten(10.20.29.182) V869ZYLVEMedia(10.20.29.186) V870CahyaNet18
    V871DimasNet3(10.20.29.194) V872WalkerNetCilacap V873FarizNet5 V874bedog9 V875ClaraId
    V876ChelseaNet V877MirzaNet2 V878MirzaNet3 V879KitaNet3 V880AngelishGrup6 V882KawanNet
    V883BumdesBalaAgung V884SMAN1Candimulyo V886MirzaNet1 V887NAFA15 V888NAFA16(10.20.30.6)
    V889NAFA17 V890NAFA18(10.20.30.14) V891MangipungNet V892ZaidNet V894MirzaNet4 V896AwikNet
    V897ChempoNet V899MadaNetJimbaran V900PelangiNet V901AldyNet V902HexabyteNet
    V903LancarJayaNetwork V904SumberejoNet V905Joynnetz V906InternetMerakyat V907INFNet
    V908IsonNetKajen V909CikalNetKutoarjo V910Nafa19(10.20.30.122) V911DharmaTigaDaraSentosa
    V912RingNet V913CahyaNet19 V914MirzaNet10 V916JBDNet V917EraNet V918SMAN2Graban
    V919NetworkNet V920DSNNet V921Azura
  Other-Targets: NEU IDC-D3 VIA LINTASARTA(121.101.135.73) V6321GysNetInfra(10.20.29.162)
    V1377TerabitKajenPekalonganViaLA(10.20.29.106) V1363KNSCom1 V1369TerabitBrebesViaLA
    Eking Jaya Net Wringin Brebes(10.20.31.82) Camars 5 Barepan(10.20.27.70)
    SMK Muhammadiyah Prambanan Via Infra Tera(10.20.30.70) BPCB Wilayah X Via Infra(10.20.30.226)
    Jack Net 3 Tegal(10.20.34.202) V1013MEGAFIBER V1014RMC V1015POPKLECO V1016POPSUKOHARJO
    V1017HEXABYTEINFRA V108ALBYNETINFRA V1019SMKGANTIWARNO V1022PTMAKINFRA V1111TerabitaMagelang
    V1111BPRParasahabat(Rengasdengklok/Subang/Kosambi/Cilamaya/Talagasari) V1188AngelishGroupKendal
  Unindexed: V881 V885 V893 V895 V898 V915 | 10.20.29.174+terabit | KampretWifi/IsonNet/CeriaNet/ZenNet/FransNet outside SmokePing

Subnet-Sweep (121.101.132.0/24 — 254/254 hosts 121.101.132.1-254):
  Meta: prefix: 121.101.132.0/24 asns: 131706 rpki: AS131706=valid
    historical-origins: 1299,3352,4761,9121,9498,17557,19962,45318,131706
  Totals: shodan=179 ptr-only=75 btest(2000)=149 dns(53)=107 snmp(161)=62 l2tp(1701)=57
    winbox(8291)=50 vpn-tag=45 ipsec(500/4500)=35 pptp(1723)=29 api(8728)=13 ldp(646)=7
    routeros-cpe=20 tr069(7547)=3(.7,.51,.147) smb(445)=4(.7,.9,.100,.229)
    db(3306)=5(.7,.9,.102,.103,.159) 8181/8282=4(.7,.9,.33,.130)
  FDNS-Notable (bgp.tools + Shodan): .34(lindr.geth.uk) .38(acs-shanumnet.fun / SHANUM.NET voucher Wi-Fi)
    .57(jkn.pkuprambanan.com) .70(silaron.my.id BPCB Wilayah X) .91(api.mainan.biz.id,ns1.folder.web.id,whatapp.web.id,panel.raihan.cloud [26])
    .100-.103(umkla.ac.id) .157(sv4/safeline/s3.ecc.co.id) .176(drive.terabit.net.id)
    .187(poltekykpn.ac.id) .201/.203(poltekapi.ac.id) .237(homelab.terabit.net.id)
  Hosts-Shodan (all 179 active; default PTR=ip-<octet>.132.101.terabit.net.id unless ptr= shown):
    .1: [646]
    .2: [5353,8291]
    .6: [2000]
    .7: [916 ports]
    .8: [53,80,161,2000,10000] tags=self-signed,eol-product cpes=moodle:moodle,jquery:jquery:3.4.1,webmin:webmin,linux:linux_kernel,f5:nginx:1.18.0,php:php,canonical:ubuntu_linux,perl:perl cves=6
    .9: [926 ports] cpes=prototypejs:prototype:1.7,d3.js_project:d3.js
    .10: [161,1723,2000,8291,8728] tags=vpn cpes=mikrotik:routeros:6.49.8
    .11: [80]
    .12: [122,161,179,500,1701,1723,2000,4500,8291] tags=vpn cpes=mikrotik:routeros:6.49.10
    .13: [53,80,2000,8012]
    .14: [53,2000]
    .16: [161,500,1701,2000,2222] tags=vpn
    .20: [123,161,2000,2323,8291,8728] cpes=ntp:ntp:3
    .21: [123,161,2000,8081,8091,8093,8094,8291,8728] cpes=lighttpd:lighttpd:1.4.42,lighttpd:lighttpd:1.4.79,ntp:ntp:3 cves=2
    .22: [161,2000]
    .24: [53,161,2000]
    .25: [53,161,2000]
    .26: [161,2000]
    .28: [53,2000]
    .29: [53,2000,8081,8082,8291] cpes=embedthis:goahead
    .30: [53,123,161,1701,2000,8291] cpes=ntp:ntp:3
    .32: [123,161,500,1701,1723,2000,4500] tags=vpn cpes=ntp:ntp:3
    .33: [53,1701,1723,2000,5004,8181,8282] tags=vpn
    .34: [53,161,2000]
    .37: [221,808,2000,8728] cpes=linux:linux_kernel
    .38: [21,22,23,53,80,81,82,83,84,123,873,2000,8291,8728] cpes=php:php:8.2.30,embedthis:goahead,lighttpd:lighttpd:1.4.79,apache:http_server:2.4.66,jquery:jquery,debian:debian_linux,ntp:ntp:3 cves=72
    .40: [22,161,777,1701,2000]
    .41: [22,161,1701,2000]
    .42: [53,2000,8291] cpes=mikrotik:routeros:6.49.8
    .43: [53,2000]
    .44: [1701,2000,8291] cpes=mikrotik:routeros:6.49.18 cves=8
    .45: [53,161,500,880,1701,2000,4500,8728] tags=vpn
    .46: [53,500,1701,2000,4500,8728] tags=vpn
    .47: [53,161,500,880,1701,2000,4500,8728] tags=vpn
    .48: [53,2000]
    .49: [53,2000]
    .51: [21,53,161,443,2000,7547,8000]
    .53: [53,2000,8291] cpes=mikrotik:routeros:6.49.10
    .55: [53,1701,2000,8080,8099] cpes=embedthis:goahead
    .56: [53,88,222,500,1701,2000,4500,8291] tags=vpn
    .57: [21,80,443,888] hn=jkn.pkuprambanan.com tags=self-signed,starttls cpes=apache:http_server,pureftpd:pure-ftpd
    .58: [53,70,86,89,90,100,1311,1701,2000,7777] cpes=embedthis:goahead
    .59: [80,2000,8291]
    .60: [2000]
    .61: [53,500,800,1000,1701,2000,4500] tags=vpn cpes=jquery:jquery,getbootstrap:bootstrap
    .62: [53,2000]
    .63: [53,122,800,805,2000]
    .64: [53,443,1701,2000,8239] cpes=php:php:8.2.28,apache:http_server:2.4.57 cves=117
    .65: [2000]
    .66: [22,161,179,2000]
    .67: [53]
    .68: [53,500,1701,1723,4500] tags=vpn
    .69: [53,2000,8291]
    .70: [2000]
    .71: [53,161,500,1701,2000,4500,8291] tags=vpn cpes=mikrotik:routeros:6.49.8
    .73: [443,500,1701,1723,2000,2332,4500,8030] tags=vpn
    .74: [53,800,2000,8291] cpes=mikrotik:routeros:6.49.17
    .75: [80,161,880,2000]
    .76: [53,161,880,2000]
    .79: [53,1701,2000]
    .80: [9700] cpes=embedthis:goahead
    .81: [53,500,1701,2000,4500] tags=vpn
    .82: [2000]
    .85: [646]
    .88: [53,2000,8026,8037,8039] cpes=lighttpd:lighttpd:1.4.42 cves=2
    .89: [53,121,122,1701,2000]
    .90: [53,80,8291]
    .91: [53,80,88,443,666,801,1701,1999,2000,2020,2122,2222,3000,3001,3002,3003,4000,4002,5000,8080,10000] hn=api.mainan.biz.id tags=self-signed,pqc cpes=apache:http_server:2.4.58,expressjs:express,embedthis:goahead,vercel:next.js,getbootstrap:bootstrap,jquery:jquery,openbsd:openssh:9.6p1,canonical:ubuntu_linux,isc:bind:9.18.39,nodejs:node.js,facebook:react cves=108
    .93: [53,1701,1723,2000] tags=vpn
    .94: [161,2000]
    .95: [53,1002,2000]
    .96: [53,161,2000,8291] cpes=mikrotik:routeros:6.49.19 cves=7
    .97: [53,161,2000,8012,8291] cpes=mikrotik:routeros:6.49rc2
    .98: [53,443,554,1701,1723,2000,8291] tags=vpn cpes=mikrotik:routeros:6.49.7 cves=10
    .99: [123,161,1701,8123,8291] cpes=lighttpd:lighttpd:1.4.42,ntp:ntp:3 cves=2
    .100: [443,445] hn=katalog.umkla.ac.id tags=eol-product cpes=apache:http_server:2.4.38,php:php:5.6.40,getbootstrap:bootstrap,openssl:openssl:1.0.2q,jquery:jquery cves=198
    .101: [22,80,443] hn=repository.umkla.ac.id cpes=openbsd:openssh:7.6p1,apache:http_server:2.4.29,canonical:ubuntu_linux cves=138
    .102: [22,80,443,3306] hn=qumon.umkla.ac.id tags=database cpes=openssl:openssl:3.1.3,apache:http_server:2.4.58,openbsd:openssh:for_Windows_9.5,cloudflare:cloudflare,getbootstrap:bootstrap,php:php:8.5.10,jquery:jquery:1.4.1,mariadb:mariadb cves=135
    .103: [80,443,3306] hn=drive.umkla.ac.id tags=eol-product,database cpes=openssl:openssl:1.1.1c,php:php:7.4.2,apache:http_server:2.4.41,jquery:jquery:1.10.2,mariadb:mariadb cves=230
    .104: [161,2000,8001]
    .105: [53,2000]
    .106: [23,80,1723,2000,8291] tags=vpn
    .107: [21,53,500,1701,2000,4500,8089] tags=vpn
    .108: [2000,8291] cpes=mikrotik:routeros:6.49.22 cves=4
    .109: [53,2000]
    .112: [53,161,2000,8021,8728]
    .113: [80,443,1723,2000,8291] tags=vpn cpes=mikrotik:routeros:6.48.6
    .114: [161,500,1701,1723,4500,9898] tags=vpn
    .115: [53]
    .122: [161,222,500,1701,1723,2000,4500] tags=vpn
    .124: [53,121,800,1080,2000]
    .125: [443,2000,8291]
    .126: [53,2000]
    .129: [646]
    .130: [53,80,123,443,853,8080,8181] tags=self-signed cpes=oracle:jre,f5:nginx,getbootstrap:bootstrap,jquery:jquery:3.5.1,ntp:ntp:4.2.8:p17 cves=82
    .133: [161,500,1701,2000,2222,4500,8291] tags=vpn
    .134: [53,161,500,1701,1723,2000,4500,8291,10123] tags=vpn cpes=mikrotik:routeros:6.49.10
    .135: [53,161,2000,8291]
    .136: [53,161,500,1701,1723,2000,4500] tags=vpn
    .137: [53,161,500,1701,1723,2000,4500] tags=vpn
    .138: [53,161,500,1701,1723,2000,4500] tags=vpn
    .139: [500,1701,4500] tags=vpn
    .140: [53,2000]
    .141: [53,2000]
    .142: [53,2000]
    .143: [53,2000]
    .144: [53,2000,8291]
    .145: [21,22,53,80,2000,8291,8728] cpes=mikrotik:routeros:6.49.7 cves=10
    .146: [8001,8291]
    .147: [53,500,1701,2000,7547] tags=vpn
    .148: [2000]
    .149: [53,161,2000,8291]
    .150: [2000]
    .151: [2000,8999]
    .152: [53,2000,8291]
    .153: [53,500,1701,2000,4500] tags=vpn
    .154: [161,443,500,1701,2000,4500,8291] tags=vpn cpes=mikrotik:routeros:6.49.18 cves=8
    .155: [2000]
    .156: [646]
    .157: [25,80,111,443,465,993,995,2122,2130,2220,2250,3128,9443] ptr=sv4.ecc.co.id hn=safeline.ecc.co.id,s3.ecc.co.id,sv4.ecc.co.id tags=pqc cpes=amazon:elastic_load_balancing,f5:nginx,openbsd:openssh:10.2,openbsd:openssh:10.6,linux:linux_kernel,openbsd:openssh:9.6p1,canonical:ubuntu_linux,debian:debian_linux,openbsd:openssh:9.2p1 cves=29
    .158: [1080,2000,8291]
    .159: [53,880,2000,2323,3306] tags=eol-product,database cpes=oracle:mysql:5.5.21 cves=454
    .160: [123,1701] cpes=ntp:ntp:3
    .161: [53,443,8291]
    .162: [100] cpes=embedthis:goahead
    .163: [53,2000]
    .164: [53,161,500,1701,1723,2000,4500] tags=vpn
    .165: [53,161,2000,8291] cpes=mikrotik:routeros:6.45.9
    .166: [53,2000,8010,8291] cpes=oracle:jre
    .167: [2000,7777]
    .168: [53,2000,8081] cpes=embedthis:goahead
    .169: [53,81,82,83,84,89,161,2000]
    .170: [53,443,2000,2222,2223,8291] tags=pqc,mptcp cpes=encode:uvicorn,caddyserver:caddy,golang:go,expressjs:express,python:python,nodejs:node.js
    .171: [53,443,1701,2000]
    .172: [53,161,1723,2000,8291] tags=vpn cpes=mikrotik:routeros:6.48.6
    .173: [53,123,2000,2121,2323,7777,8080,50000] cpes=ntp:ntp:3
    .174: [22,161,500,800,1701,2000,4500] tags=vpn
    .175: [2000,8291]
    .176: [80,443,1701,2000] hn=drive.terabit.net.id tags=eol-product cpes=f5:nginx:1.22.1 cves=2
    .177: [53,161,1701,2000]
    .178: [53,161,443,500,554,1701,1723,2000,4500,5010] tags=vpn
    .179: [53,161,2000,5678]
    .180: [53,2000,8728]
    .181: [21,80,1080,1701,2000,8291] cpes=mikrotik:routeros:6.49.18,embedthis:goahead cves=8
    .182: [53,161,443,500,1701,1723,2000,4500,7012,8000] tags=vpn
    .185: [161,2000,8291]
    .192: [161,1723,2000,8291] tags=vpn cpes=mikrotik:routeros:6.48.6
    .195: [53,161,2000]
    .200: [2000]
    .201: [21,22,53,80,443,2000] hn=lms.poltekapi.ac.id tags=self-signed,starttls cpes=moodle:moodle,apache:http_server:2.4.29,openbsd:openssh:7.6p1,php:php,canonical:ubuntu_linux cves=129
    .202: [53,806,2000] cpes=apache:http_server:2.4.38,jquery:jquery,getbootstrap:bootstrap cves=129
    .203: [21,22,53,80,443,2000] hn=ap.poltekapi.ac.id tags=self-signed,pqc,starttls cpes=openbsd:openssh:8.9p1,canonical:ubuntu_linux,apache:http_server:2.4.52,isc:bind:9.18.39 cves=119
    .206: [53,443,500,1701,2000,4500] tags=vpn
    .207: [53,2000,8012]
    .209: [53,2000,8291]
    .210: [161,1414,1701,1723,2000] tags=vpn
    .211: [53,122,2000]
    .212: [2000]
    .213: [2000]
    .215: [2000]
    .217: [21,22,53,161,2000,8291] cpes=mikrotik:routeros:6.44.5 cves=42
    .218: [53,161,500,1701,1723,2000,4500] tags=vpn
    .219: [443,1701,2000]
    .221: [53,161,500,1701,1723,2000,4500] tags=vpn
    .225: [646]
    .229: [21,53,445,2000,8291]
    .232: [21,53,161,801,2000,8008] tags=self-signed,starttls
    .233: [21,53,2000] tags=self-signed,starttls
    .234: [21,53,161,2000] tags=self-signed,starttls
    .235: [21,53,2000,8081] tags=self-signed,starttls cpes=lighttpd:lighttpd:1.4.42 cves=2
    .237: [53,443,1701,2000] hn=homelab.terabit.net.id tags=pqc,mptcp
    .238: [53,500,1701,2000,4500,8291] tags=vpn
    .241: [646]
    .242: [161,2000,8081]
    .244: [53,161,443,500,1701,2000,4500] tags=vpn
    .245: [161,500,1701,1723,2000,4500] tags=vpn
    .246: [9091,9981,9991]
    .247: [53,161,1723,2000,8291] tags=vpn
    .249: [53,500,1701,1723,2000,4500,8291] tags=vpn
  Hosts-PTR-Only (75 octets; 187 ptr=poltekykpn.ac.id; all others ip-<octet>.132.101.terabit.net.id):
    3,4,5,15,17,18,19,23,27,31,35,36,39,50,52,54,72,77,78,83,84,86,87,92,110,111,116,117,118,119,120,
    121,123,127,128,131,132,183,184,186,187,188,189,190,191,193,194,196,197,198,199,204,205,208,214,
    216,220,222,223,224,226,227,228,230,231,236,239,240,243,248,250,251,252,253,254

Registry-Manual (Out-of-Scope / CAPTCHA / Local):
  Wayback: web.archive.org/cdx/search/cdx?url=smokeping.terabit.net.id/*&output=json&filter=statuscode:200
  ID-Portals: ahu.go.id/pencarian/profil-pt | pse.komdigi.go.id | oss.go.id | pdki-indonesia.dgip.go.id
    putusan3.mahkamahagung.go.id | sipp.pn-temanggung.go.id | sirup.lkpp.go.id | lpse.temanggungkab.go.id
