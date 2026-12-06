# Router guide: forwarding the HomeLink port

This guide supports [Part C of the HomeLink manual](README.md#part-c--forward-the-port-on-your-router).
It explains how to forward HomeLink's port on the most common routers.

Every router needs the same rule:

| Setting | Value |
|---|---|
| Protocol | **UDP** (not TCP, not "Both" unless UDP-only is unavailable) |
| External port (also "public", "WAN" or "start/end port") | `51820` |
| Internal port (also "private", "LAN" or "destination port") | `51820` |
| Internal address (also "server IP", "device", "LAN host", "forward to") | **GATEWAY-LAN-IP**, the address you reserved in Part A1 |
| Name or description | `HomeLink` |
| Source / remote address | leave empty or "Any" |

If you chose another port with `homelinkctl init --port`, use that number instead of `51820` everywhere.

> **Menu names vary.**
> The paths below are the usual ones for each brand; your model or firmware version may use slightly different words.
> If a path does not match, use the [generic method](#any-other-router-the-generic-method).

---

## Contents

* [Before you start](#before-you-start)
* [Find your router's settings page](#find-your-routers-settings-page)
* Fibre and DSL routers from internet providers
  * [Huawei (EchoLife / HG / EG series)](#huawei-echolife--hg--eg-series)
  * [ZTE (F600 series and similar)](#zte-f600-series-and-similar)
  * [Nokia / Alcatel-Lucent (G-series ONTs)](#nokia--alcatel-lucent-g-series-onts)
  * [Other provider-supplied routers](#other-provider-supplied-routers)
* Home routers
  * [TP-Link (Archer, web interface)](#tp-link-archer-web-interface)
  * [TP-Link Deco (mesh, app)](#tp-link-deco-mesh-app)
  * [Netgear (Nighthawk and others)](#netgear-nighthawk-and-others)
  * [ASUS](#asus)
  * [Linksys](#linksys)
  * [D-Link](#d-link)
  * [Tenda](#tenda)
  * [Xiaomi / Redmi](#xiaomi--redmi)
  * [AVM FRITZ!Box](#avm-fritzbox)
* App-only mesh systems
  * [Google Nest Wifi / Google Wifi](#google-nest-wifi--google-wifi)
  * [Amazon eero](#amazon-eero)
* Advanced routers
  * [OpenWrt](#openwrt)
  * [MikroTik (RouterOS)](#mikrotik-routeros)
  * [pfSense](#pfsense)
  * [OPNsense](#opnsense)
  * [Ubiquiti UniFi](#ubiquiti-unifi)
* [4G/5G routers, mobile hotspots and satellite internet](#4g5g-routers-mobile-hotspots-and-satellite-internet)
* [Two routers in a row (double NAT)](#two-routers-in-a-row-double-nat)
* [Any other router: the generic method](#any-other-router-the-generic-method)
* [Check that the forward works](#check-that-the-forward-works)
* [Removing the rule](#removing-the-rule)

---

## Before you start

1. **You have a public IP.**
   Do Check 1 in the manual first.
   If your connection uses carrier-grade NAT, no router setting can make HomeLink reachable.
2. **The gateway has a reserved address** (Part A1).
   A port forward to an address that later changes stops working without warning.
   Routers call this "DHCP reservation", "address reservation", "static lease", "DHCP static IP" or "bind IP to MAC".
3. **Do not use DMZ, "exposed host" or "open all ports".**
   They send every incoming connection to the gateway; HomeLink needs one UDP port only.
4. **UPnP is not needed.**
   HomeLink never opens ports automatically, so you can leave UPnP off (recommended for security).

## Find your router's settings page

On the gateway computer, run:

```sh
ip route show default
```

The address after `via` is your router, for example `default via 192.168.1.1 dev wlan0` means `http://192.168.1.1`.
Open that address in a web browser on any computer at home.
The login name and password are usually printed on a label on the router; if they still are the factory ones, change the password after you finish (manual, Check 2).

Some routers (TP-Link Deco, Google, eero) have no web page: use their phone app.

---

## Huawei (EchoLife / HG / EG series)

Fibre routers such as HG8245H, HG8546M, EG8145V5 and EG8245H.

1. Log in at `http://192.168.100.1` (or the address from `ip route`).
2. Open **Forward Rules → IPv4 Port Mapping** (older firmware: **Forward Rules → Port Mapping Configuration**).
3. Click **New**.
4. Fill in:
   * **Type:** User-defined
   * **Enable Port Mapping:** ticked
   * **Mapping Name:** `HomeLink`
   * **WAN Name:** the connection with `INTERNET` in its name (not `TR069`, `VOIP` or `IPTV`)
   * **Internal Host:** GATEWAY-LAN-IP
   * **External Source IP Address:** empty
   * **Protocol:** UDP
   * **Internal port number:** `51820` and `51820`
   * **External port number:** `51820` and `51820`
   * **External source port number:** empty
5. Click **Apply**.

Screenshots of this router are in [Part C of the manual](README.md#part-c--forward-the-port-on-your-router).

## ZTE (F600 series and similar)

Fibre routers such as F660, F670L, F680 and F6600.

1. Log in at `http://192.168.1.1` (or the address from `ip route`).
2. Open the port forwarding page:
   * older interface: **Application → Port Forwarding**;
   * newer interface: **Internet → Security → Port Forwarding**, or **Advanced → NAT → Port Forwarding**.
3. Fill in:
   * **Enable:** ticked
   * **Name:** `HomeLink`
   * **Protocol:** UDP
   * **WAN Connection:** the internet connection (often containing `INTERNET` or `omci_ipv4_pppoe`; not `TR069` or `VOIP`)
   * **WAN Host Start/End IP Address:** empty
   * **WAN Start Port / WAN End Port:** `51820` / `51820`
   * **LAN Host IP Address:** GATEWAY-LAN-IP
   * **LAN Host Start Port / LAN Host End Port:** `51820` / `51820`
4. Click **Add**, then **Submit** or **Apply** if shown.

## Nokia / Alcatel-Lucent (G-series ONTs)

Fibre routers such as G-140W, G-240W and XS-2426G.

1. Log in at `http://192.168.1.254` or `http://192.168.18.1` (or the address from `ip route`).
2. Open **Security → Port Forwarding** (some firmware: **Network → Port Forwarding**).
3. Click **Add** and fill in:
   * **Application/Name:** `HomeLink` (choose "Custom" or "User defined" if there is a list)
   * **WAN Port:** `51820` – `51820`
   * **LAN Port:** `51820` – `51820`
   * **Internal Client:** GATEWAY-LAN-IP
   * **Protocol:** UDP
   * **Enable:** ticked
4. Click **Save** or **Apply**.

## Other provider-supplied routers

Many internet providers lock their routers.
If you cannot find port forwarding, or you are not given the login:

* Search your provider's help pages for "port forwarding".
* Or ask your provider to forward **UDP port 51820** to GATEWAY-LAN-IP.
* Or ask them to put their router in **bridge mode** and use your own router behind it (then forward on your own router only).

---

## TP-Link (Archer, web interface)

1. Log in at `http://tplinkwifi.net` or `http://192.168.0.1`.
2. Open **Advanced → NAT Forwarding → Virtual Servers** (older blue interface: **Forwarding → Virtual Servers**).
3. Click **Add**.
4. Fill in:
   * **Service Type / Service Name:** `HomeLink`
   * **External Port:** `51820`
   * **Internal IP:** GATEWAY-LAN-IP (or click **View Existing Devices** and pick the gateway)
   * **Internal Port:** `51820`
   * **Protocol:** UDP
   * **Enable this entry:** ticked
5. Click **Save**.

## TP-Link Deco (mesh, app)

1. Open the **Deco** app.
2. Go to **More → Advanced → NAT Forwarding → Port Forwarding**.
3. Tap **+** (Add).
4. Fill in:
   * **Service Name:** `HomeLink`
   * **Device / Internal IP:** choose the gateway (or type GATEWAY-LAN-IP)
   * **Protocol:** UDP
   * **External Port:** `51820`
   * **Internal Port:** `51820`
5. Tap **Save**.

Deco reserves the address for you when you pick a device; check it under **More → Advanced → Address Reservation**.

## Netgear (Nighthawk and others)

1. Log in at `http://routerlogin.net` or `http://192.168.1.1`.
2. Open **Advanced → Advanced Setup → Port Forwarding / Port Triggering**.
3. Make sure **Port Forwarding** is selected, then click **Add Custom Service**.
4. Fill in:
   * **Service Name:** `HomeLink`
   * **Protocol / Service Type:** UDP
   * **External Port Range:** `51820` – `51820`
   * **Use the same port range for Internal port:** ticked (or Internal Port Range `51820` – `51820`)
   * **Internal IP Address:** GATEWAY-LAN-IP (or select the gateway from the device list)
5. Click **Add** or **Apply**.

Netgear Orbi app: **Settings → Advanced Settings → Port Forwarding → Add**, with the same values.

## ASUS

1. Log in at `http://router.asus.com` or `http://192.168.50.1` / `http://192.168.1.1`.
2. Open **WAN → Virtual Server / Port Forwarding**.
3. Set **Enable Port Forwarding** to **ON**.
4. Click **Add profile** (older firmware: fill in the row at the top of the list).
5. Fill in:
   * **Service Name:** `HomeLink`
   * **Protocol:** UDP
   * **External Port:** `51820`
   * **Internal Port:** `51820`
   * **Internal IP Address:** GATEWAY-LAN-IP
   * **Source IP:** empty
6. Click **OK**, then **Apply**.

ASUS Router app: **Settings → WAN → Port Forwarding**.

## Linksys

1. Log in at `http://myrouter.local` or `http://192.168.1.1`.
2. Open **Security → Apps and Gaming → Single Port Forwarding** (older firmware: **Applications & Gaming → Single Port Forwarding**).
3. Click **Add a new Single Port Forwarding**.
4. Fill in:
   * **Application name:** `HomeLink`
   * **External Port:** `51820`
   * **Internal Port:** `51820`
   * **Protocol:** UDP
   * **Device IP#:** GATEWAY-LAN-IP
   * **Enabled:** ticked
5. Click **Save**, then **OK**.

## D-Link

1. Log in at `http://dlinkrouter.local` or `http://192.168.0.1`.
2. Open one of:
   * newer interface: **Features → Port Forwarding** (or **Advanced → Virtual Server**);
   * older interface: **Advanced → Port Forwarding** or **Advanced → Virtual Server**.
3. Click **Add Rule** (or use an empty row).
4. Fill in:
   * **Name:** `HomeLink`
   * **Local IP / IP Address:** GATEWAY-LAN-IP
   * **UDP Port / Public Port:** `51820`
   * **Private Port** (if shown): `51820`
   * **TCP Port:** empty (if it is a separate field)
   * **Schedule:** Always
   * **Enabled:** ticked
5. Click **Apply** or **Save Settings**.

## Tenda

1. Log in at `http://tendawifi.com` or `http://192.168.0.1`.
2. Open **Advanced → Port Forwarding** (some models: **Advanced Settings → Virtual Server**).
3. Fill in:
   * **Internal IP:** GATEWAY-LAN-IP
   * **Internal Port:** `51820`
   * **External Port:** `51820`
   * **Protocol:** UDP
4. Click **Add**, then **Save** or **OK**.

## Xiaomi / Redmi

1. Log in at `http://miwifi.com` or `http://192.168.31.1`.
2. Open **Advanced settings → Port forwarding**.
3. Click **Add rule**.
4. Fill in:
   * **Name:** `HomeLink`
   * **Protocol:** UDP
   * **External port:** `51820`
   * **Internal IP address:** GATEWAY-LAN-IP
   * **Internal port:** `51820`
5. Click **OK**, then **Apply rules** if shown.

## AVM FRITZ!Box

1. Log in at `http://fritz.box`.
2. Open **Internet → Permit Access → Port Sharing**.
3. Click **Add Device for Sharing** and choose the gateway computer.
4. Click **New Sharing**, choose **Port sharing**, then:
   * **Application:** Other application
   * **Name:** `HomeLink`
   * **Protocol:** UDP
   * **Port to device:** `51820` through `51820`
   * **Port requested externally (IPv4):** `51820`
   * **Enable sharing:** ticked
5. Click **OK**, then **OK** again, then **Apply**.

The FRITZ!Box shows the external port it actually assigned; it must be `51820` (or update the endpoint port on your devices to match).

---

## Google Nest Wifi / Google Wifi

1. Open the **Google Home** app.
2. Tap **Wi-Fi** (or **Devices → Wi-Fi**), then the settings icon.
3. Open **Advanced networking → Port management**.
4. Tap **+** (Add), choose the gateway computer.
   The app reserves its address automatically.
5. Fill in:
   * **Internal port:** `51820`
   * **External port:** `51820`
   * **Protocol:** UDP
6. Tap **Save**.

## Amazon eero

1. Open the **eero** app.
2. Go to **Settings → Network Settings → Reservations & Port Forwarding**.
3. Tap **Add a reservation** and choose the gateway computer (skip if already reserved).
4. Tap **Open a port** and fill in:
   * **Name:** `HomeLink`
   * **Internal port:** `51820`
   * **External port:** `51820`
   * **Protocol:** UDP
5. Tap **Save**.

---

## OpenWrt

**Web interface (LuCI):**

1. Log in at `http://192.168.1.1`.
2. Open **Network → Firewall → Port Forwards**.
3. Click **Add** and fill in:
   * **Name:** `HomeLink`
   * **Protocol:** UDP
   * **Source zone:** wan
   * **External port:** `51820`
   * **Destination zone:** lan
   * **Internal IP address:** GATEWAY-LAN-IP
   * **Internal port:** `51820`
4. Click **Save**, then **Save & Apply**.

**Command line** (SSH to the router):

```sh
uci add firewall redirect
uci set firewall.@redirect[-1].name='HomeLink'
uci set firewall.@redirect[-1].target='DNAT'
uci set firewall.@redirect[-1].src='wan'
uci set firewall.@redirect[-1].proto='udp'
uci set firewall.@redirect[-1].src_dport='51820'
uci set firewall.@redirect[-1].dest='lan'
uci set firewall.@redirect[-1].dest_ip='GATEWAY-LAN-IP'
uci set firewall.@redirect[-1].dest_port='51820'
uci commit firewall
service firewall reload
```

## MikroTik (RouterOS)

**Terminal** (replace `ether1` with your internet interface, for example `pppoe-out1`):

```routeros
/ip firewall nat add chain=dstnat in-interface=ether1 protocol=udp dst-port=51820 action=dst-nat to-addresses=GATEWAY-LAN-IP to-ports=51820 comment="HomeLink"
```

**WinBox / WebFig:** **IP → Firewall → NAT → +**:

* **General:** Chain `dstnat`, Protocol `17 (udp)`, Dst. Port `51820`, In. Interface your internet interface.
* **Action:** `dst-nat`, To Addresses GATEWAY-LAN-IP, To Ports `51820`.
* **Comment:** `HomeLink`.

The RouterOS default firewall already accepts forwarded connections that were destination-NATed.
If you replaced the default firewall, also add a forward rule accepting UDP 51820 to GATEWAY-LAN-IP.

## pfSense

1. Open **Firewall → NAT → Port Forward**.
2. Click **Add** (arrow-down icon to add at the bottom).
3. Fill in:
   * **Interface:** WAN
   * **Address Family:** IPv4
   * **Protocol:** UDP
   * **Destination:** WAN address
   * **Destination port range:** from `51820` to `51820` (choose "(other)" to type it)
   * **Redirect target IP:** GATEWAY-LAN-IP
   * **Redirect target port:** `51820`
   * **Description:** `HomeLink`
   * **Filter rule association:** Add associated filter rule
4. Click **Save**, then **Apply Changes**.

## OPNsense

1. Open **Firewall → NAT → Port Forward** (recent versions may call it **Destination NAT**).
2. Click **+**.
3. Fill in:
   * **Interface:** WAN
   * **TCP/IP Version:** IPv4
   * **Protocol:** UDP
   * **Destination:** WAN address
   * **Destination port range:** `51820` to `51820`
   * **Redirect target IP:** GATEWAY-LAN-IP
   * **Redirect target port:** `51820`
   * **Description:** `HomeLink`
   * **Filter rule association:** Add associated filter rule (or "Pass")
4. Click **Save**, then **Apply changes**.

## Ubiquiti UniFi

1. Open the **UniFi Network** application (web or app).
2. Go to **Settings → Firewall & Security → Port Forwarding** (some versions: **Settings → Routing → Port Forwarding**, or **Settings → Security → Port Forwarding**).
3. Click **Create Entry** (or **Create New Port Forwarding Rule**).
4. Fill in:
   * **Name:** `HomeLink`
   * **WAN Interface:** your internet connection (Primary)
   * **From / Source:** Any
   * **Port:** `51820`
   * **Forward IP / Device:** GATEWAY-LAN-IP
   * **Forward Port:** `51820`
   * **Protocol:** UDP
   * **Logging:** off
5. Click **Add** or **Apply Changes**.

---

## 4G/5G routers, mobile hotspots and satellite internet

Mobile broadband (4G/5G routers, MiFi hotspots, Huawei B-series and H-series, ZTE MF-series) and satellite services (for example Starlink's standard plans) almost always use **carrier-grade NAT**.
Port forwarding settings may exist on these devices, but they cannot work, because the device itself has no public address.
Confirm with Check 1 in the manual.
If the router's WAN address is not the same as your public IP, ask your provider for a public IP (sometimes sold as a "static IP" or "business" add-on), or wait for HomeLink's relay option.

If your provider does give a public IP, Huawei B/H-series routers use **Advanced → NAT → Virtual Server** (older: **Advanced → Security → Virtual Server**), and ZTE MF-series use **Advanced Settings → Firewall → Port Forwarding**; fill in the values from the table at the top.

## Two routers in a row (double NAT)

You have double NAT if your own router's WAN address (on its status page) is a private address such as `192.168.x.x`, `10.x.x.x` or `172.16–31.x.x`, while the provider's router has the public IP.

Choose one:

* **Recommended:** set the provider's router to **bridge mode** (ask your provider if you cannot find it), so your own router gets the public IP; then forward on your own router only.
* **Or forward twice:**
  1. On the **provider's** router: forward UDP 51820 to **your own router's WAN address**.
  2. On **your own** router: forward UDP 51820 to **GATEWAY-LAN-IP**.
  Reserve your own router's WAN address on the provider's router too, so it does not change.

## Any other router: the generic method

1. Log in to the router (see [Find your router's settings page](#find-your-routers-settings-page)).
2. Look for a page with one of these names, usually under **Advanced**, **NAT**, **Firewall**, **Security**, **Forwarding**, **Applications** or **Gaming**:
   * Port Forwarding
   * Port Mapping
   * Virtual Server
   * NAT Rules / NAT Forwarding
   * Port Sharing
   * Applications & Gaming
3. Avoid pages called **DMZ**, **Exposed Host**, **Port Triggering** or **UPnP**; they are different features.
4. Create a new rule with the values from the table at the top of this guide.
   If the router asks for a port *range*, enter `51820` as both start and end.
   If it offers only "TCP", "UDP" or "Both", choose **UDP**.
5. Save and apply.
   Some routers need a restart for the rule to take effect.

## Check that the forward works

Online "port checker" websites **cannot** test this port: WireGuard never answers unauthenticated messages, so the port always looks "closed" or "filtered" to them, even when the forward is correct.

Test with a real device instead:

1. Add a device (manual, Part D) and switch its tunnel on while it uses **mobile data**.
2. On the gateway, run `sudo homelinkctl device list`.
3. A recent time under **LAST HANDSHAKE** proves the forward works.

No handshake?

* Check the rule says **UDP**, port **51820** on both sides, and **GATEWAY-LAN-IP** as the internal address.
* Check the gateway still has GATEWAY-LAN-IP: `ip -4 -br addr show`.
* Check the device's **Endpoint** matches your current public IP.
* Check the rule is enabled and applied (some routers need **Apply** after **Save**).
* Restart the router once if it has just been changed.
* Redo Check 1: carrier-grade NAT looks exactly like a broken port forward.

## Removing the rule

Open the same page, select the `HomeLink` rule, and choose **Delete** (or **Remove**, the bin icon, or untick **Enable**), then **Apply**.
Do this when you uninstall HomeLink (manual, Part G).
