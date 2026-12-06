# HomeLink Gateway — Installation and User Manual

Version 0.1.0 · Arch Linux gateway

HomeLink turns a computer in your home into a private gateway.
Phones and laptops you approve can then use your home internet connection from anywhere, as if they were at home.
Nothing else gets in: every device needs your explicit approval, and you can cut any device off in seconds.

This manual takes you from an empty computer to a working gateway, then shows how to add and remove devices, and how to uninstall HomeLink completely.

> **Screenshots.**
> Router screenshots in this manual come from a Huawei HG8546M fibre router.
> Phone screenshots come from the WireGuard app on Android.

---

## Contents

1. [How HomeLink works](#1-how-homelink-works)
2. [What you need](#2-what-you-need)
3. [Before you start: three checks](#3-before-you-start-three-checks)
4. [Part A — Prepare the gateway computer](#part-a--prepare-the-gateway-computer)
5. [Part B — Install HomeLink](#part-b--install-homelink)
6. [Part C — Forward the port on your router](#part-c--forward-the-port-on-your-router)
7. [Part D — Add your first device](#part-d--add-your-first-device)
8. [Part E — Test, then confirm](#part-e--test-then-confirm)
9. [Part F — Everyday use](#part-f--everyday-use)
10. [Part G — Uninstall](#part-g--uninstall)
11. [Troubleshooting](#troubleshooting)
12. [Security: what HomeLink does and never does](#security-what-homelink-does-and-never-does)
13. [Appendix A — Command reference](#appendix-a--command-reference)
14. [Appendix B — Everything HomeLink installs or changes](#appendix-b--everything-homelink-installs-or-changes)
15. [Appendix C — Screenshots](#appendix-c--screenshots)

---

## 1. How HomeLink works

```mermaid
flowchart LR
    P["Your phone<br/>(mobile data, café Wi-Fi…)"] -- "encrypted WireGuard tunnel<br/>UDP 51820" --> R1["Your home router"]
    R1 -- "port forward" --> G["HomeLink gateway<br/>(computer at home)"]
    G -- "your home connection" --> R2["Your home router"]
    R2 --> I["The internet<br/>sees your home IP"]
```

* Your device connects to the gateway through an encrypted WireGuard tunnel.
* The gateway sends the device's traffic out through your home internet connection, so websites see your home IP address.
* Every device is approved by you, the **owner**, with a digital signature made by your **owner key**.
* The gateway checks that signature before letting a device in, and blocks everything you did not allow.
* By default, approved devices can reach the internet but **not** your home network, your router's settings page, or the gateway itself.

HomeLink has two programs:

| Program | What it does |
|---|---|
| `homelinkctl` | The command you type. Sets up the gateway, approves and removes devices, installs and uninstalls. |
| `homelink-netd` | A background service. Keeps the tunnel and firewall exactly matching your approvals, restores them after a reboot, and enforces expiry times. |

---

## 2. What you need

**The gateway computer**

* A computer that stays at home, switched on and connected to your router.
  An old laptop is fine: HomeLink needs very little power.
* Arch Linux, up to date.
  (Ubuntu 24.04 support is planned.)
* An administrator account that can use `sudo`.
* Ethernet to the router is best.
  Wi-Fi works; Part A explains the two settings it needs.
* If it is a laptop: keep it on mains power.

**Your home internet**

* Access to your router's settings page (usually `http://192.168.1.1` or `http://192.168.100.1`; the address and login are often printed on a label on the router).
* A router that allows **port forwarding** (also called port mapping or virtual server).
* A public IPv4 address, **not** carrier-grade NAT.
  Check 1 below shows how to tell.

**Each device you want to connect**

* The official **WireGuard** app:
  * Android: Google Play → "WireGuard" by **WireGuard Development Team**.
  * iPhone/iPad: App Store → "WireGuard" by **WireGuard Development Team**.
  * Its icon is a red dragon-like snake in a circle.
    Avoid look-alike "WireGuard VPN" apps from other publishers.

**Time:** about 45 minutes the first time, 3 minutes per additional device.

---

## 3. Before you start: three checks

### Check 1 — Do you have a public IP address?

1. Open your router's settings page and find the WAN or Internet status page.
   On the HG8546M: **Status → WAN Information**.
2. Note the IPv4 address of the connection used for internet (on the HG8546M it is named like `…_INTERNET_…`; ignore `TR069` and `VOIP` connections).
3. On a computer connected to that router, search the web for "what is my ip".
4. Compare the two addresses.

| Result | Meaning |
|---|---|
| The addresses are **the same** | You have a public IP. HomeLink will work. ✅ |
| The router shows `100.64.x.x`–`100.127.x.x`, `10.x.x.x`, `172.16–31.x.x` or `192.168.x.x`, and the website shows something else | Carrier-grade NAT. Devices cannot reach your home directly. Ask your provider for a public IP. A relay option is planned for a later version. ❌ |

Write down your public IP; this manual calls it **YOUR-PUBLIC-IP**.

### Check 2 — Is your router's admin password changed?

If your router still uses the password printed on its label, anyone on your home Wi-Fi can change its settings, including the port forward you are about to add.
Change it under the router's system or management settings before continuing.

### Check 3 — Can you open a terminal on the gateway computer?

Every command in this manual is typed in a terminal **on the gateway computer**, either at its own keyboard or over SSH from another computer.
Commands starting with `sudo` ask for **your login password** for the gateway computer (not a Wi-Fi or router password).
Nothing appears while you type a password; that is normal.

> **Typing commands.**
> Where this manual shows `<SOMETHING>`, replace the whole thing, including the `<` and `>`, with your own value.
> For example, `--endpoint <YOUR-PUBLIC-IP>` becomes `--endpoint 203.0.113.10`.

---

## Part A — Prepare the gateway computer

### A1. Give the gateway a fixed address on your home network

Your router must always forward HomeLink traffic to the same computer, so that computer needs an address that never changes.
You reserve one in the router's DHCP settings.

1. On the gateway, find its current address and its network card's hardware (MAC) address:

   ```sh
   ip -4 -br addr show
   ip -br link show
   ```

   Example output (your names and numbers will differ):

   ```text
   wlan0            UP             192.168.100.55/24
   wlan0            UP             aa:bb:cc:dd:ee:ff <BROADCAST,MULTICAST,UP,LOWER_UP>
   ```

   Here the address is `192.168.100.55` and the MAC is `aa:bb:cc:dd:ee:ff`.
   Use the line for the interface that connects to your router: names starting with `wl` are Wi-Fi, names starting with `en` or `eth` are Ethernet.

2. In the router, open the DHCP reservation page.
   On the HG8546M: **LAN Configuration → DHCP Static IP Configuration**.

   ![HG8546M: LAN Configuration → DHCP Static IP Configuration](images/router-dhcp-static-ip.png)

3. Click **New**, enter the gateway's **MAC address** and **IP address** from step 1, and click **Apply**.

The rest of this manual calls that address **GATEWAY-LAN-IP**.

### A2. Wi-Fi only: make sure Wi-Fi connects without anyone logging in

Skip this step if the gateway uses Ethernet.

On many desktop systems the Wi-Fi password is stored in your personal keyring, which only unlocks when you log in.
After a power cut, such a gateway would stay offline until someone logs in at its keyboard.
`homelinkctl diagnose` (Part B) checks this and shows `wifi-autoconnect` as **WARN** if it is a problem.

1. Find your Wi-Fi connection's name:

   ```sh
   nmcli -t -f NAME,TYPE,DEVICE connection show --active
   ```

   Example: `MyHomeWiFi:802-11-wireless:wlan0` means the connection is named `MyHomeWiFi`.

2. Check it:

   ```sh
   nmcli -g connection.permissions,802-11-wireless-security.psk-flags connection show "MyHomeWiFi"
   ```

   * An **empty line followed by `0`** means it is already correct. Go to A3.
   * Anything like `user:yourname` and/or `1` means it only connects after login. Continue.

3. Unlock `sudo` first, so its password prompt does not mix with the Wi-Fi prompt:

   ```sh
   sudo -v
   ```

4. Store the Wi-Fi password system-wide.
   The first line asks for the **Wi-Fi password** without showing it and keeps it out of your shell history.
   Use the version for your shell (`echo $SHELL` tells you which one you use).

   **zsh:**

   ```sh
   read -rs "PSK?Wi-Fi password: "; echo
   sudo nmcli connection modify "MyHomeWiFi" connection.permissions "" 802-11-wireless-security.psk-flags 0 802-11-wireless-security.psk "$PSK"; echo "exit=$?"
   unset PSK
   ```

   **bash:**

   ```sh
   read -rs -p "Wi-Fi password: " PSK; echo
   sudo nmcli connection modify "MyHomeWiFi" connection.permissions "" 802-11-wireless-security.psk-flags 0 802-11-wireless-security.psk "$PSK"; echo "exit=$?"
   unset PSK
   ```

   You should see `exit=0`.

5. Prove the stored password works by reconnecting with it.
   Wi-Fi (and any SSH session) drops for a few seconds:

   ```sh
   sudo nmcli connection up "MyHomeWiFi"
   ```

   Expected: `Connection successfully activated`.
   If it says secrets are required, the password was mistyped: repeat step 4.

**What changed:** the Wi-Fi password now lives in `/etc/NetworkManager/system-connections/`, readable only by the administrator, and the connection starts at boot.
**Undo:** `sudo nmcli connection modify "MyHomeWiFi" connection.permissions user:<your-username> 802-11-wireless-security.psk-flags 1`

### A3. Optional: remove slow boots caused by a missing security chip

Some laptops announce a TPM security chip in firmware but do not provide it to Linux.
The system then waits 90 seconds at every boot, which delays the gateway after a power cut.

Check:

```sh
journalctl -b | grep -i "Timed out waiting for device /dev/tpm"
```

If that prints lines, choose one:

* **Recommended:** enable the chip in the BIOS/UEFI setup (often under Security → "Intel Platform Trust Technology", "AMD fTPM" or "Security Chip").
* **Or** tell the system not to wait: add `systemd.tpm2_wait=0` to the end of the `GRUB_CMDLINE_LINUX_DEFAULT="…"` line in `/etc/default/grub`, then run `sudo grub-mkconfig -o /boot/grub/grub.cfg`.
  Undo by removing it and running the same command.

### A4. Optional: remote administration over SSH

If you will manage the gateway from another computer, allow SSH with keys only:

1. From your other computer: `ssh-copy-id <your-username>@<GATEWAY-LAN-IP>`
2. On the gateway, create `/etc/ssh/sshd_config.d/10-hardening.conf` containing:

   ```text
   PasswordAuthentication no
   KbdInteractiveAuthentication no
   PermitRootLogin no
   PubkeyAuthentication yes
   ```

3. Check and apply: `sudo sshd -t && sudo systemctl reload sshd`
4. From the other computer, confirm `ssh <your-username>@<GATEWAY-LAN-IP>` still works **before** closing your existing session.

---

## Part B — Install HomeLink

### B1. Take a "before" snapshot (recommended)

These commands change nothing.
They save the gateway's current network settings so you can prove later that uninstalling restores them exactly.

```sh
mkdir -p ~/homelink-baseline && cd ~/homelink-baseline
sudo nft list ruleset > nft.txt
sudo ufw status verbose > ufw.txt
ip rule > rules.txt
ip route show table all > routes.txt
UPLINK=$(ip route show default | awk '{print $5; exit}')
sysctl net.ipv4.ip_forward net.ipv4.conf.all.rp_filter net.ipv4.conf.$UPLINK.rp_filter net.ipv4.conf.$UPLINK.src_valid_mark > sysctl.txt
iw dev $UPLINK get power_save > powersave.txt 2>/dev/null
ls /etc/sysctl.d /etc/NetworkManager/conf.d > confdirs.txt
```

If `nft` prints warnings such as `table ip filter is managed by iptables-nft, do not touch!`, that is normal: other software (Docker, ufw, Tailscale) owns those tables.
HomeLink never touches them.

### B2. Get the package

HomeLink is distributed as an Arch Linux package named `homelink-gateway`.

**From a release:** download `homelink-gateway-0.1.0-1-x86_64.pkg.tar.zst` from your HomeLink release page.

**Or build it yourself** (needs the `base-devel`, `go` and `git` packages):

```sh
git clone https://github.com/malise5/HomeLink-VPN.git
cd HomeLink-VPN
make arch-pkg
```

The build runs HomeLink's test suite and ends with `==> Finished making: homelink-gateway 0.1.0-1`.
The package is written to `dist/arch/homelink-gateway-0.1.0-1-x86_64.pkg.tar.zst`.

### B3. Install the package

Choose the section for the gateway's operating system.
If you are not sure which one you have, run `cat /etc/os-release` and look at the `NAME=` line.

#### Arch Linux

1. Open a terminal in the folder that contains the package (the `HomeLink-VPN` folder if you built it in B2, or your downloads folder).
2. Install it:

   ```sh
   sudo pacman -U homelink-gateway-0.1.0-1-x86_64.pkg.tar.zst
   ```

   If you built it yourself, the file is in `dist/arch/`, so use `sudo pacman -U dist/arch/homelink-gateway-0.1.0-1-x86_64.pkg.tar.zst`.

3. Enter your login password when `sudo` asks.
4. pacman lists what it will install.
   Check that the list shows **only** `homelink-gateway-0.1.0-1`, then type `Y` and press Enter:

   ```text
   Packages (1) homelink-gateway-0.1.0-1

   Total Installed Size:  8.89 MiB

   :: Proceed with installation? [Y/n] Y
   ```

   If pacman also lists `nftables`, `iw` or `systemd`, that is fine: they are the only packages HomeLink needs, and they are installed from your normal Arch mirrors.

5. Wait for the installation to finish.
   You should see these lines (other lines in between are normal):

   ```text
   (1/1) installing homelink-gateway
   ==> HomeLink installed. Next steps:
       sudo homelinkctl diagnose
       sudo homelinkctl init --endpoint <your public IP>
       sudo homelinkctl install --dry-run
   :: Running post-transaction hooks...
   (1/4) Creating system user accounts...
   Creating group 'homelink' with GID 955.
   Creating user 'homelink' (HomeLink gateway daemon) with UID 955 and GID 955.
   (2/4) Creating temporary files...
   (3/4) Reloading system manager configuration...
   ```

   The ID numbers (955) may differ on your computer.

6. Confirm the installation:

   ```sh
   homelinkctl version
   ```

   It prints `0.1.0`.

If pacman says `error: failed to commit transaction (conflicting files)`, an older HomeLink installation left files behind: run `sudo pacman -R homelink-gateway` if it is listed by `pacman -Q homelink-gateway`, otherwise contact support with the full message.

#### Arch-based distributions (EndeavourOS, Manjaro, Garuda…)

Use exactly the Arch Linux steps above.
HomeLink recognises these systems as Arch-based, but version 0.1.0 has only been tested on Arch Linux itself, so run Part E's tests carefully before relying on the gateway.

#### Ubuntu 24.04 LTS

Not available in version 0.1.0.
`homelinkctl diagnose` already recognises Ubuntu 24.04, but there is no Ubuntu package yet, and the installer has not been tested on Ubuntu.
Ubuntu support is planned for a later release; until then, use an Arch Linux computer as the gateway.

#### Other systems (Debian, Fedora, openSUSE, Raspberry Pi OS, Windows, macOS)

Not supported.
On other Linux systems `homelinkctl diagnose` reports `os` as `WARN` (not a supported gateway OS); HomeLink has not been tested there and is not built for them.
HomeLink does not run on Windows or macOS; those computers can still use HomeLink as devices, through the WireGuard app (Part D).

#### What installing the package does

* Adds the two HomeLink programs, their services, and a `homelink` system account.
* Creates two empty, owner-only folders: `/var/lib/homelink` and `/etc/homelink`.
* Does **not** start anything or change your network.
  Nothing changes until step B7.

### B4. Check that the computer is ready

```sh
sudo homelinkctl diagnose
```

Example:

```text
HomeLink gateway readiness (read-only)

[OK  ] os                   Arch Linux
[OK  ] wireguard-kernel     available in kernel 7.1.4-arch1-1
[OK  ] tool-nft             /usr/bin/nft
[INFO] tool-wg              wg not installed (optional)
                            -> wireguard-tools adds 'wg show' for manual troubleshooting
[INFO] firewall             frontend: ufw; HomeLink will add tagged allow rules for its interface only
[WARN] docker               Docker is active and sets the iptables FORWARD policy to DROP
                            -> With ufw, HomeLink's 'route allow in on <tunnel>' rule lets tunnel traffic through; the manual's connection test (E2) confirms it
[INFO] tailscale            Tailscale is active; HomeLink uses non-overlapping table, rule priorities and fwmark
[OK  ] uplink               wlan0 via 192.168.100.1 (metric 600)
[OK  ] wifi-autoconnect     Wi-Fi "MyHomeWiFi" connects at boot without a login
[OK  ] home-lan             192.168.100.0/24
[INFO] ipv6                 no global IPv6 on the uplink; tunnel IPv6 egress is blocked (no leaks)
[OK  ] tunnel-prefix        10.77.0.0/24 is free
[OK  ] routing-ids          table 4777, priorities 5100/5101, fwmark 0x4c000000/0xff000000 are free
[INFO] ipv4-forwarding      already enabled on this host
[OK  ] time-sync            NTP synchronized

Result: no blocking issues.
```

How to read it:

| Status | Meaning |
|---|---|
| `OK` | Fine. |
| `INFO` | For your information; nothing to do. |
| `WARN` | Works, but read the advice on the `->` line. |
| `FAIL` | Must be fixed before installing; the `->` line says how. |

The last line must say **no blocking issues** before you continue.

### B5. Create the gateway's identity

```sh
sudo homelinkctl init --endpoint <YOUR-PUBLIC-IP>
```

Example:

```text
Gateway gw-3f9a1c7e5b2d initialized.
  uplink        wlan0 (home LAN 192.168.100.0/24, router 192.168.100.1)
  tunnel        hl0 10.77.0.0/24, gateway 10.77.0.1, UDP port 51820, MTU 1400
  owner key     /etc/homelink/owner.key (id 5d1e8b3a9c4f7e20) - back it up; whoever holds it can approve devices
```

This creates:

* the gateway's own WireGuard key (stays on the gateway forever), and
* your **owner key**, which signs every device approval.

Options you can add (all optional):

| Option | Default | Use it when |
|---|---|---|
| `--port <N>` | `51820` | Another service already uses UDP 51820. Use the same number in Part C. |
| `--dns <a,b>` | `9.9.9.9,149.112.112.112` (Quad9) | You prefer other public DNS servers. Private addresses (like your router) will not work through the tunnel. |
| `--uplink <iface>` | detected | The computer has several network connections and picked the wrong one. |
| `--tunnel <cidr>` | first free `10.x.y.0/24` | You need a specific tunnel subnet. |

`init` runs only once per gateway.

#### Back up the owner key — safely

Whoever has the owner key can approve devices on your gateway.
Keep one offline copy, and **never display it, paste it into a chat, email it, or store it in a cloud note**.

Copy it straight to a USB stick without showing it:

```sh
lsblk -o NAME,SIZE,MOUNTPOINTS          # find where the USB stick is mounted
sudo cp /etc/homelink/owner.key /run/media/<your-username>/<USB-NAME>/homelink-owner.key
sync
```

Then unplug the stick and keep it somewhere safe.

> **If the key was ever exposed** (shown on a shared screen, pasted somewhere), replace it as described in [Replacing the owner key](#replacing-the-owner-key) before approving devices.

### B6. Preview the changes

```sh
sudo homelinkctl install --dry-run
```

Example:

```text
HomeLink will make these changes:
  1. Persist net.ipv4.ip_forward=1 in /etc/sysctl.d/90-homelink.conf and set it now
  2. Add ufw rules 'ufw allow 51820/udp comment homelink' and 'ufw route allow in on hl0 comment homelink'
  3. Turn off Wi-Fi power saving on wlan0 now and in NetworkManager (/etc/NetworkManager/conf.d/90-homelink-wifi.conf)
  4. Keep the machine awake (no suspend, lid close ignored) while HomeLink runs, via homelink-inhibit.service
  5. Enable and start homelink-netd.service
  6. Roll everything back automatically in 10m0s unless you run 'homelinkctl confirm'
You need to:
  - On the router, forward UDP port 51820 to this machine's LAN address.
```

What each step is for:

| Step | Why |
|---|---|
| 1. IP forwarding | Lets the gateway pass your devices' traffic on to the internet, and keeps that working after reboots. |
| 2. ufw rules | Opens the WireGuard port and lets tunnel traffic be forwarded. Tagged `homelink` so they can be told apart from your own rules. Only appears if you use ufw. |
| 3. Wi-Fi power saving off | A dozing Wi-Fi card makes the gateway slow or unreachable. Only appears on Wi-Fi with power saving on. Add `--keep-wifi-powersave` to skip. |
| 4. Keep awake | A sleeping gateway serves nobody, and closing a laptop lid would otherwise suspend it. Add `--allow-suspend` to skip. |
| 5. Start the service | Builds the tunnel and firewall and keeps them in step with your approvals. |
| 6. Safety timer | If anything goes wrong and you cannot confirm, the gateway undoes everything on its own. |

Some lines may not appear on your computer; HomeLink only proposes what is needed.

### B7. Install

1. Run the install, giving yourself 30 minutes to test before the safety timer runs out:

   ```sh
   sudo homelinkctl install --confirm-within 30m
   ```

2. HomeLink prints the same plan as in B6 and asks:

   ```text
   Apply these changes? [y/N]
   ```

   Read the plan, type `y` and press Enter.
   Anything else (or just Enter) cancels, and nothing is changed.

3. After a few seconds you should see:

   ```text
   Installed. Check that the gateway works (and that you can still reach this machine),
   then run 'sudo homelinkctl confirm' within 30m0s, or everything is rolled back automatically.
   ```

4. Check that the service is running:

   ```sh
   systemctl is-active homelink-netd
   ip -br addr show hl0
   ```

   Expected: `active`, then a line starting with `hl0` and showing the gateway's tunnel address, such as `10.77.0.1/24`.

The safety timer is now running: do Parts C, D and E, then confirm.
If the timer runs out first, nothing breaks: HomeLink undoes everything, and you run `install` again.

#### What the plan looks like on your system

The plan depends on how the gateway is set up, not only on its operating system.
Find your setup below; lines marked "always" appear on every system.

| Your setup | Plan lines you will see |
|---|---|
| Any supported system | **Always:** IP forwarding (step 1), start `homelink-netd`, safety timer, and "forward UDP port 51820" on the router. |
| Firewall managed by **ufw** (`sudo ufw status` says `Status: active`) | Two ufw rules tagged `homelink`. |
| No firewall manager (ufw and firewalld both inactive) | No firewall lines: HomeLink's own firewall table is enough. |
| **firewalld** active (`systemctl is-active firewalld` says `active`) | Install stops with `firewall frontend "firewalld" is not supported yet`. Nothing is changed. Use ufw or no firewall manager. |
| **ufw and firewalld** both active | Install stops: HomeLink supports exactly one firewall manager. Disable one of them. |
| **Docker** active **with** ufw | Normal plan (the ufw forwarding rule lets tunnel traffic past Docker's rules). |
| **Docker** active **without** ufw | Install stops with `Docker without ufw drops forwarded traffic`. Enable ufw (`sudo ufw enable` after allowing SSH with `sudo ufw allow 22/tcp`), or use a computer without Docker. |
| Connected by **Wi-Fi**, power saving on, NetworkManager in use | "Turn off Wi-Fi power saving". |
| Connected by Wi-Fi without NetworkManager | A note under "You need to" asking you to turn power saving off yourself. |
| Connected by **Ethernet** | No Wi-Fi line. |
| Laptop or desktop (any) | "Keep the machine awake", unless you add `--allow-suspend`. |
| A second default route (for example a work VPN) **and** strict reverse-path filtering | IP forwarding line also sets `net.ipv4.conf.<uplink>.src_valid_mark=1`. |

## Part C — Forward the port on your router

Your router must send incoming WireGuard traffic (UDP port 51820) to the gateway.
Without this step devices cannot connect from outside your home.

1. Open the router's port forwarding page.
   On the HG8546M: **Forward Rules → IPv4 Port Mapping**.

   ![HG8546M: Forward Rules → IPv4 Port Mapping, before adding a rule](images/router-port-mapping-empty.png)

   > Do **not** use the **DMZ Function** page.
   > DMZ sends *all* incoming traffic to one computer; HomeLink needs only one port.

2. Click **New** and fill in:

   | Field | Value |
   |---|---|
   | Type | User-defined |
   | Enable Port Mapping | ticked |
   | Mapping Name | `HomeLink` |
   | WAN Name | your internet connection (`…_INTERNET_…`; not `TR069` or `VOIP`) |
   | Internal Host | **GATEWAY-LAN-IP** (or pick the gateway's name from the list) |
   | External Source IP Address | leave empty |
   | Protocol | **UDP** |
   | Internal port number | `51820` – `51820` |
   | External port number | `51820` – `51820` |
   | External source port number | leave empty |

   On the HG8546M the form opens below the rule table after you click **New**.
   Fill it in from top to bottom; the port fields each have two boxes (start and end of a range): put `51820` in both.
   If **Internal Host** is a drop-down list, choose the entry showing GATEWAY-LAN-IP; if it is a text box, type the address.
   Leave every field not listed in the table at its default.

3. Click **Apply**.
   The table now shows the rule, enabled:

   ![HG8546M: the HomeLink port mapping rule, enabled](images/router-port-mapping-done.png)

4. Click the rule once to check that it shows **UDP** and **51820** on both sides.

**Other routers:** the [router guide](router-port-forwarding.md) gives step-by-step instructions for Huawei, ZTE, Nokia, TP-Link (web and Deco), Netgear, ASUS, Linksys, D-Link, Tenda, Xiaomi, FRITZ!Box, Google Nest Wifi, eero, OpenWrt, MikroTik, pfSense, OPNsense and UniFi, plus 4G/5G routers, two-router (double NAT) setups, and a generic method for any other router.

**Undo:** tick the rule and click **Delete**.

---

## Part D — Add your first device

Each device has its own key pair.
The **private key** stays on the device; you only give HomeLink the **public key**, which is safe to share.

### D1. Create the tunnel on the device

Screenshots below are from the Android app; the iPhone app has the same fields in a slightly different layout.

1. Open the WireGuard app and tap the blue **+** button (bottom right).

   <img src="images/app-tunnel-list.jpg" alt="WireGuard app: tunnel list with the + button at the bottom right" width="260">

2. Choose **Create from scratch**.

   <img src="images/app-add-menu.jpg" alt="WireGuard app: the + menu with Import from file, Scan from QR code and Create from scratch" width="260">

3. The **Create WireGuard Tunnel** form opens.
   In **Name**, type `home`.
4. Tap the **circular-arrows icon** at the right of the **Private key** field (on iPhone: **Generate keypair**).
   The private key is filled in (hidden), and the **Public key** field shows the matching public key.
5. Leave the app open on this screen while you do D2.

After step 4 the top of the form looks like this:

| Field | What you see |
|---|---|
| Name | `home` |
| Private key | Dots or hidden text. Never share or screenshot it. |
| Public key | 44 characters ending in `=`, for example `kXk2…Rf0=`. This is the key you give HomeLink in D2. |

To copy the public key on Android, tap and hold it, then choose **Copy**.
On iPhone, tap the public key and choose **Copy**.
You can then paste it into a message to yourself and open that message on the gateway computer.

### D2. Approve the device on the gateway

Get the device's public key to the gateway computer.
It is not secret, so you can, for example, send it to yourself in a message and copy it from there.
It is 44 characters long and ends with `=`.

```sh
sudo homelinkctl device add phone --pubkey <DEVICE-PUBLIC-KEY> --internet
```

Example:

```text
Approved "phone" as 10.77.0.2/32 (dev-8c2e4a9f1d30). homelink-netd is applying the change.
# HomeLink device "phone" (dev-8c2e4a9f1d30)
[Interface]
PrivateKey = <paste this device's private key>
Address = 10.77.0.2/32
DNS = 9.9.9.9, 149.112.112.112
MTU = 1400

[Peer]
PublicKey = 7rsbTbKduq1gN9tsYy5P2Ns1luXlQfwidMoqTBMBfsc=
Endpoint = 203.0.113.10:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
```

The device name (`phone`) is your label; use any name up to 64 characters, unique per device.

What the device may reach:

| Option | Device can reach |
|---|---|
| `--internet` | The internet through your home connection. |
| `--lan 192.168.100.20` | One computer on your home network (for example a NAS). |
| `--lan 192.168.100.16/28` | A range of addresses on your home network. |
| `--internet --lan 192.168.100.20` | Both. |
| `--expires 24h` | Add to any of the above: access ends automatically after that time (`90m`, `24h`, `168h` for a week). |

Your router's own address can never be granted.
Devices never see each other or the gateway itself.

### D3. Enter the settings in the app

This is the form you fill in, with every field still empty:

<img src="images/app-create-form.jpg" alt="WireGuard app: Create WireGuard Tunnel form with Interface fields (Name, Private key, Public key, Addresses, Listen port, DNS servers, MTU) and Peer fields (Public key, Pre-shared key, Persistent keepalive, Endpoint, Allowed IPs)" width="300">

Copy the printed values into it, top to bottom:

| Section | App field | What to enter |
|---|---|---|
| Interface | Name | `home` (already done) |
| Interface | Private key | **leave as generated** (the printed `PrivateKey` line is only a placeholder) |
| Interface | Public key | filled in by the app; this is what you gave HomeLink in D2 |
| Interface | Addresses | `Address`, for example `10.77.0.2/32` |
| Interface | Listen port | **leave empty** (shows `(random)`) |
| Interface | DNS servers | `DNS`, for example `9.9.9.9, 149.112.112.112` |
| Interface | MTU | `1400` (replace `(auto)`) |
| Interface | All Applications | leave as is |
| Peer | Public key | `PublicKey` under `[Peer]`: the **gateway's** key, not the phone's |
| Peer | Pre-shared key | leave empty |
| Peer | Persistent keepalive | `25` |
| Peer | Endpoint | `Endpoint`, for example `203.0.113.10:51820` |
| Peer | Allowed IPs | `AllowedIPs`, for example `0.0.0.0/0, ::/0` |

The app labels Persistent keepalive "optional, not recommended", because it uses a little battery.
Set it to `25` anyway: mobile networks drop idle connections, and without it the tunnel can silently stop working.

If your app shows no Peer section, tap **Add peer** at the bottom of the form.

Tap the **save icon** (the disk at the top right) to save the tunnel.

### D4. Connect

1. Turn **off** the device's Wi-Fi, so it uses mobile data (this proves it works from outside your home).
2. In the tunnel list, switch `home` **on**.
   Android shows a key icon in the status bar while the tunnel is on.

   <img src="images/app-tunnel-list.jpg" alt="WireGuard app: the home tunnel switched on" width="260">

### Quicker alternative: let the gateway create the key

If typing a public key is impractical, the gateway can create the device's key and print a complete configuration once:

```sh
sudo homelinkctl device add tablet --generate-key --internet
```

The printed config then includes the device's private key.
Install `qrencode` (`sudo pacman -S qrencode`) to show it as a QR code the app can scan:

```sh
sudo homelinkctl device add tablet --generate-key --internet | qrencode -t ansiutf8
```

In the app: **+ → Scan from QR code**.
The private key is never stored on the gateway, but it was shown on screen: clear the terminal afterwards (`clear`), and prefer the standard method for important devices.

---

## Part E — Test, then confirm

Do these tests with the device on **mobile data** and the tunnel on.

| # | Do | Expected |
|---|---|---|
| E1 | On the gateway: `sudo homelinkctl device list` | Your device shows `active` and a recent `LAST HANDSHAKE` time (shown in UTC). |
| E2 | On the device, open a "what is my IP" website | **YOUR-PUBLIC-IP**, not your mobile provider's address. |
| E3 | On the device, open your router's page (for example `http://192.168.100.1`) | It does **not** load. HomeLink always blocks the router. |
| E4 | Browse normally for a minute, including a video | Pages load without stalling. |

Example `device list`:

```text
NAME   ADDRESS       ACCESS    EXPIRES  STATUS  LAST HANDSHAKE
phone  10.77.0.2/32  internet  -        active  2026-12-06T13:59:05Z
```

If all pass, keep the installation:

```sh
sudo homelinkctl confirm
```

```text
Install confirmed; automatic rollback cancelled.
```

HomeLink now starts automatically at every boot.

**Recommended extra test — power cut:** with the device's tunnel on, run `sudo reboot` on the gateway and do **not** log in afterwards.
The device's internet should return by itself within about a minute of the gateway finishing its boot.

---

## Part F — Everyday use

All commands run on the gateway.

### See the gateway and its devices

```sh
sudo homelinkctl status
```

```text
Gateway   gw-3f9a1c7e5b2d
Tunnel    hl0 10.77.0.0/24, UDP port 51820, MTU 1400
Public key 7rsbTbKduq1gN9tsYy5P2Ns1luXlQfwidMoqTBMBfsc=
Endpoint  203.0.113.10
Daemon    active

NAME   ADDRESS       ACCESS    EXPIRES  STATUS  LAST HANDSHAKE
phone  10.77.0.2/32  internet  -        active  2026-12-06T14:30:12Z
```

`STATUS` is `active` when the device is allowed in, or `inactive: <reason>` (for example after its access expired).

### Add another device

Repeat Part D with a different name, for example `sudo homelinkctl device add laptop --pubkey <KEY> --internet`.

### Remove a device

```sh
sudo homelinkctl device revoke phone
```

```text
Revoked "phone" (dev-8c2e4a9f1d30); its key can never be approved again.
homelink-netd is applying the change.
```

The device loses access within seconds.
Its key is blocked permanently, so a lost or stolen phone cannot be let back in by accident.
To reconnect the same device later, give it a **new** key: in the app, open the tunnel, tap the pencil to edit, tap the circular-arrows icon next to Private key, save, and approve the new public key with `device add`.

### Print a device's settings again

```sh
sudo homelinkctl device config phone
```

### When your public IP changes

Many providers change home IP addresses from time to time, especially after a router restart.
If devices stop connecting, check your public IP (Check 1), then print an updated configuration and change only the **Endpoint** in each device's app:

```sh
sudo homelinkctl device config phone --endpoint <NEW-PUBLIC-IP>
```

### Replacing the owner key

Do this if the owner key may have been exposed.
Devices must be approved again afterwards, because the gateway's identity is recreated.

```sh
sudo homelinkctl uninstall
sudo rm -f /etc/homelink/owner.key /var/lib/homelink/config.json /var/lib/homelink/wireguard.key /var/lib/homelink/grants.json /var/lib/homelink/revoked.json /var/lib/homelink/.lock
sudo homelinkctl init --endpoint <YOUR-PUBLIC-IP>
sudo homelinkctl install --confirm-within 30m
```

Then back up the new key (B5), and repeat Part D for each device, updating the gateway **Public key** in each app.

---

## Part G — Uninstall

### G1. Undo HomeLink's changes

```sh
sudo homelinkctl uninstall
```

```text
All host changes HomeLink made were undone, and its tunnel, routes and firewall table removed.
Kept: devices and gateway identity in /var/lib/homelink, owner key /etc/homelink/owner.key.
Delete them yourself to remove HomeLink completely, then remove the package.
```

HomeLink undoes exactly what its install journal recorded, newest first:
the safety timer, the service, the keep-awake lock, Wi-Fi power saving, the ufw rules it added, and its settings file.
Settings that were already in place before installing (for example IP forwarding that Docker had enabled, or a ufw rule you created yourself) are left alone.

If an undo step fails, HomeLink keeps going with the rest, reports what failed, and keeps its journal; run `sudo homelinkctl uninstall` again after fixing the cause.

### G2. Verify (if you took the snapshot in B1)

```sh
cd ~/homelink-baseline
sudo nft list ruleset 2>/dev/null | diff nft.txt -
sudo ufw status verbose | diff ufw.txt -
ip rule | diff rules.txt -
UPLINK=$(ip route show default | awk '{print $5; exit}')
sysctl net.ipv4.ip_forward net.ipv4.conf.all.rp_filter net.ipv4.conf.$UPLINK.rp_filter net.ipv4.conf.$UPLINK.src_valid_mark | diff sysctl.txt -
iw dev $UPLINK get power_save 2>/dev/null | diff powersave.txt -
ls /etc/sysctl.d /etc/NetworkManager/conf.d | diff confdirs.txt -
```

Each `diff` should print nothing.
The `nft` comparison may show small differences caused by other software (Docker containers starting or stopping, counters); lines mentioning `homelink` must not appear.

### G3. Remove the package

```sh
sudo pacman -R homelink-gateway
```

If you skipped G1, removing the package runs `homelinkctl uninstall` for you first.

### G4. Delete your devices and keys (permanent)

Only do this if you will not use HomeLink on this computer again.
It cannot be undone; approved devices can never reconnect to this gateway afterwards.

```sh
sudo rm -rf /var/lib/homelink /etc/homelink
sudo userdel homelink
```

### G5. Clean up outside the gateway

* Router: delete the `HomeLink` port mapping (Part C) and, if you no longer need it, the DHCP reservation (A1).
* Devices: delete the `home` tunnel in the WireGuard app.
* Wi-Fi (only if you did A2 and want the old behaviour back): see the undo line in A2.

---

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `sudo` says "Sorry, try again" | You typed a different password (for example the Wi-Fi password). | Type your login password for the gateway computer. |
| `read: -p: no coprocess` | You used the bash command in zsh. | Use the zsh version in A2. |
| `this command manages the gateway and must run as root` | You forgot `sudo`. | Put `sudo` in front. |
| `init` says `gateway is already initialized` | `init` runs once. | Nothing to do; or see [Replacing the owner key](#replacing-the-owner-key). |
| `install` says `run 'homelinkctl init' first` | The identity does not exist yet. | Do B5. |
| `install` says `HomeLink is already installed` | An install is in place (maybe unconfirmed). | `sudo homelinkctl confirm`, or `sudo homelinkctl uninstall` and start again. |
| `install` refuses because a file `already exists` | A file HomeLink would create already exists. | HomeLink never overwrites your files. Rename or remove that file if it is not yours, then retry. |
| `install` refuses with `Docker without ufw` | Docker blocks forwarded traffic and no ufw is present. | Install and enable ufw, or run the gateway on a computer without Docker. |
| Device never shows a `LAST HANDSHAKE` | Port forward missing or wrong; wrong endpoint; carrier-grade NAT. | Recheck Part C (UDP, 51820, correct internal host); compare the Endpoint with your current public IP; redo Check 1. |
| Handshake works but no websites load | DNS servers missing in the app. | Enter the DNS servers from the printed config (D3). |
| Some sites stall or load halfway | MTU too high. | Make sure the app's MTU is `1400`. |
| Device shows `inactive: grant has expired` | Its `--expires` time passed. | Revoke it and add it again with a new key, or without `--expires`. |
| `device add` says `this device key was revoked` | Revoked keys are blocked forever. | Generate a new key in the app and use that. |
| After a reboot, devices only reconnect once someone logs in | Wi-Fi password kept in a personal keyring. | Do A2. `diagnose` shows `wifi-autoconnect` as WARN in this case. |
| Gateway takes 1½–2 minutes to come back after a reboot | Missing TPM wait. | Do A3. |
| Everything was undone about 10 (or 30) minutes after installing | The safety timer ran because the install was not confirmed. | Run `install` again, test, and `confirm` in time. |
| Devices stopped connecting after weeks of working | Your public IP changed. | See [When your public IP changes](#when-your-public-ip-changes). |

**Logs** (contain no keys; safe to share with support):

```sh
journalctl -u homelink-netd --since today
```

A healthy start looks like:

```text
Started HomeLink gateway enforcement daemon.
{"level":"INFO","msg":"starting","component":"homelink-netd","version":"0.1.0","state_dir":"/var/lib/homelink"}
```

A line `"reconcile failed … no IPv4 default route"` right after boot followed by `"reconcile recovered"` means the network came up a little after HomeLink; that is harmless.
If it never recovers, the gateway has no network connection: check A2.

---

## Security: what HomeLink does and never does

**Access control**

* Only devices you approved with your owner key can connect.
  Forged, edited, expired or revoked approvals are refused.
* Approved devices reach only what you granted.
  Your router's admin page, the gateway itself and other devices are always blocked.
* Revoking a device takes effect within seconds and its key can never be re-approved.

**Keys**

* The owner key is readable only by the administrator (`/etc/homelink/owner.key`).
* The background service runs as a separate, unprivileged `homelink` account with permission only to manage networking; it can check approvals but cannot create them.
* Device private keys are never stored on the gateway.
* Logs never contain keys.

**Your system**

* HomeLink keeps its firewall rules in its own table (`inet homelink`) and never edits other software's rules.
* It never changes your main routes or default route, SSH, Docker, or Tailscale settings.
* Every change to the computer is recorded and reversible (Part G).
* IPv6 traffic from devices is blocked, so nothing leaks around the tunnel.

---

## Appendix A — Command reference

All commands except `diagnose`, `version` and `help` need `sudo`.

| Command | What it does |
|---|---|
| `homelinkctl diagnose [--json]` | Read-only readiness report. |
| `homelinkctl init --endpoint <ip> [--port N] [--dns a,b] [--uplink iface] [--tunnel cidr] [--mtu N]` | Create the owner key and gateway identity (once). |
| `homelinkctl install [--dry-run] [--yes] [--confirm-within 30m] [--keep-wifi-powersave] [--allow-suspend]` | Show and apply the host changes, with automatic rollback. |
| `homelinkctl confirm` | Keep a new installation. |
| `homelinkctl rollback` | Undo the installation now. |
| `homelinkctl uninstall` | Undo the installation; keep devices and keys. |
| `homelinkctl device add <name> (--pubkey <key> \| --generate-key) [--internet] [--lan list] [--expires 24h] [--endpoint ip]` | Approve a device and print its settings. |
| `homelinkctl device list [--json]` | Devices and their status. |
| `homelinkctl device config <name> [--endpoint ip]` | Print a device's settings again. |
| `homelinkctl device revoke <name>` | Remove a device permanently. |
| `homelinkctl status` | Gateway summary and devices. |
| `homelinkctl version` | Installed version. |

## Appendix B — Everything HomeLink installs or changes

**Installed by the package**

| Path | Purpose |
|---|---|
| `/usr/bin/homelinkctl`, `/usr/bin/homelink-netd` | The programs. |
| `/usr/lib/systemd/system/homelink-netd.service` | The background service (hardened). |
| `/usr/lib/systemd/system/homelink-inhibit.service` | Keep-awake lock. |
| `/usr/lib/sysusers.d/homelink.conf` | Creates the `homelink` account. |
| `/usr/lib/tmpfiles.d/homelink.conf` | Creates `/var/lib/homelink` and `/etc/homelink` with owner-only permissions. |
| `/usr/lib/modules-load.d/homelink.conf` | Loads the kernel's WireGuard module at boot. |

**Created by `init` and `device` commands**

| Path | Contents |
|---|---|
| `/etc/homelink/owner.key` | Owner key (administrator only). |
| `/var/lib/homelink/config.json` | Gateway settings. |
| `/var/lib/homelink/wireguard.key` | Gateway's WireGuard key (service account only). |
| `/var/lib/homelink/grants.json` | Signed device approvals. |
| `/var/lib/homelink/revoked.json` | Permanently revoked approvals and keys. |

**Changed by `install` (all undone by `uninstall`)**

| Change | Where |
|---|---|
| IP forwarding persisted | `/etc/sysctl.d/90-homelink.conf` |
| Two ufw rules tagged `homelink` | ufw |
| Wi-Fi power saving off | `/etc/NetworkManager/conf.d/90-homelink-wifi.conf` and the Wi-Fi card |
| Keep-awake lock | `homelink-inhibit.service` enabled |
| Service | `homelink-netd.service` enabled |
| Install journal | `/etc/homelink/install.json` |

**Created by the running service (removed by `uninstall`)**

| Object | Name |
|---|---|
| Tunnel interface | `hl0` |
| Firewall table | `inet homelink` |
| Routing table and rules | table `4777`, rule priorities `5100` and `5101` |

## Appendix C — Screenshots

| File | Shows | Used in |
|---|---|---|
| `images/router-dhcp-static-ip.png` | HG8546M DHCP reservation page | A1 |
| `images/router-port-mapping-empty.png` | HG8546M port mapping page before adding the rule | Part C |
| `images/router-port-mapping-done.png` | HG8546M port mapping page with the HomeLink rule | Part C |
| `images/app-tunnel-list.jpg` | WireGuard app tunnel list with the + button and `home` switched on | D1, D4 |
| `images/app-add-menu.jpg` | WireGuard app + menu | D1 |
| `images/app-create-form.jpg` | WireGuard app empty tunnel form | D3 |

When adding screenshots, hide public IP addresses, Wi-Fi names and every private key; public keys may stay visible.
