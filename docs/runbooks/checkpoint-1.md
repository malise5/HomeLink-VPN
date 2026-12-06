# Checkpoint 1: real-hardware gateway test

Goal: prove the gateway on the Arch laptop with a real phone on mobile data, then prove that uninstall leaves the laptop as it was.
Time: about 45 minutes.
Every command that changes something is marked **(changes)** and has its undo next to it.

## Safety net

* `homelinkctl install` rolls itself back automatically unless you run `sudo homelinkctl confirm` in time.
* HomeLink never touches SSH, Tailscale, Docker, or the main routing table, so SSH over Tailscale keeps working throughout.
* Undo at any point: `sudo homelinkctl rollback`.
* If `homelinkctl` itself is broken, the manual undo list is at the end of this page.

## Before you start

* The router has a DHCP reservation: MAC `74:df:bf:51:f0:c1` to `192.168.100.55`.
* The phone has the WireGuard app installed.
* The laptop is on mains power.
* You know the router's WAN IP (Status, WAN Information, `2_INTERNET_R_VID_69`).

## 1. Baseline (read-only)

```sh
mkdir -p ~/homelink-baseline && cd ~/homelink-baseline
sudo nft list ruleset > nft.txt
sudo ufw status verbose > ufw.txt
ip rule > rules.txt
ip route show table all > routes.txt
sysctl net.ipv4.ip_forward net.ipv4.conf.all.rp_filter net.ipv4.conf.wlan0.rp_filter net.ipv4.conf.wlan0.src_valid_mark > sysctl.txt
iw dev wlan0 get power_save > powersave.txt
ls /etc/sysctl.d /etc/NetworkManager/conf.d > confdirs.txt
```

## 2. Install the package (changes)

```sh
cd ~/dev/HomeLink-VPN && make arch-pkg
sudo pacman -U dist/arch/homelink-gateway-0.1.0-1-x86_64.pkg.tar.zst
```

Expected: no additional packages are pulled in (nftables, iw and systemd are already installed).
This adds files and the `homelink` system user only; it changes no network settings.
Undo: `sudo pacman -R homelink-gateway`.

## 3. Readiness and identity (changes HomeLink's own state only)

```sh
sudo homelinkctl diagnose
sudo homelinkctl init --endpoint <router WAN IP>
```

Expected: `init` reports uplink `wlan0`, home LAN `192.168.100.0/24`, a tunnel subnet such as `10.77.0.0/24`, port 51820, MTU 1400.
Back up `/etc/homelink/owner.key` somewhere offline: whoever holds it can approve devices.

## 4. Host changes (changes)

```sh
sudo homelinkctl install --dry-run
sudo homelinkctl install --confirm-within 30m
```

Read the plan before answering `y`.
Expected plan on this laptop: persist `net.ipv4.ip_forward=1`; two ufw rules (`allow 51820/udp`, `route allow in on hl0`); Wi-Fi power saving off; keep-awake; start `homelink-netd`; automatic rollback in 30 minutes.
No `src_valid_mark` change is expected, because `wlan0` uses loose reverse-path filtering.
Check: `systemctl status homelink-netd` is active, and `ip link show hl0` exists.

## 5. Router port mapping (changes, on the router)

Forward Rules, IPv4 Port Mapping, Add:

* Type: User-defined; Enable: on.
* WAN Name: `2_INTERNET_R_VID_69`.
* Internal Host: `192.168.100.55`.
* Protocol: UDP; External port 51820 to 51820; Internal port 51820 to 51820.

Undo: delete the mapping.

## 6. Add the phone (changes HomeLink's own state only)

Recommended (the phone's key never leaves the phone):

1. In the WireGuard app: Add tunnel, Create from scratch, name it `home`, tap Generate.
2. Get the public key to the laptop (it is not secret; for example, send it to yourself).
3. Run `sudo homelinkctl device add phone --pubkey <public key> --internet`.
4. Copy the printed values into the app: Addresses, DNS servers, MTU, then Add peer with Public key, Endpoint, Allowed IPs and Persistent keepalive 25.

Quicker alternative (the key is created on the laptop and shown once): `sudo homelinkctl device add phone --generate-key --internet`, then type or scan the printed config.

## 7. Tests (phone on mobile data, Wi-Fi off)

| # | Do | Expect |
|---|---|---|
| T1 | Turn the tunnel on; run `sudo homelinkctl device list` | `phone` active, with a recent last handshake |
| T2 | Open an IP-echo website on the phone | The router's WAN IP, not the mobile carrier's |
| T3 | Open `http://192.168.100.1` on the phone | Fails (router admin is always blocked) |
| T4 | From the Fedora laptop: `ssh malise@100.109.67.82` | Works as before |
| T5 | Browse normally for a minute | Pages load without stalls (MTU is right) |
| T6 | `sudo homelinkctl device revoke phone` | The phone loses internet within seconds |
| T7 | Re-add the phone with a new key (step 6) | Works again; the old key is refused |
| T8 | Optional: `sudo reboot`, wait, keep the phone tunnel on | The phone reconnects about 20 s after the laptop is back |

Then keep the install: `sudo homelinkctl confirm`.

## 8. Uninstall check (changes)

```sh
sudo homelinkctl uninstall
cd ~/homelink-baseline
sudo nft list ruleset | diff nft.txt - ; sudo ufw status verbose | diff ufw.txt -
ip rule | diff rules.txt - ; sysctl net.ipv4.ip_forward net.ipv4.conf.all.rp_filter net.ipv4.conf.wlan0.rp_filter net.ipv4.conf.wlan0.src_valid_mark | diff sysctl.txt -
iw dev wlan0 get power_save | diff powersave.txt - ; ls /etc/sysctl.d /etc/NetworkManager/conf.d | diff confdirs.txt -
```

Expected: no differences, except Docker or Tailscale churn in `nft.txt` (counters, Docker's own rules).
To keep using HomeLink afterwards, repeat step 4 and confirm.

## 9. Send back

* The output of the T1 `device list` and of `sudo homelinkctl status`.
* `journalctl -u homelink-netd --since today` (it contains no keys).
* The diffs from step 8.
* Anything that surprised you.

## Manual undo (only if homelinkctl cannot run)

```sh
sudo systemctl disable --now homelink-netd homelink-inhibit
sudo systemctl stop homelink-autorollback.timer
sudo ip link del hl0
sudo ip rule del pref 5100; sudo ip rule del pref 5101
sudo ip route flush table 4777
sudo nft delete table inet homelink
sudo ufw delete allow 51820/udp
sudo ufw route delete allow in on hl0
sudo rm -f /etc/sysctl.d/90-homelink.conf /etc/NetworkManager/conf.d/90-homelink-wifi.conf
sudo iw dev wlan0 set power_save on
sudo rm -f /etc/homelink/install.json
```

Run only the ufw lines for rules that were not there before (see `ufw.txt`), and leave `ip_forward` alone: Docker needs it on.
