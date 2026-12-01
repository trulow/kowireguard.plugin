# kowireguard — handoff

Context for anyone picking this up, including future me. The code is in
`kowireguard.koplugin/`; this file is the reasoning behind it.

---

## What this is

A WireGuard VPN client for jailbroken Kindles, driven entirely from KOReader's
menu. It runs `wireguard-go` and `wg` against a real `wg0` TUN interface, so
HTTPS is ordinary HTTPS — no CONNECT proxy, no patched `socket.http` or
`ssl.https`, no hand-rolled certificate validation.

The original brief allowed a userspace-proxy fallback (wireproxy + an HTTP
CONNECT listener) with a long appendix on patching TLS by hand. **That was
never needed.** TUN works on this hardware, so the entire appendix is moot.

**Status:** working, verified end to end on a Kindle Colorsoft. Version 2.0.2.

---

## Verified environment

Everything below was read off the device, not assumed. If you port this, re-check
all of it — most of the bugs in this project came from assuming one of these.

| | |
| --- | --- |
| Device | Kindle Colorsoft, jailbroken, MediaTek |
| Kernel | `5.15.41-lab126`, armv7l, `CONFIG_TUN=y` (built in, no module) |
| KOReader | `v2026.07.2` |
| Userland | BusyBox 1.34.1; real `curl` at `/usr/bin/curl` |
| `/` | ext3, **read-only by default** (`mntroot rw` to change, not persistent) |
| `/mnt/us` | `fuse.fsp`, `allow_other` — modes synthesized, `chmod` is a no-op |
| `/etc/resolv.conf` | symlink → `/var/run/resolv.conf` (tmpfs, writable) |
| iptables | v1.4.15, supports `-C`. `INPUT` policy DROP, `OUTPUT` ACCEPT |
| Binaries built | `wireguard-tools v1.0.20260223`, `wireguard-go v0.0.20250522` |
| ABI | ELF32 ARM EABI5. `wg` → `e_flags 0x05000400` (hard-float); `wireguard-go` → `0x05000002` (Go emits no float attr) |

---

## Architecture

Nine Lua files, ~2,800 lines, all under 465 lines each.

```
_meta.lua        version — single source of truth
main.lua         entry point, lifecycle events, Dispatcher actions
menu.lua         top-level menu + status line
menu_panels.lua  Tunnels / Settings / Diagnostics / About
tunnel.lua       connect, disconnect, resume reassert
state.lua        journal, process probing, status reading
net.lua          routes, policy routing, DNS, firewall
config.lua       wg-quick config parser
util.lua         exec, validation, logging, redaction
```

**Module loading is deliberate.** Siblings load by absolute-path `dofile()`
returning a constructor that takes a shared `env` table — not `require()`.
`require("config")` or `require("net")` would put those names in KOReader's
global module namespace, where they can collide with its own modules.

**Everything persistent lives outside the plugin folder**, so reinstalling
cannot destroy configs:

```
/mnt/us/koreader/plugins/kowireguard.koplugin/   code + bin/
/mnt/us/koreader/kowireguard/                    configs/, settings, log
/var/run/kowireguard/                            journal, runtime logs, staged conf
```

Runtime files stay on tmpfs for three reasons, all load-bearing: USB storage
mode unmounts `/mnt/us` under a running process; the journal wants exactly
tmpfs lifetime (survives a KOReader crash, not a reboot); and the staged config
holds the private key, where `chmod` actually works.

---

## The central design decision

**WireGuard's own encrypted packets must not enter the tunnel they came from.**
Otherwise the interface re-encrypts its own output in a loop — measured on this
device at roughly **20 MB/s**, 702 MB in ten seconds.

There are two ways to arrange that, and the choice matters more than it looks.

### What was built first (wrong)

A host route for the endpoint address via the physical gateway:

```sh
ip route add 76.82.176.94 via 192.168.21.1 dev wlan0
```

This is what both reference implementations in the brief do. It works, and it
shipped through v1.2.0.

**The problem:** it excludes that address for *all* traffic, not just
WireGuard's. If any other service lives at the same public IP — very common when
you self-host a VPN endpoint and a web service behind one address — that service
becomes unreachable through the tunnel. It leaves the device over the physical
interface instead, arriving at the far end from whatever network you happen to
be on.

That's not only a connectivity bug. It's a small privacy leak: traffic you
believe is tunnelled isn't.

### What it does now (right)

Mark WireGuard's own packets and route only those out the physical interface:

```sh
wg set wg0 fwmark 0x4b57
ip route add default via <gw> dev <dev> table 100
ip rule add fwmark 0x4b57 lookup 100
```

The exclusion now keys on the **socket**, not the **address**. Everything else —
including requests to the endpoint's own IP — routes through the tunnel
normally. This is what `wg-quick` does with `Table = auto`.

**Verified on device:** with the mark set, `ip route get <endpoint>` returns
`dev wg0` while the handshake stays healthy and counters stay flat, and a
service sharing the endpoint's public IP returns 200 through the tunnel.

### The gate that must never be removed

```lua
-- tunnel.lua, step 5
wg set wg0 fwmark <mark>
wg show wg0 fwmark        -- must echo the mark
-- abort if it does not
```

Without a working fwmark, installing the split-default routes starts the loop
immediately with nothing to stop it. The gate **fails closed** — connect aborts
before any tunnel route is installed. There is a test for exactly this
(`fwmark_test.lua` in the dev notes below).

### Teardown ordering also matters

Tunnel routes come out **before** the policy rule. Reverse it and WireGuard's
packets fall back to the main table while the split default is still installed —
the loop again, briefly. Documented in `tunnel.lua` and pinned by a test.

---

## Bugs found on hardware

These are the ones no amount of desk testing would have caught. Each now has a
check that runs before packaging.

| Bug | How it showed up |
| --- | --- |
| `wgBin()` / `wgGoBin()` called after they moved into `state.lua` | Resolved as nil globals — **crashed KOReader on connect** |
| Process detection parsed `ps` | This device's `ps` prints command names without arguments, so the interface name could never match — a live process read as dead |
| Plugin dir arrives **relative** from KOReader | Path validator requires a leading slash; config loading rejected |
| `DataStorage:getDataDir()` also relative | Same bug again, after I fixed it once and treated it as a one-off rather than a property of the platform |
| KOReader instantiates plugins **per UI** | `init()` runs again when a book is opened — **startup reconciliation tore down a live tunnel** |
| Resume repair failed silently | No default route yet after wake → couldn't repair → returned success with no log. 1.38 GiB of self-encrypted traffic before the next resume event |
| Looping warning appended as line 5 of the status text | Menu truncation hid it; a looping tunnel displayed as `Connected` |
| BusyBox rejects routing table IDs > 255 | Picked 51820 (WireGuard's port) for cosmetic reasons without checking |

Also caught before hardware: PID recycling in teardown (the launch PID belongs
to a subshell that exits immediately), an `onClose` alias that could disconnect
on unrelated widget closes, and `wireguard-go` logging nothing on success (now
runs `LOG_LEVEL=verbose`, log truncated per connect).

---

## Things that are true and will bite you

- **`chmod` does nothing on `/mnt/us`.** Modes are synthesized by the FUSE
  layer. The private key in a config file is readable by anyone with USB access.
  Say so plainly; don't claim otherwise in UI or docs.
- **`ls -l` proves nothing about a binary there either.** The only valid test is
  executing it.
- **A dynamically linked `wg` dies instantly and silently** on the Kindle. Run
  `file` on the build host before copying.
- **BusyBox `wget` has no working TLS on this device** — it fails with or
  without the tunnel. Use `curl` for shell testing. KOReader uses LuaSocket and
  LuaSec in-process and is unaffected. This cost several debugging rounds.
- **`/` is read-only by default.** Anything writing to `/etc` fails after a
  reboot unless you `mntroot rw` first. This killed an earlier `#Host` feature.
- **`touchmenu_instance` does not exist in KOReader v2026.07.2**, so in-place
  menu refresh calls are no-ops. The status line updates on menu *open*; back
  out and reopen to refresh.
- **`wifid` rewrites `resolv.conf`** on Wi-Fi state changes and the plugin
  cannot prevent it. Result is a DNS leak, not an outage; the status line
  reports drift when detected.
- **If your WireGuard server runs on your own home connection**, "what is my IP"
  is useless as a test — traffic hairpins out the same router either way. Use
  `ip route get 1.1.1.1` (expect `dev wg0`) or `traceroute`.

---

## Features deliberately removed

**`#Host` overrides and port redirects** (shipped in 1.1.0 / 1.2.0, removed in
2.0.0). These wrote hostname→IP mappings to `/etc/hosts` and added an iptables
REDIRECT, as a workaround for the host-route limitation. Once the exclusion
moved to fwmark, the workaround became unnecessary — and it took the read-only
rootfs problem with it. Don't reintroduce them; fix the routing instead.

**`PostUp` / `PreDown` are parsed and ignored, never executed.** Running
provider-supplied shell as root on a device whose only recovery path is SSH is
not a trade worth making. The import screen lists what it ignored.

**IPv6 is stripped with a logged reason.** Kindle kernels ship without
`CONFIG_IPV6_TUNNEL` and Wi-Fi carries only a link-local v6 address. Incidental
benefit: no v6 path to leak through.

---

## Development

Lua 5.1 / LuaJIT, no dependencies beyond KOReader's.

Checks to run before any commit:

```sh
cd kowireguard.koplugin

# syntax
for f in *.lua; do luajit -bl "$f" /dev/null >/dev/null || echo "FAIL $f"; done

# no global writes
for f in *.lua; do echo "$f $(luajit -bl $f | grep -c GSET)"; done

# no non-stdlib global reads — catches a local that moved between files
for f in *.lua; do
  luajit -bl "$f" | grep GGET | sed 's/.*; *"//; s/".*//' | sort -u
done
```

That last check exists specifically because splitting a module once left
`tunnel.lua` calling helpers that had moved into `state.lua`, where they
resolved as nil globals and crashed on connect.

### Test suites written during development

Not in the repo — they stub KOReader's modules and live outside the plugin. Worth
recreating if you make substantive changes:

- **functional** (47 checks): validators, redaction, config parsing, firewall
  rule construction, formatting, PID safety
- **fwmark gate**: proves connect aborts before installing tunnel routes when
  the mark fails to apply
- **teardown**: completeness, ordering (routes before rule), idempotency
- **resume paths**: six states — repaired, retry, gone, and combinations
- **reinit ownership**: five scenarios proving a book-open doesn't tear down a
  live tunnel while a real crash still does
- **path normalization**: nine input shapes including `.`, `./`, relative,
  trailing and doubled slashes

---

## If you pick this up

**Known small issue, unfixed:** `status()` runs three `ip route get` calls per
menu refresh and writes each to the log, which floods it. Contained and
cosmetic. I left it alone because this project produced several bugs from
changes made without a device to test on, and tidying blind wasn't worth the
risk. Fix it with a device in hand.

**Untested:** USB-while-connected (`onUsbPlugIn` tears down before storage mode
unmounts `/mnt/us`). Implemented, never exercised.

**Open question worth revisiting:** `PersistentKeepalive` is a per-config
choice. Behind carrier-grade NAT, 25 seconds holds the mapping open; at home
it's an unnecessary radio wake every 25s on a small battery. Current default
honours whatever the config says.

---

## Credits

Builds on prior art from
[wtb04/wireguard.koplugin](https://github.com/wtb04/wireguard.koplugin) and
[victoria-riley-barnett/koreader-tailscale](https://github.com/victoria-riley-barnett/koreader-tailscale),
which established that userspace WireGuard and Go networking binaries work on
this class of hardware.
