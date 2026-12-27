# Running Eigenwallet on Whonix and Tails

Eigenwallet (GUI, `swap` CLI, and `asb`) automatically detects Whonix and Tails and routes all network traffic through the system Tor SOCKS5 proxy instead of starting the built-in Arti Tor client. This prevents Tor-over-Tor issues on Whonix and works within the Tails firewall.

## How automatic detection works

- **Whonix:** Detected via the official marker file `/usr/share/whonix/marker` (see [Whonix best practices](https://www.whonix.org/wiki/Dev/Project_friendly_applications_best_practices#Programmatically_Detecting_Whonix_.E2.84.A2)).
- **Tails:** Detected via `/etc/amnesia/version`.
- **Default system proxy:** `127.0.0.1:9050` (overridable via `TOR_SOCKS_PROXY=socks5h://host:port` or `TOR_SOCKS_HOST` / `TOR_SOCKS_PORT`).

When a system Tor environment is detected:

- **Internal Arti client is disabled** — no Tor-over-Tor circuits are created.
- **`libp2p-tor`** dials `.onion` and clearnet peers via the system SOCKS5 proxy with remote DNS resolution (`ATYP = 0x03`).
- **`monero-rpc-pool`** routes all Monero RPC requests (including block downloads) through the system SOCKS5 proxy.
- **`electrum-pool` / `bitcoin-wallet`** routes Electrum connections and mempool.space fee requests through the system SOCKS5 proxy.
- **GUI WebView (WebKitGTK)** automatically sets `ALL_PROXY=socks5h://127.0.0.1:9050` (if unset) so price feeds load over Tor, and sets `WEBKIT_DISABLE_DMABUF_RENDERER=1` (if unset) to avoid blank-window GPU rendering issues in VMs.
- **Hidden services (ASB)** are disabled when using an external system Tor proxy.

## Whonix Workstation

1. Download the Linux AppImage (or `.deb`) from the [Releases](https://github.com/eigenwallet/core/releases) page.
2. Make the AppImage executable and launch it:
   ```bash
   chmod +x eigenwallet_*.AppImage
   ./eigenwallet_*.AppImage
   ```
3. Verify in the logs that `Detected system Tor environment; using external SOCKS5 proxy instead of internal Arti client` appears.

## Tails OS

1. Enable **Persistent Storage** in Tails so your wallet files and swap database survive reboots.
2. Place the Eigenwallet AppImage inside `/home/amnesia/Persistent/eigenwallet/`.
3. Launch with persistent data directory:
   ```bash
   chmod +x /home/amnesia/Persistent/eigenwallet/eigenwallet_*.AppImage
   XDG_DATA_HOME=/home/amnesia/Persistent/eigenwallet/data \
     XDG_CONFIG_HOME=/home/amnesia/Persistent/eigenwallet/config \
     /home/amnesia/Persistent/eigenwallet/eigenwallet_*.AppImage
   ```

## Manual SOCKS5 proxy override

On any OS, you can force routing through an external Tor SOCKS5 proxy without a Whonix/Tails marker file:

```bash
TOR_SOCKS_PROXY=socks5h://127.0.0.1:9050 ./eigenwallet_*.AppImage
```
