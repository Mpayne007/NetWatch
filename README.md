# NetWatch — Network Device & Telemetry Scanner

A single-page HTML dashboard backed by a small Python agent that scans your LAN
for devices and inspects the telemetry/status data they expose.

## Run

```bash
cd ~/Projects/network-scanner
./start.sh          # or: python3 server.py
```

Then open **http://localhost:8765** in any web browser.

## What it does

- Discovers your local subnet from `/proc/net/route`.
- Reads the kernel ARP table (`/proc/net/arp`) for recently-seen neighbors.
- SSDP/UPnP discovery (multicast `M-SEARCH`).
- mDNS/Bonjour discovery (multicast DNS).
- TCP connect sweep of the subnet (no root/raw sockets required).
- Per-host port scan of common service ports + banner grabbing.
- HTTP telemetry probing of common endpoints (`/status`, `/metrics`, `/api/...`, etc.),
  de-duplicated against SPA fallbacks.
- MAC vendor resolution (embedded OUI + macvendors.com, cached to disk).
- Reverse DNS, device-type classification.
- Live network interface counters from `/proc/net/dev`.

## Notes

- Purely local — nothing leaves your machine except optional MAC-vendor lookups.
- No raw sockets / root needed; scanning uses TCP connect.
- First scan takes ~30-60s on a /24.
