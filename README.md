# ARP Network Blocker

A small Linux desktop tool (Tkinter + Scapy) that scans your local network, lists the devices it finds, and lets you cut selected devices off by sending forged ARP replies that claim to be the gateway.

> **Authorized use only.** ARP spoofing disrupts other people's connectivity. Run it only on a network you own or have written permission to test. The author takes no responsibility for misuse.

## What it does

- Detects the active interface, gateway IP and subnet.
- Scans the subnet with ARP requests and lists IP and MAC addresses.
- "Block" starts a thread that keeps sending spoofed ARP replies to the selected device. "Unblock" stops it.
- Remembers blocked devices in `blocked_devices.json`.

It is a learning project for how ARP works and why ARP spoofing is a real attack. It has no detection or protection features (for monitoring, see [netguard-secure-network-monitor](https://github.com/M1rwvn/netguard-secure-network-monitor)).

## Quick start

Needs Linux, Python 3, Tk, and root (raw sockets).

```bash
git clone https://github.com/M1rwvn/arp-network-blocker
cd arp-network-blocker
sudo apt install python3-tk
pip install scapy
sudo python3 wifi_manager.py
```

## Known limits

- It only affects devices that accept unsolicited ARP replies. Networks with dynamic ARP inspection or static ARP entries are not affected.
- It spoofs the gateway toward the target only, so it cuts the target off and does not intercept its traffic.
- No tests and no measured results. Treat it as a demo.
- `requirements.txt` lists a `tk` package that is not needed on Linux; install `python3-tk` from your package manager.

## Files

- `wifi_manager.py`: the whole application.
- `DSP-brochore.pdf`: unrelated brochure kept from the original upload.

## License

MIT, see `LICENSE`.
