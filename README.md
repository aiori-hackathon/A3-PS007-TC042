# A3-PS007-TC042
Privacy-Aware IPv6 IoT Security Monitoring Across Address Rotation  
Maps traffic based on port via OpenvSwitch to session ids

## Team Members
Nishant Majumdar  
Sayan Ghosh  
Dr Avijit Mondal

# YouTube Video link

https://www.youtube.com/watch?v=EdSLA-Ccn4k - Team Introduction  
https://www.youtube.com/watch?v=1-zt2yrMSWA - Demo Video and Project Overview

---

## 1. Project Overview & Architectural Highlights

Modern Internet of Things (IoT) devices in IPv6 subnets can use **RFC 8981 (Privacy Extensions for SLAAC)** to reduce address-based tracking. The Mininet profile configures a 60-second preferred lifetime for temporary addresses; actual kernel rotation timing can vary.

Some Network Intrusion Detection Systems (NIDS) correlate rotating addresses with Layer 2 Ethernet MAC addresses (`Ether.src`). PS-007's attribution path instead uses VLAN/session anchors. Per-IP rate limiting can be evaded by address rotation when each address stays below its configured threshold.

### The PS-007 Solution:
1. **MAC-minimized attribution:** The attribution logic does not read or store `Ether.src`; it uses VLAN/session anchors instead.
2. **Deterministic Link-Anchor Attribution:** OpenFlow 1.3 pushes an 802.1Q VLAN tag (`4100 + in_port`) on mirrored packets. The monitor derives a local session anchor (`SES-PORTxx`) directly from physical switch topology.
3. **Epoch-Keyed Pseudonyms:** Anchors map to 8-character pseudonyms:
   $$P = \text{HMAC-SHA256}(K_{\text{epoch}}, \; \text{tenant} \parallel \text{session})[0:8]$$
   *(Implemented as `P = HMAC(K_epoch, tenant || session_id)[:8]`)*
   The configured epoch is 300 seconds. The mutable key buffer is overwritten before replacement; this does not guarantee erasure of all memory copies.
4. **Passive RFC 4862 DAD Tracking (Primary Mode A):** IoT clients remain 100% black boxes running standard Linux kernel networking. Rotations are captured passively via Duplicate Address Detection Neighbor Solicitations with strict rate bounding.
5. **Multi-Layer Protocol Anomaly Detection:** Replaces flawed Median Absolute Deviation (MAD) heuristics with RFC 4861 token buckets, $n$-of-$m$ hysteresis, CUSUM drift detection, target cardinality scanning, and RFC 6105 RA-Guard.
6. **SDN Quarantine Attempt:** On selected alerts, the monitor attempts to install an OpenFlow 1.3 drop flow on switch `s1`. Verify the installed rule and its effect in OVS; mitigation latency and packet suppression have not been measured.
7. **Integrated Web SOC Dashboard:** Clean monitoring web dashboard running on Flask, packaged directly into `monitor.py` on `http://localhost:5000` with dedicated pages for client tracking, 2D topology mapping, attack logs, live stream console, and IP rotation chains.

### Configured Project Statistics

These are implementation settings, not benchmark results:

| Item | Configured value |
| --- | --- |
| Mininet topology | 1 Open vSwitch bridge, 1 router, 1 monitor, and 5 IoT clients (8 nodes, 7 links) |
| IPv6 network | `fd00:abcd::/64` |
| Monitor mirroring | VLAN ID is calculated as `4100 + switch ingress port` |
| Temporary IPv6 addresses | 60-second preferred lifetime and 120-second valid lifetime; actual address rotation timing may vary |
| Pseudonyms | 8 hexadecimal characters; 300-second epoch by default |

No reproducible live-run data currently supports detection/false-positive rates, alert or OpenFlow latency, packet loss, or mitigation effectiveness. Do not interpret the configured lifetimes or thresholds as measured performance. See [implementation parameters and test evidence](src/Data%20and%20Testing.md).

For the architecture, module descriptions, and documented limitations, see [`src/README.md`](src/README.md).
For implementation parameters, test coverage, and the status of performance evaluation, see [`src/Data and Testing.md`](src/Data%20and%20Testing.md).
For current AIORI integration status and unverified requirements, see [`src/AIORI_INTEGRATION.md`](src/AIORI_INTEGRATION.md).

---

## 2. Physical Network Topology

```mermaid
flowchart TD
    subgraph LAN ["One IPv6 Subnet: fd00:abcd::/64"]
        R1["Gateway Router (r1)<br>fd00:abcd::1 (radvd)"]
        S1["Open vSwitch (s1)<br>OpenFlow 1.3 Port Tagging"]
        M1["Security Monitor (m1)<br>fd00:abcd::2 (Promiscuous Sniffer)"]
        
        H1["IoT Client h1<br>(RFC 8981 temporary addresses)"]
        H2["IoT Client h2<br>(RFC 8981 temporary addresses)"]
        H3["IoT Client h3<br>(RFC 8981 temporary addresses)"]
        H4["IoT Client h4<br>(RFC 8981 temporary addresses)"]
        H5["IoT Client h5<br>(RFC 8981 temporary addresses)"]
    end

    R1 <-->|"Port 1 (wire: 5)"| S1
    S1 -->|"Port 2: Mirrored Copy (VLAN 4100 + in_port)"| M1
    H1 <-->|"Port 3 (wire: 7)"| S1
    H2 <-->|"Port 4 (wire: 8)"| S1
    H3 <-->|"Port 5 (wire: 9)"| S1
    H4 <-->|"Port 6 (wire: 10)"| S1
    H5 <-->|"Port 7 (wire: 11)"| S1

    style LAN fill:#0b1329,stroke:#38bdf8,stroke-width:2px,stroke-dasharray: 5 5,color:#38bdf8

    classDef router fill:#7c2d12,stroke:#fb923c,stroke-width:2px,color:#ffffff;
    classDef switch fill:#1e3a8a,stroke:#38bdf8,stroke-width:3px,color:#ffffff;
    classDef monitor fill:#064e3b,stroke:#34d399,stroke-width:2px,color:#ffffff;
    classDef client fill:#1e293b,stroke:#a78bfa,stroke-width:2px,color:#ffffff;

    class R1 router;
    class S1 switch;
    class M1 monitor;
    class H1,H2,H3,H4,H5 client;
```

---

## 3. Micro-VLAN & Wireless LAN (WLAN) IoT Architecture

Enterprise, industrial (IIoT), smart-building, and healthcare IoT deployments may connect devices wirelessly over Wi-Fi or mesh technologies such as Thread, Zigbee, and Matter via 6LoWPAN border routers.

While wired Ethernet switches provide a physical 1-to-1 port anchor (`in_port`), wireless networks introduce two critical architectural challenges:
1. **Shared Broadcast Medium & Peer-to-Peer Attack Surface:** In a traditional flat WLAN (shared SSID/BSS), all wireless stations share the same Layer 2 broadcast domain. A compromised sensor can transmit rogue Router Advertisements (RFC 6105) or spoof Neighbor Advertisements directly over the air to neighboring peer devices.
2. **Loss of Physical Port Anchoring:** Multiple wireless IoT devices connect through the same physical Access Point (AP) radio and uplink port, making physical switch port attribution insufficient on its own.
3. **MAC Randomization Conflict:** Modern wireless IoT devices frequently randomize their Wi-Fi MAC addresses. Since PS-007 strictly enforces **Zero Hardware MAC Fingerprinting** (dropping `Ether.src` at ingress), traditional MAC-based client tracking is fundamentally disallowed.

To solve this, PS-007 incorporates **Micro-VLAN (Micro-Segmentation / Per-Station PVLAN)** technology for wireless environments.

```mermaid
flowchart TD
    subgraph Wireless ["Wireless IoT Air Interface (IEEE 802.11 / WPA3)"]
        W1["Wireless IoT Sensor 1<br>(Micro-VLAN 201)"]
        W2["Wireless IoT Sensor 2<br>(Micro-VLAN 202)"]
        WA["Attacker IoT Device<br>(Micro-VLAN 203)"]
    end

    subgraph AP ["Enterprise Access Point / Border Router"]
        Isolation["L2 Station Isolation Engine<br>(Peer-to-Peer Traffic Blocked)"]
        VlanTag["802.1Q Tagging Engine<br>(Dynamic MPSK / 802.1X / RADIUS)"]
    end

    subgraph Wired ["Open vSwitch SDN Datapath (s1)"]
        OVS["OpenFlow 1.3 Datapath<br>Table 0: Flow Prioritization"]
        Mirror["SPAN Mirror Port 2<br>(Preserves 802.1Q Micro-VLAN)"]
    end

    subgraph Monitor ["PS-007 Security Monitor (m1)"]
        Ingress["Zero-MAC Ingress: Drop Ether.src"]
        Anchor["Extract Micro-VLAN Session Anchor<br>SES-VLAN0201, SES-VLAN0202, SES-VLAN0203"]
        Pseudo["Derive Ephemeral Pseudonym P<br>HMAC-SHA256(K_epoch, tenant || SES-VLAN)[:8]"]
        Detect["Real-Time Anomaly Detectors & SDN Mitigation"]
    end

    W1 -->|"802.11 Frame"| Isolation
    W2 -->|"802.11 Frame"| Isolation
    WA -->|"802.11 Frame"| Isolation

    Isolation --> VlanTag
    VlanTag -->|"802.1Q Tagged Trunk"| OVS
    OVS --> Mirror
    Mirror --> Ingress
    Ingress --> Anchor
    Anchor --> Pseudo
    Pseudo --> Detect

    Detect -.->|"Active Auto-Quarantine:<br>dl_vlan=203 actions=drop"| OVS

    classDef client fill:#1e293b,stroke:#a78bfa,stroke-width:2px,color:#ffffff;
    classDef ap fill:#7c2d12,stroke:#fb923c,stroke-width:2px,color:#ffffff;
    classDef ovs fill:#1e3a8a,stroke:#38bdf8,stroke-width:2px,color:#ffffff;
    classDef monitor fill:#064e3b,stroke:#34d399,stroke-width:2px,color:#ffffff;

    class W1,W2,WA client;
    class Isolation,VlanTag ap;
    class OVS,Mirror ovs;
    class Ingress,Anchor,Pseudo,Detect monitor;
```

---

### 3.1 Micro-VLAN Mechanism in Wireless Networks

Micro-VLANs extend the principle of Private VLANs (PVLANs) and station isolation down to individual wireless endpoints:

1. **Layer 2 Station Isolation (Client Isolation):**
   The wireless Access Point disables peer-to-peer forwarding on the BSS. Wireless stations cannot communicate directly over radio frequencies; all traffic is forced upstream into the wired distribution switch.
2. **Dynamic Per-Station VLAN Steering:**
   During Wi-Fi association and authentication, the AP/WLC assigns each wireless IoT client a unique 802.1Q Micro-VLAN identifier. This is achieved via:
   * **802.1X / RADIUS Dynamic VLANs (RFC 3580):** Authenticated via EAP-TLS using unique device certificates.
   * **Multi-Pre-Shared Key / Identity PSK (MPSK / iPSK):** Headless IoT devices (which lack 802.1X supplicants) connect using individual pre-shared keys. The AP maps each unique PSK directly to a dedicated Micro-VLAN without requiring client-side agents.
   * **WPA3-Enterprise & 6LoWPAN Border Routers:** Assigns unique virtual interface IDs (VIFs) mapped to distinct VLAN tags for Thread/Matter networks.
3. **Wire-Format 802.1Q Tagging:**
   The AP encapsulates each station's traffic with its designated 802.1Q Micro-VLAN tag before pushing it across the wired Ethernet trunk to Open vSwitch (`s1`).

---

### 3.2 Proposed Session Anchoring in WLAN Environments

This is a design proposal only; PS-007 has not been tested with a physical wireless AP or verified station-to-Micro-VLAN provisioning.

In a Micro-VLAN wireless architecture, PS-007 functions seamlessly without requiring any code modifications:

1. **Logical Anchor Extraction:**
   When packets arrive at the monitor from the mirrored trunk port, the Attribution Engine reads the 802.1Q tag. In WLAN deployments, the tag corresponds to the station's Micro-VLAN ID rather than a physical switch port:

   $$
   \text{Session Anchor} = \text{SES-VLAN} \parallel \text{pad}_4(\mathrm{VID})
   $$

2. **MAC-minimized attribution:**
   The attribution path does not read or store `Ether.src`. Continuity depends on an externally provisioned, stable Micro-VLAN binding; that provisioning is not implemented here.
3. **Ephemeral Pseudonym Derivation:**
   The invariant session anchor maps to an ephemeral pseudonym $`P`$:

   $$
   P = \text{HMAC-SHA256}\Big(K_{\text{epoch}}, \; \text{tenant} \parallel \text{SES-VLAN}\Big)\Big|_{0..7}
   $$

4. **Passive RFC 4862 DAD Tracking:**
   As the wireless device rotates its temporary RFC 8981 IPv6 addresses over the air, Duplicate Address Detection Neighbor Solicitations (DAD NS) are captured and bound to the same pseudonym $`P`$.

---

### 3.3 Proposed Wireless Quarantine (Unverified)

The following describes a possible deployment architecture, not a tested PS-007 wireless feature.

Under the PS-007 Micro-VLAN architecture:
* If a controller and switch support the described VLAN flow, an operator could apply a rule matching the offending Micro-VLAN:
  ```bash
  ovs-ofctl add-flow s1 "table=0,priority=65000,dl_vlan=203,actions=drop"
  ```
* **Unmeasured isolation:** Rule-installation latency, packet suppression, packet loss, and impact on other stations have not been measured.
* **Unverified integration:** The example VLAN mapping and the `/api/quarantine/release?vlan=203` route are not confirmed as an implemented end-to-end wireless workflow.

---

### 3.4 Hardware & Vendor Compatibility Matrix

| Vendor / Platform | Wireless Micro-VLAN Technology | Attribution Anchor | Client Agent Required? |
| :--- | :--- | :---: | :---: |
| **Cisco Catalyst / Meraki** | Identity PSK (iPSK) / Dynamic RADIUS VLAN | 802.1Q Micro-VLAN | **No (Black Box)** |
| **Aruba / HPE Networking** | Multi-Pre-Shared Key (MPSK) + ClearPass | 802.1Q Micro-VLAN | **No (Black Box)** |
| **Ruckus Wireless** | Dynamic PSK (DPSK) + SmartZone | 802.1Q Micro-VLAN | **No (Black Box)** |
| **Ubiquiti UniFi** | Private Pre-Shared Keys (PPSK) | 802.1Q Micro-VLAN | **No (Black Box)** |
| **OpenWrt / Linux Hostapd** | `vlan_file` / Dynamic VLAN (`hostapd.vlan`) | 802.1Q Micro-VLAN | **No (Black Box)** |
| **Thread / 6LoWPAN** | Border Router Virtual Interface (VIF) Tagging | 802.1Q Micro-VLAN | **No (Black Box)** |

---

## 4. Quick Start Guide (One-Click Docker)

[![Docker Hub Image](https://img.shields.io/badge/Docker%20Hub-nishantmajumdar%2Fps007--ipv6--monitor-blue?logo=docker)](https://hub.docker.com/r/nishantmajumdar/ps007-ipv6-monitor)

The complete SDN emulation, Open vSwitch daemon, zero-MAC sniffer engine, and Web SOC Dashboard are published on Docker Hub:  
👉 **Docker Repository:** [hub.docker.com/r/nishantmajumdar/ps007-ipv6-monitor](https://hub.docker.com/r/nishantmajumdar/ps007-ipv6-monitor)

### Host Prerequisite (Required for XTerm GUI Windows)
The host system must have the `xhost` utility installed so Docker can display GUI XTerm windows on your desktop. If `xhost` is not installed, the first command will fail and XTerm windows inside Mininet will not open:

- **Ubuntu / Debian:**
  ```bash
  sudo apt update
  sudo apt install -y x11-xserver-utils
  ```
- **Arch Linux / CachyOS:**
  ```bash
  sudo pacman -S --needed xorg-xhost
  ```

---

### Run the Container
Execute the following commands on your host terminal:

```bash
# 1. Allow container to display GUI xterm windows on host
xhost +local:root

# 2. Run container (Docker will automatically fetch the ~84 MB image from Docker Hub)
docker run -it --privileged \
  -e DISPLAY=$DISPLAY \
  -v /tmp/.X11-unix:/tmp/.X11-unix:rw \
  -v /lib/modules:/lib/modules:ro \
  -p 5000:5000 -p 8765:8765 \
  nishantmajumdar/ps007-ipv6-monitor:latest
```

**Single-line copy-paste command:**
```bash
xhost +local:root && docker run -it --privileged -e DISPLAY=$DISPLAY -v /tmp/.X11-unix:/tmp/.X11-unix:rw -v /lib/modules:/lib/modules:ro -p 5000:5000 -p 8765:8765 nishantmajumdar/ps007-ipv6-monitor:latest
```

*(Or if you have cloned this repository: `cd src && xhost +local:root && docker compose run --rm --service-ports ps007-monitor`)*

---

### 4.1 Evaluator Step-by-Step Guide (`mininet>` Prompt)

Once the container boots, you are at the Mininet CLI prompt (`mininet>`). Follow these simple steps:

#### Step 1: Start the Security Monitor on `m1` (Launches Web UI)
From within Mininet, open a terminal window for monitor node `m1`:
```bash
mininet> xterm m1
```
Then, inside the newly opened `m1` terminal, launch the monitor:
```bash
python3 monitor.py
```
*(Or if running headless without X11: `mininet> m1 python3 monitor.py &`)*

**Once `monitor.py` starts, open your web browser to:**
```
http://localhost:5000
```
*(Or click the clickable link printed in the `m1` terminal banner).*

---

#### Step 2: Generate Benign Traffic & Observe RFC 8981 Rotations
From within Mininet, launch shells for clients:
```bash
mininet> xterm h1 h2 h3
```
Then, inside client `h1`, ping the Gateway router:
```bash
ping -6 -c 5 fd00:abcd::1
```
*(Or directly from Mininet CLI: `mininet> h1 ping -6 -c 5 fd00:abcd::1`)*

*What happens:*
* Client `h1` emits RFC 4862 DAD Neighbor Solicitations.
* The Attribution Engine binds addresses to physical switch ports (`SES-PORT03`) and maps them to pseudonyms.
* Clients appear on the dashboard client table and 2D network map.
* The Mininet profile configures a 60-second preferred lifetime for temporary IPv6 addresses. Kernel rotation timing may vary; check whether address changes are observed in `5- ip rotation history`. Inspect the current addresses with:
  ```bash
  mininet> h1 ip -6 addr show dev h1-eth0
  ```

---

#### Step 3: Simulate Security Attacks & Observe Detection

##### Attack Scenario A: Rogue Router Advertisement Injection
From within Mininet, open a terminal for `h4` (or run directly from CLI):
```bash
mininet> xterm h4
# Then inside h4 terminal: python3 attacks/rogue_ra.py
```
*(Or directly from Mininet CLI: `mininet> h4 python3 attacks/rogue_ra.py`)*

* **Expected behavior (not a measured result):** If the packet is captured and detector conditions are met, the monitor is intended to flag the source. Verify the dashboard event and installed OVS rule separately; detection and mitigation latency have not been measured.

##### Attack Scenario B: Rotating-Source NDP Flood & Network Sweep
From within Mininet, open a terminal for `h3` (or run directly from CLI):
```bash
mininet> xterm h3
# Then inside h3 terminal: python3 attacks/ndp_flood.py
```
*(Or directly from Mininet CLI: `mininet> h3 python3 attacks/ndp_flood.py`)*

* **Detection:** The attacker randomizes their source IPv6 address every 2 seconds to evade per-IP rate limiters. Because all packets arrive from physical Port 3, the monitor maps every rotating IP to the **same pseudonym $P$**, exhausting token buckets and triggering `NDP_RATE_ABUSE_HYSTERESIS` and `NDP_SCAN_CARDINALITY_ALERT`.
*(Or with scanning mode: `mininet> h3 python3 attacks/ndp_flood.py -t NS -r 15.0 --rotate-sec 2.0 --scan`)*

---

## 5. More Information

For exhaustive technical documentation, consult [`src/README.md`](src/README.md):
- 7-Layer Deep Technology Stack
- Ingress Zero-MAC & Security Attribution Pipeline Diagram
- Forward Secrecy & Key Ratchet Proofs
- REST API Reference (`/api/state`, `/api/history`, `/api/stream`, `/api/privacy_audit`)
- Optional Mode B (Active Cryptographic Hash Ratchet over UDP port 9000)
- [AIORI Infrastructure & API Integration Blueprint (30-Mark Criterion)](src/AIORI_INTEGRATION.md)
