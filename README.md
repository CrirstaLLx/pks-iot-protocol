\# IoT Weather Station Binary \& JSON Communication Protocol (PKS 2025/26)



\[!\[Language](https://img.shields.io/badge/Python-3.9+-blue.svg)](https://www.python.org/)

\[!\[Protocol](https://img.shields.io/badge/Transport-UDP-orange.svg)]()

\[!\[Wireshark](https://img.shields.io/badge/Dissector-Lua-green.svg)](https://www.wireshark.org/)



A proprietary, energy-efficient binary and JSON communication protocol running over UDP designed for battery-powered IoT weather stations. Developed as part of the \*\*Počítačové a Komunikačné Siete (PKS)\*\* course at \*\*FIIT STU\*\*.



\---



\## Table of Contents

\- \[Project Overview](#-project-overview)

\- \[Architecture \& Key Features](#-architecture--key-features)

\- \[Supported Sensor Nodes](#-supported-sensor-nodes)

\- \[Efficiency Comparison (JSON vs Binary)](#-efficiency-comparison-json-vs-binary)

\- \[Binary Packet Specification](#-binary-packet-specification)

\- \[Quick Start Guide](#-quick-start-guide)

\- \[Wireshark Traffic Analysis (Lua Dissector)](#-wireshark-traffic-analysis-lua-dissector)

\- \[Acceptance Criteria (UAT Scenarios)](#-acceptance-criteria-uat-scenarios)

\- \[Project Structure](#-project-structure)

\- \[Author](#-author)



\---



\## Project Overview



The \*\*FIITMeteo\*\* deployment consists of autonomous, battery-operated IoT environmental sensors scattered across remote locations. The primary engineering goal is to minimize network overhead and energy consumption by opting for a lightweight binary protocol packed via Python's `struct` module instead of verbose text-based encodings like JSON.



This repository provides a complete end-to-end simulation ecosystem:

1\. \*\*Device Emulator (`src/tester.py`)\*\*: Simulates sensor nodes, handles automatic telemetry generation, manual data entry, low-battery signaling, and deliberate fault injection (CRC corruption, link failure).

2\. \*\*Central Processing Server (`src/server.py`)\*\*: Manages device registration, session tokens, integrity checks (CRC-8), heartbeat/ping monitoring, and automatic re-requesting of corrupted packets.

3\. \*\*Wireshark Lua Dissector (`wireshark/dissector.lua`)\*\*: Custom packet dissector for real-time live traffic analysis, field inspection, and protocol validation.



\---



\## Architecture \& Key Features



\- \*\*Transport Layer\*\*: Pure UDP socket communication (`SOCK\_DGRAM`).

\- \*\*Data Integrity\*\*: Custom 8-bit CRC protection (`polynomial: 0x07`, `initial value: 0x00`).

\- \*\*Session \& Security\*\*: Registration handshake returning a cryptographically generated 16-bit session token (`secrets.token\_bytes`).

\- \*\*Keep-Alive \& State Management\*\*: Automatic state transitions (`ACTIVE` → `DISCONNECTED` after 15s inactivity → `RECONNECTED`).

\- \*\*Reliable Transmission (ARQ)\*\*: Client-side retransmission upon missing ACKs and server-side `RE\_REQUEST` frames for CRC mismatches.

\- \*\*Dual Mode Support\*\*: Capability to benchmark traditional JSON payloads against optimized binary structures.



\---



\## Supported Sensor Nodes



| Sensor ID | Sensor Name | Monitored Parameters | Packed Format |

|---|---|---|---|

| `0` | \*\*ThermoNode\*\* | Temperature (°C), Humidity (%), Dew Point (°C), Pressure (hPa) | `int16`, `uint8`, `int16`, `uint16` |

| `1` | \*\*WindSense\*\* | Wind Speed (m/s), Wind Gust (m/s), Wind Direction (°), Turbulence | `uint16`, `uint16`, `uint16`, `uint8` |

| `2` | \*\*RainDetect\*\* | Rainfall (mm), Soil Moisture (%), Flood Risk (0-3), Duration (min) | `uint16`, `uint8`, `uint8`, `uint16` |

| `3` | \*\*AirQualityBox\*\* | CO2 (ppm), Ozone (µg/m³), Air Quality Index (AQI) | `uint16`, `uint16`, `uint16` |



\---



\## Efficiency Comparison (JSON vs Binary)



Switching from text-based JSON serialization to packed binary payloads drastically reduces overall bandwidth consumption.



| Format | Payload Size (L7) | Total Packet Size (L2-L7) | Protocol Efficiency (L7 / Total) |

|---|---|---|---|

| \*\*JSON\*\* | \~194 Bytes | \~226 Bytes | \*\*85.8%\*\* |

| \*\*Binary (PKS-B)\*\* | \*\*15 – 17 Bytes\*\* | \*\*47 – 49 Bytes\*\* | \*\*34.7%\*\* |



> \*\*Key Takeaway:\*\* While the L7 payload efficiency ratio appears lower for binary packets due to fixed Ethernet/IP/UDP headers (38 Bytes), the \*\*absolute transmitted volume drops by >75%\*\*, dramatically lowering radio airtime and prolonging battery life.



\---



\## Binary Packet Specification



Each frame consists of an \*\*8-byte header\*\*, variable-length \*\*payload (0-8 bytes)\*\*, and a \*\*1-byte CRC-8 trailer\*\*:



```text

+-------------------+-----------------+---------------+-------------------+----------------+---------------+

| MsgType / Bat (1B)| Sensor ID (1B)  | Token (2B)    | Timestamp (4B)    | Payload (0-8B) | CRC-8 (1B)    |

+-------------------+-----------------+---------------+-------------------+----------------+---------------+

```



\### Field Breakdown:

\- \*\*MsgType / Flag (1 Byte)\*\*: 4 bits Message Type + 4 bits Battery Status / Flags.

\- \*\*Sensor ID (1 Byte)\*\*: Identifies the node type (`0`=ThermoNode, `1`=WindSense, etc.).

\- \*\*Session Token (2 Bytes)\*\*: Assigned during registration to authorize telemetry frames.

\- \*\*Timestamp (4 Bytes)\*\*: UNIX Epoch timestamp (`uint32`).

\- \*\*Payload (0-8 Bytes)\*\*: Packed binary measurements according to the Sensor ID.

\- \*\*CRC-8 (1 Byte)\*\*: Computed across Header + Payload bytes.



\---



\## Quick Start Guide



\### Prerequisites

\- Python 3.9 or higher

\- Wireshark (optional, for packet capturing)



\### 1. Launch the Server

```bash

python src/server.py

```

From the interactive CLI menu:

1\. Select option `1` to configure IP and Port (Default: `0.0.0.0:12345`).

2\. Select option `2` to start the listener thread.



\### 2. Launch the Device Emulator (Client)

```bash

python src/tester.py

```

From the interactive client menu:

1\. Configure server target parameters (`1`).

2\. Register virtual sensor nodes (`2`).

3\. Enable automated interval telemetry generation (`3`).



\---



\## Wireshark Traffic Analysis (Lua Dissector)



A custom Lua dissector script (`wireshark/dissector.lua`) is provided to parse the binary protocol natively within Wireshark.



\### Installation Steps:

1\. Open Wireshark and navigate to \*\*Help → About Wireshark → Folders\*\*.

2\. Locate the path for \*\*Personal Lua Plugins\*\*.

3\. Copy `wireshark/dissector.lua` into that directory.

4\. Restart Wireshark or press `Ctrl + Shift + L` to reload active Lua plugins.

5\. Capture UDP traffic on your target port (default `12345`) to inspect parsed header fields, payload structures, and CRC validation statuses.



\---



\## Acceptance Criteria (UAT Scenarios)



The project fully satisfies all User Acceptance Testing (UAT) requirements:



\- \[x] \*\*UAT 1 — Registration \& Automated Telemetry\*\*: Successful handshake, token allocation, and periodic data dispatching.

\- \[x] \*\*UAT 2 — Manual Input \& Battery Alerts\*\*: Interactive user prompt for custom telemetry values and low-battery flags.

\- \[x] \*\*UAT 3 — Data Corruption \& Recovery\*\*: Simulation of byte flipping, CRC validation failure, and automated `RE\_REQUEST` frame issuance.

\- \[x] \*\*UAT 4 — Network Interruption\*\*: Detecting node silence (`DISCONNECTED` after timeout) and seamless restoration (`RECONNECTED`).

\- \[x] \*\*UAT 5 — ACK Loss \& Retransmission\*\*: Client-side retransmit mechanism when acknowledgment packets are dropped in transit.



\---



\## Project Structure



```text

pks-iot-protocol/

├── src/                        # Core Python implementation

│   ├── server.py               # Central UDP server \& state engine

│   └── tester.py               # Multi-sensor client emulator

├── wireshark/                  # Packet dissection tools

│   └── dissector.lua           # Custom Wireshark Lua plugin

├── .gitignore                  # Git tracking rules

└── README.md                   # Repository documentation

```



\---



\## Author \& License



\- \*\*Author\*\*: Ruslan Gainetdinov (FIIT STU)

\- \*\*Course\*\*: Počítačové a Komunikačné Siete (PKS)

