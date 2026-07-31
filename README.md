# IoT Weather Station Binary & JSON Communication Protocol (PKS 2025/26)

![Python](https://img.shields.io/badge/Python-3.9+-blue.svg)
![Transport](https://img.shields.io/badge/Transport-UDP-orange.svg)
![Wireshark](https://img.shields.io/badge/Dissector-Lua-green.svg)

A lightweight UDP communication protocol designed for battery-powered IoT weather stations. The project was developed as part of the **Computer and Communication Networks (PKS)** course at **FIIT STU**.

The repository contains a complete simulation environment including a UDP server, a multi-device client emulator, and a custom Wireshark Lua dissector for inspecting protocol traffic.

---

# Table of Contents

* Project Overview
* Features
* Supported Sensor Nodes
* Binary Packet Format
* JSON vs Binary Comparison
* Getting Started
* Wireshark Dissector
* User Acceptance Tests
* Project Structure

---

# Project Overview

The simulated **FIITMeteo** deployment consists of autonomous weather stations communicating with a central server over UDP.

The protocol was designed with the following goals:

* minimize packet size
* reduce bandwidth usage
* decrease radio transmission time
* extend battery life
* provide lightweight reliability on top of UDP

The project demonstrates both a compact binary protocol using Python's `struct` module and an equivalent JSON implementation for comparison.

---

# Features

* UDP-based communication (`SOCK_DGRAM`)
* Compact binary packet format
* JSON mode for benchmarking
* CRC-8 integrity checking
* Device registration with session tokens
* Automatic heartbeat monitoring
* Client retransmission on missing acknowledgements
* Server-side packet re-request on CRC failure
* Battery status reporting
* Custom Wireshark Lua dissector

---

# Supported Sensor Nodes

| ID | Device            | Measurements                                  | Binary Layout                |
| -- | ----------------- | --------------------------------------------- | ---------------------------- |
| 0  | **ThermoNode**    | Temperature, Humidity, Dew Point, Pressure    | `int16 uint8 int16 uint16`   |
| 1  | **WindSense**     | Wind Speed, Wind Gust, Direction, Turbulence  | `uint16 uint16 uint16 uint8` |
| 2  | **RainDetect**    | Rainfall, Soil Moisture, Flood Risk, Duration | `uint16 uint8 uint8 uint16`  |
| 3  | **AirQualityBox** | CO₂, Ozone, AQI                               | `uint16 uint16 uint16`       |

---

# Binary Packet Format

Every packet consists of:

```
+---------------+-----------+-----------+-------------+--------------+--------+
| Type/Flags(1) | Sensor(1) | Token (2) | Timestamp(4)| Payload (0-8)| CRC (1)|
+---------------+-----------+-----------+-------------+--------------+--------+
```

## Header Fields

| Field                |  Size | Description                                                        |
| -------------------- | ----: | ------------------------------------------------------------------ |
| Message Type / Flags |   1 B | Upper 4 bits = message type, lower 4 bits = battery status / flags |
| Sensor ID            |   1 B | Sensor node identifier                                             |
| Session Token        |   2 B | Token assigned during registration                                 |
| Timestamp            |   4 B | UNIX timestamp (`uint32`)                                          |
| Payload              | 0–8 B | Packed sensor measurements                                         |
| CRC-8                |   1 B | Calculated over the header and payload                             |

---

# JSON vs Binary Comparison

The project supports both JSON and binary serialization to demonstrate the impact of compact packet encoding.

| Format | Application Payload | Approx. Total Packet Size |
| ------ | ------------------: | ------------------------: |
| JSON   |              ~194 B |                    ~226 B |
| Binary |             15–17 B |                   47–49 B |

The binary protocol reduces the transmitted data volume by approximately **75–80%**, resulting in shorter transmission times and lower energy consumption for battery-powered devices.

---

# Getting Started

## Requirements

* Python 3.9+
* Wireshark (optional)

## Start the Server

```bash
python src/server.py
```

1. Configure the listening IP and port (default: `0.0.0.0:12345`)
2. Start the UDP server

## Start the Client

```bash
python src/tester.py
```

1. Configure the server address
2. Register one or more virtual sensors
3. Start automatic telemetry transmission

---

# Wireshark Lua Dissector

A custom Lua dissector is included to decode protocol packets directly inside Wireshark.

## Installation

1. Open **Help → About Wireshark → Folders**
2. Locate the **Personal Lua Plugins** directory
3. Copy `wireshark/dissector.lua` into that folder
4. Restart Wireshark (or press `Ctrl + Shift + L`)
5. Capture UDP traffic on port `12345`

The dissector displays:

* message type
* sensor type
* session token
* timestamp
* decoded payload
* CRC validation status

---

# User Acceptance Tests

The implementation satisfies the required project scenarios.

* Device registration and periodic telemetry
* Manual telemetry input and battery alerts
* CRC corruption detection and packet retransmission
* Device timeout detection and reconnection
* ACK loss simulation and automatic retransmission

---

# Project Structure

```text
pks-iot-protocol/
│
├── src/
│   ├── server.py
│   └── tester.py
│
├── wireshark/
│   └── dissector.lua
│
├── README.md
└── .gitignore
```

---

# Author

**Ruslan Gainetdinov**

Faculty of Informatics and Information Technologies (FIIT STU)

Course: **Computer and Communication Networks (PKS)**
