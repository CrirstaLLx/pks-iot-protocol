import socket
import time
import threading
import secrets
import struct

# global variables for config
SERVER_IP = ""
SERVER_PORT = None
BUFFER_SIZE = 1024
server_running = False
server_socket = None

# dictionaries
registered_sensors = {} # {sensor_name: token_int}

# for UAT4
last_seen = {}          # {token: timestamp last DATA}
ping_counters = {}      # {token: how much was pinged}
addr_from_token = {}    # {token: (ip, port) client}
ping_last_time = {}     # {token: timestamp of last ping}
disconnect_printed = {}

# for UAT5
no_ack_targets = {}     # {token: remaining_ignored_count}

# sensor ID mapping
SENSOR_IDS = {
    "ThermoNode": 0,
    "WindSense": 1,
    "RainDetect": 2,
    "AirQualityBox": 3,
}
ID_TO_SENSOR = {v: k for k, v in SENSOR_IDS.items()}

# message types
MSG_REGISTER = 1
MSG_ACK_REGISTER = 2
MSG_DATA = 3
MSG_ACK_DATA = 4
MSG_RE_REQUEST = 5
MSG_INVALID_TOKEN = 6
MSG_PING = 7            # server -> tester
MSG_PONG = 0            # tester -> server


# help functions
def crc8(data: bytes, poly: int = 0x07, init: int = 0x00) -> int:
    c = init
    for b in data:
        c ^= b
        for _ in range(8):
            c = ((c << 1) & 0xFF) ^ poly if (c & 0x80) else (c << 1) & 0xFF
    return c


def build_header(msg_type: int, sensor_id: int, token: int, timestamp: int, battery_low: bool) -> bytes:
    first_byte = (msg_type & 0x07) | ((1 if battery_low else 0) << 3)
    return struct.pack("!BBHI", first_byte, sensor_id, token & 0xFFFF, timestamp)


def build_packet(msg_type: int, sensor_name: str, token: int, timestamp: int, battery_low: bool, payload: bytes = b"") -> bytes:
    sensor_id = SENSOR_IDS.get(sensor_name, 255)
    header = build_header(msg_type, sensor_id, token, timestamp, battery_low)
    body = header + payload
    crc = crc8(body)
    return body + bytes([crc])


def parse_packet(data: bytes):
    if len(data) < 9:
        return None

    body = data[:-1]
    recv_crc = data[-1]
    calc_crc = crc8(body)
    crc_ok = (recv_crc == calc_crc)

    first_byte, sensor_id, token, timestamp = struct.unpack("!BBHI", body[:8])
    msg_type = first_byte & 0x07
    battery_low = bool((first_byte >> 3) & 1)
    payload = body[8:]

    sensor_name = ID_TO_SENSOR.get(sensor_id, "UNKNOWN")

    return {
        "msg_type": msg_type,
        "sensor_name": sensor_name,
        "sensor_id": sensor_id,
        "token": token,
        "timestamp": timestamp,
        "battery_low": battery_low,
        "payload": payload,
        "crc_ok": crc_ok,
    }


def decode_params(sensor_name: str, payload: bytes) -> dict:
    if not payload:
        return {}

    try:
        if sensor_name == "ThermoNode":
            t, h, d, p = struct.unpack("!hhhh", payload)
            return {
                "temperature": round(t / 10.0 - 50.0, 1),
                "humidity": round(h / 10.0, 1),
                "dew_point": round(d / 10.0 - 50.0, 1),
                "pressure": round(p / 100.0 + 800.0, 2),
            }
        elif sensor_name == "WindSense":
            ws, wg, wd, turb = struct.unpack("!hhHh", payload)
            return {
                "wind_speed": round(ws / 10.0, 1),
                "wind_gust": round(wg / 10.0, 1),
                "wind_direction": wd,
                "turbulence": round(turb / 100.0, 1),
            }
        elif sensor_name == "RainDetect":
            rf, sm, flood, dur = struct.unpack("!hhBB", payload)
            return {
                "rainfall": round(rf / 10.0, 1),
                "soil_moisture": round(sm / 10.0, 1),
                "flood_risk": flood,
                "rain_duration": dur,
            }
        elif sensor_name == "AirQualityBox":
            co2_off, oz, aqi = struct.unpack("!HhH", payload)
            return {
                "co2": co2_off + 300,
                "ozone": round(oz / 10.0, 1),
                "air_quality_index": aqi,
            }
    except struct.error:
        return {}
    return {}


def readable_time(ts: int) -> str:
    return time.strftime("%Y%m%d %H:%M:%S", time.localtime(ts))


# message handling
def handle_message(data: bytes, addr, sock: socket.socket):
    try:
        pkt = parse_packet(data)
        if pkt is None:
            return

        msg_type = pkt["msg_type"]
        sensor_name = pkt["sensor_name"]
        timestamp = pkt["timestamp"]
        battery_low = pkt["battery_low"]
        token = pkt["token"]
        payload = pkt["payload"]

        # sensor registration
        if msg_type == MSG_REGISTER:
            if not pkt["crc_ok"]:
                return

            if sensor_name in registered_sensors:
                old_token = registered_sensors[sensor_name]

                # remove old token from all supporting structures
                if old_token in last_seen:
                    del last_seen[old_token]
                if old_token in addr_from_token:
                    del addr_from_token[old_token]
                if old_token in ping_counters:
                    del ping_counters[old_token]
                if old_token in ping_last_time:
                    del ping_last_time[old_token]
                if old_token in no_ack_targets:
                    del no_ack_targets[old_token]

            new_token = secrets.randbelow(0x10000) or 1
            registered_sensors[sensor_name] = new_token
            print(f"INFO: {new_token} REGISTERED at {timestamp}")

            addr_from_token[new_token] = addr
            last_seen[new_token] = time.time()

            response = build_packet(
                MSG_ACK_REGISTER,
                sensor_name,
                new_token,
                int(time.time()),
                battery_low
            )
            sock.sendto(response, addr)
            return

        # message from tester
        elif msg_type == MSG_DATA:
            expected_token = registered_sensors.get(sensor_name)

            if expected_token != token:
                error = build_packet(
                    MSG_INVALID_TOKEN,
                    sensor_name,
                    token,
                    int(time.time()),
                    battery_low
                )
                sock.sendto(error, addr)
                # print(f"WARNING: INVALID TOKEN from {sensor_name} ({token})")
                return

            # UAT3
            if not pkt["crc_ok"]:
                print(f"INFO: {token} CORRUPTED DATA at {timestamp}. REQUESTING DATA")
                sock.sendto(build_packet(
                    MSG_RE_REQUEST,
                    sensor_name,
                    token,
                    int(time.time()),
                    battery_low
                ), addr)
                return

            # output sensors data
            battery_status = "LOW" if battery_low else "OK"
            if battery_status == "LOW":
                print(f"{timestamp} - WARNING: LOW BATTERY {token}")
            else:
                print(f"{timestamp} - {token}")

            values = decode_params(sensor_name, payload)
            param_output = []
            for k, v in values.items():
                param_output.append(f"{k}: {v}")
            print("; ".join(param_output) + ";\n")

            # for UAT5 if its ignored sensor
            if token in no_ack_targets and no_ack_targets[token] > 0:
                no_ack_targets[token] -= 1
                # print(f"[NO-ACK MODE] Ignoring DATA from {sensor_name}, remaining {no_ack_targets[token]}")
                return

            # send ack
            ack = build_packet(
                MSG_ACK_DATA,
                sensor_name,
                token,
                int(time.time()),
                battery_low
            )
            sock.sendto(ack, addr)

            # UAT4
            last_seen[token] = time.time()
            addr_from_token[token] = addr
            # print(f"{addr_from_token[token]}")
            # print(f"{last_seen[token]}")

        elif msg_type == MSG_PONG:
            sensor_name = pkt["sensor_name"]
            # print(f"PONG received from {sensor_name} (token={token})")
            last_seen[token] = time.time()
            addr_from_token[token] = addr
            if token in ping_counters:
                print(f"INFO: {token} RECONNECTED!")
                # del ping_counters[token]
                ping_last_time.pop(token, None)
                ping_counters.pop(token, None)
            return

        else:
            print("Unknown message type:", msg_type)

    except Exception as e:
        print("Error handling message:", e)


# listening
def listen_for_data():
    global server_running, server_socket
    try:
        server_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        server_socket.bind((SERVER_IP, SERVER_PORT))
        server_running = True
        # print(f"\n[SERVER BINARY] Listening on {SERVER_IP or '0.0.0.0'}:{SERVER_PORT}\n")

        while server_running:
            try:
                data, addr = server_socket.recvfrom(BUFFER_SIZE)
                threading.Thread(target=handle_message, args=(data, addr, server_socket), daemon=True).start()
            except OSError:
                break
    except OSError as e:
        print(f"[ERROR] Could not bind to {SERVER_IP}:{SERVER_PORT} → {e}")
    finally:
        if server_socket:
            server_socket.close()
        server_running = False

# sensor monitoring
def keepalive_monitor():
    while server_running:
        time.sleep(1)
        now = time.time()

        for token, last_ts in list(last_seen.items()):
            if now - last_ts < 15:
                continue

            sensor_name = next((n for n, t in registered_sensors.items() if t == token), "UNKNOWN")

            if token not in ping_counters:
                ping_counters[token] = 0
                ping_last_time[token] = 0

            if now - ping_last_time[token] >= 5:
                ping_counters[token] += 1
                ping_last_time[token] = now

                if ping_counters[token] == 1:
                    print(f"WARNING: {token} DISCONNECTED!")

                elif ping_counters[token] == 2:
                    print(f"WARNING: {token} DISCONNECTED!")

                elif ping_counters[token] >= 10:
                    continue

                pkt = build_packet(MSG_PING, sensor_name, token, int(time.time()), False)
                if token in addr_from_token:
                    server_socket.sendto(pkt, addr_from_token[token])


# config
def configure_server():
    global SERVER_IP, SERVER_PORT
    print("\n=== CONFIGURATION ===")
    ip = input(f"Server IP [{SERVER_IP}]: ").strip()
    port = input(f"Server port [{SERVER_PORT}]: ").strip()
    if ip:
        SERVER_IP = ip
    if port.isdigit():
        SERVER_PORT = int(port)


# uat5
def configure_no_ack_mode():
    if not registered_sensors:
        print("[INFO] No sensors registered yet.")
        return
    print("\n=== SELECT SENSOR ===")
    for i, (name, tok) in enumerate(registered_sensors.items(), 1):
        print(f"{i}. {name} (token={tok})")
    try:
        choice = int(input("Choose sensor: "))
        name, token = list(registered_sensors.items())[choice - 1]
        no_ack_targets[token] = 3
        # print(f"Will ignore next 3 DATA packets from {name}")
    except:
        print("[ERROR] Invalid choice.")


def main_menu():
    global server_running

    while True:
        print("\n========== SERVER MENU ==========")
        print("1. Configuration")
        print("2. Start Listening")
        print("3. Stop Listening")
        print("4. Do not confirm data message")
        print("5. Exit")
        print("=================================")
        choice = input("Choose option: ").strip()

        if choice == "1":
            configure_server()
        elif choice == "2":
            if server_running:
                print("[INFO] Already running.")
            else:
                server_running = True
                threading.Thread(target=listen_for_data, daemon=True).start()
                threading.Thread(target=keepalive_monitor, daemon=True).start()
        elif choice == "3":
            if server_running:
                print("[SERVER] Stopping...")
                server_running = False
                if server_socket:
                    server_socket.close()
            else:
                print("[INFO] Not running.")
        elif choice == "4":
            configure_no_ack_mode()
        elif choice == "5":
            if server_running:
                server_running = False
                if server_socket:
                    server_socket.close()
            break
        else:
            print("Invalid option.")


if __name__ == "__main__":
    main_menu()