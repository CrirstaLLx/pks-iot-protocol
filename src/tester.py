import socket
import time
import threading
import random
import struct

# global variables for config
SERVER_IP = ""
SERVER_PORT = None
BUFFER_SIZE = 1024
INTERVAL = 10

# dictionaries
sensors = {}            # {"ThermoNode": {"token": int, "battery": 0/1}}
send_threads = {}       # {sensor_name: threading.Thread}
stop_flags = {}         # {sensor_name: threading.Event}
lock = threading.Lock()
ping_count = {}         # {sensor_name: numb of ping}
paused_sensors = set()  # UAT4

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

# sensor parameter ranges (min, max, decimals)
SENSORS_SPEC = {
    "ThermoNode": {
        "temperature": (-50.0, 60.0, 1),
        "humidity": (0.0, 100.0, 1),
        "dew_point": (-50.0, 60.0, 1),
        "pressure": (800.0, 1100.0, 2),
    },
    "WindSense": {
        "wind_speed": (0.0, 50.0, 1),
        "wind_gust": (0.0, 70.0, 1),
        "wind_direction": (0, 359, 0),
        "turbulence": (0.0, 1.0, 1),
    },
    "RainDetect": {
        "rainfall": (0.0, 500.0, 1),
        "soil_moisture": (0.0, 100.0, 1),
        "flood_risk": (0, 3, 0),
        "rain_duration": (0, 60, 0),
    },
    "AirQualityBox": {
        "co2": (300, 5000, 0),
        "ozone": (0.0, 500.0, 1),
        "air_quality_index": (0, 500, 0),
    },
}


# help functions
def random_value(minv, maxv, decimals):
    return round(random.uniform(minv, maxv), decimals)


# synchronized messages:
def synchronized_sleep():
    now = time.time()
    sleep_time = INTERVAL - (now % INTERVAL)
    time.sleep(sleep_time)


# checksum
def crc8(data: bytes, poly: int = 0x07, init: int = 0x00) -> int:
    c = init
    for b in data:
        c ^= b
        for _ in range(8):
            c = ((c << 1) & 0xFF) ^ poly if (c & 0x80) else (c << 1) & 0xFF
    return c


# auto mode on
def is_auto_mode_running():
    return any(t.is_alive() for t in send_threads.values())


# header
def build_header(msg_type: int, sensor_id: int, token: int, timestamp: int, battery_low: bool) -> bytes:
    first_byte = (msg_type & 0x07) | ((1 if battery_low else 0) << 3)
    return struct.pack("!BBHI", first_byte, sensor_id, token & 0xFFFF, timestamp)


# packet
def build_packet(msg_type: int, sensor_name: str, token: int, timestamp: int, battery_low: bool, payload: bytes = b"") -> bytes:
    sensor_id = SENSOR_IDS[sensor_name]
    header = build_header(msg_type, sensor_id, token, timestamp, battery_low)
    body = header + payload
    crc = crc8(body)
    return body + bytes([crc])


# packet parsing
def parse_packet(data: bytes):
    if len(data) < 9:
        return None
    body = data[:-1]
    received_crc = data[-1]
    calculated_crc = crc8(body)
    if received_crc != calculated_crc:
        return {"crc_ok": False}

    first_byte, sensor_id, token, timestamp = struct.unpack("!BBHI", body[:8])
    msg_type = first_byte & 0x07
    battery_low = bool((first_byte >> 3) & 1)

    sensor_name = ID_TO_SENSOR.get(sensor_id, "UNKNOWN")

    return {
        "msg_type": msg_type,
        "sensor_name": sensor_name,
        "sensor_id": sensor_id,
        "token": token,
        "timestamp": timestamp,
        "battery_low": battery_low,
        "crc_ok": True
    }


# encode payload
def encode_payload(sensor_name: str, values: dict) -> bytes:
    if sensor_name == "ThermoNode":
        t = int(round((values["temperature"] + 50.0) * 10))
        h = int(round(values["humidity"] * 10))
        d = int(round((values["dew_point"] + 50.0) * 10))
        p = int(round((values["pressure"] - 800.0) * 100))
        return struct.pack("!hhhh", t, h, d, p)

    elif sensor_name == "WindSense":
        ws = int(round(values["wind_speed"] * 10))
        wg = int(round(values["wind_gust"] * 10))
        wd = int(values["wind_direction"])
        turb = int(round(values["turbulence"] * 100))
        return struct.pack("!hhHh", ws, wg, wd, turb)

    elif sensor_name == "RainDetect":
        rf = int(round(values["rainfall"] * 10))
        sm = int(round(values["soil_moisture"] * 10))
        fr = int(values["flood_risk"])
        dur = int(values["rain_duration"])
        return struct.pack("!hhBB", rf, sm, fr, dur)

    elif sensor_name == "AirQualityBox":
        co2 = int(values["co2"]) - 300
        oz = int(round(values["ozone"] * 10))
        aqi = int(values["air_quality_index"])
        return struct.pack("!HhH", co2, oz, aqi)

    return b""


# sensor registration
def register_sensor(sock):
    for i, name in enumerate(SENSORS_SPEC.keys(), 1):
        print(f"{i}. {name}")

    choice = input("Select sensor number to register (or A for ALL): ").strip().lower()

    if choice == "a":
        for name in SENSORS_SPEC.keys():
            send_register(sock, name)
        return

    try:
        idx = int(choice)
        sensor_name = list(SENSORS_SPEC.keys())[idx - 1]
        send_register(sock, sensor_name)
    except (ValueError, IndexError):
        print("[ERROR] Invalid selection.")


def send_register(sock, sensor_name):
    low = input(f"Does {sensor_name} have LOW BATTERY? (Y/N): ").strip().lower()
    battery_low = (low == "y")
    timestamp = int(time.time())

    pkt = build_packet(MSG_REGISTER, sensor_name, token=0, timestamp=timestamp, battery_low=battery_low)
    sock.sendto(pkt, (SERVER_IP, SERVER_PORT))

    start_time = time.time()
    token = None

    try:
        while time.time() - start_time < 5.0:
            data, _ = sock.recvfrom(BUFFER_SIZE)
            resp = parse_packet(data)
            if resp["msg_type"] != MSG_ACK_REGISTER:
                continue
            token = resp["token"]
            break

        if not token:
            # print(f"[ERROR] No token received for {sensor_name}")
            return

        with lock:
            sensors[sensor_name] = {"token": token, "battery": 1 if battery_low else 0}

        # print(f"[INFO] {sensor_name} registered -> token={token}, battery={'LOW' if battery_low else 'OK'}")

        # Only restart this sensor's thread if auto-mode is running
        if is_auto_mode_running():
            if sensor_name in stop_flags:
                stop_flags[sensor_name].set()

            stop_flags[sensor_name] = threading.Event()
            t = threading.Thread(
                target=send_data_loop,
                args=(sock, sensor_name, stop_flags[sensor_name]),
                daemon=True,
                name=f"AUTO_{sensor_name}"
            )
            send_threads[sensor_name] = t
            t.start()

    except socket.timeout:
        print(f"[ERROR] Timeout waiting for ACK_REGISTER for {sensor_name}")

# automode uat1
def send_data_loop(sock, sensor_name, stop_event):
    while not stop_event.is_set():

        if sensor_name in paused_sensors:
            sock.settimeout(1.0)
            try:
                data, _ = sock.recvfrom(BUFFER_SIZE)
            except socket.timeout:
                continue

            resp = parse_packet(data)
            if not resp or not resp.get("crc_ok", True):
                continue

            if resp["msg_type"] == MSG_PING:
                name = resp["sensor_name"]
                token = resp["token"]

                # if name != sensor_name:
                #     continue

                if name not in ping_count:
                    ping_count[name] = 0
                ping_count[name] += 1
                # print(f"PING #{ping_count[name]} from server for {name}")

                if ping_count[name] == 3:
                    # print("Answering with PONG on 3rd attempt")
                    pong = build_packet(MSG_PONG, name, token, int(time.time()), False)
                    sock.sendto(pong, (SERVER_IP, SERVER_PORT))
                    paused_sensors.discard(name)
                    ping_count[name] = 0
                    # print(f"{name} RECONNECTED and resumed sending")

            continue

        synchronized_sleep()

        if is_auto_mode_running() and len(sensors) > 1:
            time.sleep(random.uniform(0.02, 0.10))

        with lock:
            if sensor_name not in sensors:
                return
            token = sensors[sensor_name]["token"]
            battery_low = sensors[sensor_name]["battery"] == 1

        values = {k: random_value(*v) for k, v in SENSORS_SPEC[sensor_name].items()}
        timestamp = int(time.time())
        payload = encode_payload(sensor_name, values)
        pkt = build_packet(MSG_DATA, sensor_name, token, timestamp, battery_low, payload)

        # uat5 retransmit until ACK
        while not stop_event.is_set():
            sock.sendto(pkt, (SERVER_IP, SERVER_PORT))
            sock.settimeout(1.0)
            try:
                data, _ = sock.recvfrom(BUFFER_SIZE)
                resp = parse_packet(data)
                if resp["msg_type"] == MSG_ACK_DATA:
                    break
            except socket.timeout:
                # print(f"[UAT5] No ACK for {sensor_name}, resending...")
                continue


# uat4
def uat4_simulate_disconnect(sock):
    if not sensors:
        return

    print("\n=== SIMULATE DISCONNECTION (UAT4) ===")
    for i, name in enumerate(sensors.keys(), 1):
        print(f"{i}. {name}")
    try:
        idx = int(input("Choose sensor to disconnect: ")) - 1
        sensor_name = list(sensors.keys())[idx]

        # send last message before disconnect
        # with lock:
        #     token = sensors[sensor_name]["token"]
        #     battery_low = sensors[sensor_name]["battery"] == 1
        #
        # values = {k: random_value(*v) for k, v in SENSORS_SPEC[sensor_name].items()}
        # payload = encode_payload(sensor_name, values)
        #
        # last_pkt = build_packet(
        #     MSG_DATA,
        #     sensor_name,
        #     token,
        #     int(time.time()),
        #     battery_low,
        #     payload
        # )
        #
        # sock.sendto(last_pkt, (SERVER_IP, SERVER_PORT))

        # disconnect sensor
        paused_sensors.add(sensor_name)
        ping_count[sensor_name] = 0

        # print(f"{sensor_name} stopped sending DATA (disconnected)")
        # print("Waiting for server PING...")

    except:
        print("[ERROR] Invalid choice.")


def start_auto_send_all(sock):
    if not sensors:
        # print("[ERROR] No sensors registered.")
        return

    # print("\n[AUTO SEND STARTED]")
    for s_name, info in sensors.items():
        if s_name in send_threads and send_threads[s_name].is_alive():
            continue
        # print(f"  - {s_name} (battery={'LOW' if info['battery'] else 'OK'})")
        stop_flags[s_name] = threading.Event()
        t = threading.Thread(target=send_data_loop, args=(sock, s_name, stop_flags[s_name]), daemon=True, name=f"AUTO_{s_name}")
        send_threads[s_name] = t
        t.start()


# manual message uat2
def manual_message(sock):
    if not sensors:
        print("[ERROR] No sensors registered.")
        return

    print("\n=== REGISTERED SENSORS ===")
    for i, (s_name, s_info) in enumerate(sensors.items(), start=1):
        print(f"{i}. {s_name} (battery={'LOW' if s_info['battery'] else 'OK'})")

    choice = input("Select sensor number or name: ").strip()
    if choice.isdigit():
        try:
            sensor_name = list(sensors.keys())[int(choice) - 1]
        except IndexError:
            # print("[ERROR] Invalid selection.")
            return
    else:
        sensor_name = choice

    if sensor_name not in sensors:
        # print("[ERROR] Sensor not registered.")
        return

    token = sensors[sensor_name]["token"]

    batt_input = input("Battery status (OK/LOW): ").strip().upper()
    if batt_input not in ["OK", "LOW"]:
        battery_low = False
        # print("Invalid input using OK")
    else:
        battery_low = (batt_input == "LOW")

    timestamp = int(time.time())
    values = {}

    print("\nEnter sensor values:")
    for param, (minv, maxv, dec) in SENSORS_SPEC[sensor_name].items():
        while True:
            user_input = input(f"{param} ({minv}-{maxv}): ").strip()
            if not user_input:
                continue
            try:
                val = float(user_input)
            except ValueError:
                continue
            if val < minv or val > maxv:
                continue
            values[param] = round(val, dec)
            break

    payload = encode_payload(sensor_name, values)
    pkt = build_packet(MSG_DATA, sensor_name, token, timestamp, battery_low, payload)

    sock.sendto(pkt, (SERVER_IP, SERVER_PORT))
    # print(f"[MANUAL] Sent DATA from {sensor_name} (battery={'LOW' if battery_low else 'OK'})")


# send corrupted data uat3
def uat3_send_corrupted_then_resend(sock):
    if not sensors:
        # print("[ERROR] No sensors registered.")
        return

    print("\n=== REGISTERED SENSORS ===")
    for i, (name, info) in enumerate(sensors.items(), 1):
        print(f"{i}. {name} (battery={'LOW' if info['battery'] else 'OK'})")

    choice = input("Select sensor number: ").strip()
    try:
        sensor_name = list(sensors.keys())[int(choice) - 1]
    except (ValueError, IndexError):
        # print("[ERROR] Invalid selection.")
        return

    with lock:
        token = sensors[sensor_name]["token"]
        battery_low = sensors[sensor_name]["battery"] == 1

    values = {k: random_value(*v) for k, v in SENSORS_SPEC[sensor_name].items()}
    payload = encode_payload(sensor_name, values)
    correct_pkt = build_packet(MSG_DATA, sensor_name, token, int(time.time()), battery_low, payload)

    # send corrupted version
    corrupted = bytearray(correct_pkt)
    corrupted[-1] ^= 0xFF  # Flip CRC
    sock.sendto(bytes(corrupted), (SERVER_IP, SERVER_PORT))
    # print("[UAT3] Sent corrupted packet, waiting for RE_REQUEST...")

    # waiting flag and send normal packet
    start = time.time()
    while time.time() - start < 5:
        try:
            data, _ = sock.recvfrom(BUFFER_SIZE)
            resp = parse_packet(data)
            if resp["msg_type"] == MSG_RE_REQUEST:
                # print("[UAT3] RE_REQUEST received resending correct packet")
                sock.sendto(correct_pkt, (SERVER_IP, SERVER_PORT))
                return
        except socket.timeout:
            break


# config
def configure_tester():
    global SERVER_IP, SERVER_PORT
    print("\n=== CONFIGURATION ===")
    ip = input(f"Server IP [{SERVER_IP}]: ").strip()
    port = input(f"Server port [{SERVER_PORT}]: ").strip()
    if ip:
        SERVER_IP = ip
    if port.isdigit():
        SERVER_PORT = int(port)
    # print(f"Server: {SERVER_IP}:{SERVER_PORT}\n")


def main():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(5)

    while True:
        print("\n========== TESTER MENU ==========")
        print("1. Configuration")
        print("2. Register sensor")
        print("3. Start/Stop auto send")
        print("4. Send manual message")
        print("5. Send corrupted data")
        print("6. Simulate device disconnection")
        print("7. Exit")
        print("===================================")
        choice = input("Choose option: ").strip()

        if choice == "1":
            configure_tester()
        elif choice == "2":
            register_sensor(sock)
        elif choice == "3":
            if is_auto_mode_running():
                for flag in stop_flags.values():
                    flag.set()
                send_threads.clear()
                stop_flags.clear()
                # print("[AUTO] Stopped all auto-send threads.")
            else:
                start_auto_send_all(sock)
        elif choice == "4":
            manual_message(sock)
        elif choice == "5":
            uat3_send_corrupted_then_resend(sock)
        elif choice == "6":
            uat4_simulate_disconnect(sock)
        elif choice == "7":
            for flag in stop_flags.values():
                flag.set()
            # print("[EXIT] Goodbye!")
            break
        else:
            print("Invalid option.")


if __name__ == "__main__":
    main()