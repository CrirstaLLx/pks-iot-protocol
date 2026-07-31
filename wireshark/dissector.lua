---------------------------------------------------------------
-- PKS IoT – UDP Binary Protocol Wireshark Dissector
---------------------------------------------------------------

local pks_proto = Proto("pks", "PKS IoT - UDP Binary Protocol")

---------------------------------------------------------------
-- FIELD DEFINITIONS
---------------------------------------------------------------

local f_msg_type = ProtoField.uint8("pks.msg_type", "Message Type", base.DEC, {
    [0] = "PONG",          
    [1] = "REGISTER",
    [2] = "ACK_REGISTER",
    [3] = "DATA",
    [4] = "ACK_DATA",
    [5] = "RE_REQUEST",
    [6] = "INVALID_TOKEN",
    [7] = "PING",          
}, 0x07)

local f_battery = ProtoField.bool("pks.battery_low", "Battery Low", base.DEC, nil, 0x08)

local f_sensor_id = ProtoField.uint8("pks.sensor_id", "Sensor ID", base.DEC, {
    [0] = "ThermoNode",
    [1] = "WindSense",
    [2] = "RainDetect",
    [3] = "AirQualityBox",
})

local f_token     = ProtoField.uint16("pks.token", "Token", base.DEC)
local f_timestamp = ProtoField.uint32("pks.timestamp", "Timestamp (UNIX)", base.DEC)

local f_crc       = ProtoField.uint8("pks.crc", "CRC8", base.HEX)
local f_crc_ok    = ProtoField.bool("pks.crc_ok", "CRC OK", base.NONE)

-- ThermoNode
local f_temp  = ProtoField.float("pks.temperature", "Temperature (°C)")
local f_hum   = ProtoField.float("pks.humidity", "Humidity (%)")
local f_dew   = ProtoField.float("pks.dew_point", "Dew Point (°C)")
local f_press = ProtoField.float("pks.pressure", "Pressure (hPa)")

-- WindSense
local f_ws   = ProtoField.float("pks.wind_speed", "Wind Speed (m/s)")
local f_wg   = ProtoField.float("pks.wind_gust", "Wind Gust (m/s)")
local f_wdir = ProtoField.uint16("pks.wind_direction", "Wind Direction (°)", base.DEC)
local f_turb = ProtoField.float("pks.turbulence", "Turbulence Index")

-- RainDetect
local f_rain  = ProtoField.float("pks.rainfall", "Rainfall (mm)")
local f_soil  = ProtoField.float("pks.soil_moisture", "Soil Moisture (%)")
local f_flood = ProtoField.uint8("pks.flood_risk", "Flood Risk", base.DEC, {
    [0] = "0 - none",
    [1] = "1 - low",
    [2] = "2 - medium",
    [3] = "3 - high",
})
local f_dur = ProtoField.uint8("pks.rain_duration", "Rain Duration (min)", base.DEC)

-- AirQualityBox
local f_co2   = ProtoField.uint16("pks.co2", "CO2 (ppm)", base.DEC)
local f_ozone = ProtoField.float("pks.ozone", "Ozone (µg/m³)")
local f_aqi   = ProtoField.uint16("pks.aqi", "Air Quality Index", base.DEC)

pks_proto.fields = {
    f_msg_type, f_battery, f_sensor_id, f_token, f_timestamp,
    f_crc, f_crc_ok,
    f_temp, f_hum, f_dew, f_press,
    f_ws, f_wg, f_wdir, f_turb,
    f_rain, f_soil, f_flood, f_dur,
    f_co2, f_ozone, f_aqi
}

---------------------------------------------------------------
-- CRC-8
---------------------------------------------------------------

local function crc8_range(tvb_range)
    local c = 0
    for i = 0, tvb_range:len() - 1 do
        local b = tvb_range(i,1):uint()
        c = bit.bxor(c, b)
        for _ = 1, 8 do
            if bit.band(c, 0x80) ~= 0 then
                c = bit.bxor(bit.lshift(c, 1), 0x07)
            else
                c = bit.lshift(c, 1)
            end
            c = bit.band(c, 0xFF)
        end
    end
    return c
end

---------------------------------------------------------------
-- MAIN DISSECTOR FUNCTION
---------------------------------------------------------------

function pks_proto.dissector(tvb, pinfo, tree)
    if tvb:len() < 9 then return end -- min header + CRC

    pinfo.cols.protocol = "pks"

    local subtree = tree:add(pks_proto, tvb(), "PKS IoT Packet")

    -- HEADER
    local first = tvb(0,1):uint()
    local msg_type = bit.band(first, 0x07)
    local battery_low = bit.band(first, 0x08) ~= 0

    subtree:add(f_msg_type, tvb(0,1))
    subtree:add(f_battery, tvb(0,1))

    local sensor_id = tvb(1,1):uint()
    subtree:add(f_sensor_id, tvb(1,1))

    local token = tvb(2,2):uint()
    subtree:add(f_token, tvb(2,2))

    subtree:add(f_timestamp, tvb(4,4))

    -- CRC check
    local crc_offset = tvb:len() - 1
    local crc_recv = tvb(crc_offset,1):uint()
    local crc_calc = crc8_range(tvb:range(0, crc_offset))

    local crc_node = subtree:add(f_crc, tvb(crc_offset,1))
    local crc_ok_node = subtree:add(f_crc_ok, tvb(crc_offset,1), crc_recv == crc_calc)

    if crc_recv ~= crc_calc then
        crc_node:append_text(string.format(" (BAD, expected 0x%02X)", crc_calc))
        crc_ok_node:append_text(" (BAD)")
    else
        crc_node:append_text(" (OK)")
        crc_ok_node:append_text(" (OK)")
    end

    -- INFO column
    local sensor_name = "UNKNOWN"
    if sensor_id == 0 then sensor_name = "ThermoNode"
    elseif sensor_id == 1 then sensor_name = "WindSense"
    elseif sensor_id == 2 then sensor_name = "RainDetect"
    elseif sensor_id == 3 then sensor_name = "AirQualityBox" end

    local mt = {
        [0]="PONG",
        [1]="REGISTER",
        [2]="ACK_REGISTER",
        [3]="DATA",
        [4]="ACK_DATA",
        [5]="RE_REQUEST",
        [6]="INVALID_TOKEN",
        [7]="PING",
    }

    pinfo.cols.info = string.format("%s %s (token=%d)", sensor_name, mt[msg_type] or "??", token)

    -- Only DATA packets have payload
    if msg_type ~= 3 then return end

    local payload_len = tvb:len() - 9
    if payload_len < 1 then return end

    local payload_offset = 8
    local payload = subtree:add(tvb(payload_offset, payload_len), "Payload (sensor data)")

    ---------------------------------------------------------------
    -- SENSOR PAYLOAD DECODING
    ---------------------------------------------------------------

    -- ThermoNode: 4x int16
    if sensor_id == 0 and payload_len >= 8 then
        local t_i  = tvb(payload_offset+0,2):int()
        local h_i  = tvb(payload_offset+2,2):int()
        local d_i  = tvb(payload_offset+4,2):int()
        local p_i  = tvb(payload_offset+6,2):int()

        payload:add(f_temp,  tvb(payload_offset+0,2), t_i/10 - 50)
        payload:add(f_hum,   tvb(payload_offset+2,2), h_i/10)
        payload:add(f_dew,   tvb(payload_offset+4,2), d_i/10 - 50)
        payload:add(f_press, tvb(payload_offset+6,2), p_i/100 + 800)

    -- WindSense: int16,int16,uint16,int16
    elseif sensor_id == 1 and payload_len >= 8 then
        local ws_i  = tvb(payload_offset+0,2):int()
        local wg_i  = tvb(payload_offset+2,2):int()
        local wd    = tvb(payload_offset+4,2):uint()
        local turb_i= tvb(payload_offset+6,2):int()

        payload:add(f_ws,   tvb(payload_offset+0,2), ws_i/10)
        payload:add(f_wg,   tvb(payload_offset+2,2), wg_i/10)
        payload:add(f_wdir, tvb(payload_offset+4,2), wd)
        payload:add(f_turb, tvb(payload_offset+6,2), turb_i/100)

    -- RainDetect: int16,int16,uint8,uint8
    elseif sensor_id == 2 and payload_len >= 6 then
        local rf_i = tvb(payload_offset+0,2):int()
        local sm_i = tvb(payload_offset+2,2):int()
        local flood = tvb(payload_offset+4,1):uint()
        local dur   = tvb(payload_offset+5,1):uint()

        payload:add(f_rain,  tvb(payload_offset+0,2), rf_i/10)
        payload:add(f_soil,  tvb(payload_offset+2,2), sm_i/10)
        payload:add(f_flood, tvb(payload_offset+4,1), flood)
        payload:add(f_dur,   tvb(payload_offset+5,1), dur)

    -- AirQualityBox: uint16,int16,uint16
    elseif sensor_id == 3 and payload_len >= 6 then
        local co2 = tvb(payload_offset+0,2):uint() + 300
        local oz_i = tvb(payload_offset+2,2):int()
        local aqi  = tvb(payload_offset+4,2):uint()

        payload:add(f_co2,   tvb(payload_offset+0,2), co2)
        payload:add(f_ozone, tvb(payload_offset+2,2), oz_i/10)
        payload:add(f_aqi,   tvb(payload_offset+4,2), aqi)
    end
end

---------------------------------------------------------------
-- REGISTER DISSECTOR ON UDP PORT
---------------------------------------------------------------

local LOCAL_UDP_PORT = 12345

DissectorTable.get("udp.port"):add(LOCAL_UDP_PORT, pks_proto)

---------------------------------------------------------------
-- END
---------------------------------------------------------------
