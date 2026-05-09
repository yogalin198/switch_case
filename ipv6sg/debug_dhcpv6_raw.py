#!/usr/bin/env python3
"""
DHCPv6 探测脚本 — Raw Payload 方案
完全不用 DHCPv6 协议栈，在 UDP 之后用 Custom header 写入整个 DHCPv6 报文的 raw hex
和 TCL 的 -dataPattern userpattern -pattern "hex..." 完全一致

用法: python tests/ipv6sg/debug_dhcpv6_raw.py
"""
import struct
import socket
from ixnetwork_restpy import SessionAssistant

IXIA_IP = "10.28.164.200"
IXIA_USER = "JoshYu"
IXIA_PASS = "Yuxuan3507!@#$"

# ===== 报文参数 =====
VLAN_ID = "100"
CLIENT_MAC = "00:00:8c:46:b0:79"
SERVER_MAC = "18:5a:58:3c:48:a1"
CLIENT_IPV6 = "fe80::200:8cff:fe46:b079"
SERVER_IPV6 = "fe80::1a5a:5810:13c:48a1"


def build_dhcpv6_reply_hex():
    """构建完整的 DHCPv6 Reply payload hex（和 TCL 一致）"""
    data = b""
    # Message Type = 7 (Reply) + Transaction ID = 0x334873
    data += struct.pack("!B", 7) + bytes.fromhex("334873")

    # Option 2: Server Identifier (DUID-LL)
    # Code=2, Length=10, DUID-LL: type=3, hw=1, MAC=00:22:be:96:f5:80
    data += struct.pack("!HH", 2, 10)
    data += struct.pack("!HH", 3, 1)  # DUID-LL type=3, hw=1
    data += bytes.fromhex("0022be96f580")  # Server MAC

    # Option 1: Client Identifier (DUID-LLT)
    # Code=1, Length=14, DUID-LLT: type=1, hw=1, time=0x1F648DC6, MAC=00:00:90:70:21:d4
    data += struct.pack("!HH", 1, 14)
    data += struct.pack("!HH", 1, 1)  # DUID-LLT type=1, hw=1
    data += struct.pack("!I", 0x1F648DC6)  # Time
    data += bytes.fromhex("0000907021d4")  # Client MAC

    # Option 3: Identity Association (IA_NA)
    # Code=3, Length=40, IAID=0, T1=15, T2=24
    # 嵌套 Option 5: IA Address
    ia_na_data = struct.pack("!III", 0, 15, 24)  # IAID, T1, T2
    # IA Address: Code=5, Length=24, IPv6, Preferred=30, Valid=60
    ia_addr = struct.pack("!HH", 5, 24)
    ia_addr += socket.inet_pton(socket.AF_INET6, "2003:1::c822:950d:b66f:f72e")
    ia_addr += struct.pack("!II", 30, 60)
    ia_na_data += ia_addr

    data += struct.pack("!HH", 3, len(ia_na_data))  # IA_NA header
    data += ia_na_data

    return data.hex()


def build_dhcpv6_solicit_hex():
    """构建 DHCPv6 Solicit payload hex"""
    data = b""
    # Message Type = 1 (Solicit) + Transaction ID = 0x334873
    data += struct.pack("!B", 1) + bytes.fromhex("334873")

    # Option 1: Client Identifier (DUID-LLT)
    data += struct.pack("!HH", 1, 14)
    data += struct.pack("!HH", 1, 1)
    data += struct.pack("!I", 0x1F648DC6)
    data += bytes.fromhex("0000907021d4")

    # Option 3: IA_NA (no IA Address for solicit)
    data += struct.pack("!HH", 3, 12)
    data += struct.pack("!III", 0, 0, 0)  # IAID, T1, T2

    return data.hex()


def build_dhcpv6_request_hex():
    """构建 DHCPv6 Request payload hex"""
    data = b""
    # Message Type = 3 (Request) + Transaction ID = 0x334873
    data += struct.pack("!B", 3) + bytes.fromhex("334873")

    # Option 1: Client Identifier
    data += struct.pack("!HH", 1, 14)
    data += struct.pack("!HH", 1, 1)
    data += struct.pack("!I", 0x1F648DC6)
    data += bytes.fromhex("0000907021d4")

    # Option 2: Server Identifier
    data += struct.pack("!HH", 2, 10)
    data += struct.pack("!HH", 3, 1)
    data += bytes.fromhex("0022be96f580")

    # Option 3: IA_NA (no IA Address for request)
    data += struct.pack("!HH", 3, 12)
    data += struct.pack("!III", 0, 0, 0)

    return data.hex()


def build_stream(ix, name, tx_port, rx_port, dst_mac, src_mac,
                 vlan_id, src_ipv6, dst_ipv6, udp_src, udp_dst,
                 dhcpv6_hex, frame_size=188):
    """构建流：Ethernet + VLAN + IPv6 + UDP + Custom(DHCPv6 raw hex)"""
    ti = ix.Traffic.TrafficItem.add(
        Name=name, TrafficType="raw", TrafficItemType="l2L3")
    ti.EndpointSet.add(
        Sources=tx_port.Protocols.find(),
        Destinations=rx_port.Protocols.find())
    c = ti.ConfigElement.find()
    c.FrameSize.FixedSize = frame_size
    c.TransmissionControl.Type = "fixedFrameCount"
    c.TransmissionControl.FrameCount = 1000
    c.FrameRate.Type = "framesPerSecond"
    c.FrameRate.Rate = 1000

    # Ethernet
    eth = c.Stack.find(StackTypeId="^ethernet$")
    eth.Field.find(DisplayName="Destination MAC Address").update(
        SingleValue=dst_mac)
    eth.Field.find(DisplayName="Source MAC Address").update(
        SingleValue=src_mac)

    # VLAN
    vlan_t = ix.Traffic.ProtocolTemplate.find(StackTypeId="^vlan$")
    eth.AppendProtocol(vlan_t)
    c.Stack.find(StackTypeId="^vlan$").Field.find(
        DisplayName="VLAN-ID").update(SingleValue=vlan_id)

    # IPv6
    ipv6_t = ix.Traffic.ProtocolTemplate.find(StackTypeId="^ipv6$")
    c.Stack.find(StackTypeId="^vlan$").AppendProtocol(ipv6_t)
    ipv6 = c.Stack.find(StackTypeId="^ipv6$")
    ipv6.Field.find(DisplayName="Source Address").update(
        SingleValue=src_ipv6)
    ipv6.Field.find(DisplayName="Destination Address").update(
        SingleValue=dst_ipv6)
    ipv6.Field.find(DisplayName="Hop Limit").update(SingleValue="255")

    # UDP
    udp_t = ix.Traffic.ProtocolTemplate.find(StackTypeId="^udp$")
    ipv6.AppendProtocol(udp_t)
    udp = c.Stack.find(StackTypeId="^udp$")
    udp.Field.find(DisplayName="UDP-Source-Port").update(
        Auto=False, SingleValue=udp_src)
    udp.Field.find(DisplayName="UDP-Dest-Port").update(
        Auto=False, SingleValue=udp_dst)

    # Custom header (DHCPv6 raw hex payload)
    custom_t = ix.Traffic.ProtocolTemplate.find(StackTypeId="^custom$")
    c.Stack.find(StackTypeId="^udp$").AppendProtocol(custom_t)
    custom = c.Stack.find(StackTypeId="^custom$")
    # 设置 custom header 的 length 和 data
    custom_len = len(bytes.fromhex(dhcpv6_hex))
    custom.Field.find(DisplayName="Length").update(
        Auto=False, SingleValue=str(custom_len * 8))  # bits
    custom.Field.find(DisplayName="Data").update(
        SingleValue=dhcpv6_hex)

    ti.Generate()
    ti.Tracking.find().TrackBy = ["trackingenabled0"]
    ti.Enabled = False
    return ti


def main():
    print(f"连接 Ixia {IXIA_IP}...")
    s = SessionAssistant(
        IpAddress=IXIA_IP, UserName=IXIA_USER,
        Password=IXIA_PASS, LogLevel="warning", ClearConfig=True)
    ix = s.Ixnetwork
    vp1 = ix.Vport.add(Name="client")
    vp2 = ix.Vport.add(Name="server")

    # 构建 DHCPv6 hex payloads
    solicit_hex = build_dhcpv6_solicit_hex()
    request_hex = build_dhcpv6_request_hex()
    reply_hex = build_dhcpv6_reply_hex()
    advertise_hex = reply_hex.replace("07334873", "02334873")  # 改 messageType 为 2

    print(f"\nSolicit hex ({len(bytes.fromhex(solicit_hex))} bytes): {solicit_hex}")
    print(f"Request hex ({len(bytes.fromhex(request_hex))} bytes): {request_hex}")
    print(f"Reply hex ({len(bytes.fromhex(reply_hex))} bytes): {reply_hex}")

    print("\n===== Stream1: Solicit =====")
    try:
        s1 = build_stream(ix, "dhcp6_solicit", vp1, vp2,
                          "33:33:00:01:00:02", CLIENT_MAC,
                          VLAN_ID, CLIENT_IPV6, "ff02::1:2",
                          "546", "547", solicit_hex, frame_size=128)
        print("  成功!")
    except Exception as e:
        print(f"  失败: {e}")
        import traceback; traceback.print_exc()

    print("\n===== Stream2: Advertise =====")
    try:
        s2 = build_stream(ix, "dhcp6_advertise", vp2, vp1,
                          CLIENT_MAC, SERVER_MAC,
                          VLAN_ID, SERVER_IPV6, CLIENT_IPV6,
                          "547", "546", advertise_hex)
        print("  成功!")
    except Exception as e:
        print(f"  失败: {e}")
        import traceback; traceback.print_exc()

    print("\n===== Stream3: Request =====")
    try:
        s3 = build_stream(ix, "dhcp6_request", vp1, vp2,
                          "33:33:00:01:00:02", CLIENT_MAC,
                          VLAN_ID, CLIENT_IPV6, "ff02::1:2",
                          "546", "547", request_hex, frame_size=128)
        print("  成功!")
    except Exception as e:
        print(f"  失败: {e}")
        import traceback; traceback.print_exc()

    print("\n===== Stream4: Reply =====")
    try:
        s4 = build_stream(ix, "dhcp6_reply", vp2, vp1,
                          CLIENT_MAC, SERVER_MAC,
                          VLAN_ID, SERVER_IPV6, CLIENT_IPV6,
                          "547", "546", reply_hex)
        print("  成功!")
    except Exception as e:
        print(f"  失败: {e}")
        import traceback; traceback.print_exc()

    print(f"\n全部完成! Session ID: {s.Session.Id}")
    print("去 GUI 上看 Hex View 确认报文结构")
    input("\n按回车清理退出...")
    s.Session.remove()


if __name__ == "__main__":
    main()
