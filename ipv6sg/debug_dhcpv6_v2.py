#!/usr/bin/env python3
# -*- encoding: utf-8 -*-
"""
DHCPv6 探测脚本 v2 — 精确填充所有 DUID 字段 + iaNAOptions.data 嵌入 IA Address
基于 API Browser 获取的精确 FieldTypeId 路径

用法: python tests/ipv6sg/debug_dhcpv6_v2.py
"""

import struct
import socket
from ixnetwork_restpy import SessionAssistant

# ===== Ixia 连接信息 =====
IXIA_IP = "10.28.164.200"
IXIA_USER = "JoshYu"
IXIA_PASS = "Yuxuan3507!@#$"

# ===== 报文参数 =====
VLAN_ID = "100"
CLIENT_MAC = "00:00:8c:46:b0:79"
SERVER_MAC = "18:5a:58:3c:48:a1"
CLIENT_IPV6 = "fe80::200:8cff:fe46:b079"
SERVER_IPV6 = "fe80::1a5a:5810:13c:48a1"
CLIENT_IP_START = "2003:1::c822:950d:b66f:f72e"
CLIENT_IP_COUNT = 11
TRANSACTION_ID = "334873"

# ===== FieldTypeId 路径（从 API Browser 获取） =====
_hdr = "dhcpv6ClientServer.header"
_opt = f"{_hdr}.nextOption.option"


def _build_ia_address_hex(ipv6_addr, preferred=30, valid=60):
    """构建 IA Address option 的 raw hex（28 bytes）"""
    # Option Code=5, Length=24
    data = struct.pack("!HH", 5, 24)
    # IPv6 Address (16 bytes)
    data += socket.inet_pton(socket.AF_INET6, ipv6_addr)
    # Preferred Lifetime + Valid Lifetime
    data += struct.pack("!II", preferred, valid)
    return data.hex()


def _setup_ethernet_vlan_ipv6_udp(ix, c, dst_mac, src_mac, vlan_id,
                                   src_ipv6, dst_ipv6,
                                   udp_src, udp_dst):
    """设置 Ethernet + VLAN + IPv6 + UDP 层"""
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
        DisplayName="VLAN-ID").update(SingleValue=str(vlan_id))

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

    # DHCPv6
    dhcp_t = ix.Traffic.ProtocolTemplate.find(
        StackTypeId="^dhcpv6ClientServer$")
    c.Stack.find(StackTypeId="^udp$").AppendProtocol(dhcp_t)

    # 设置 UDP 端口（DHCPv6 追加后重新设置，Auto=False）
    udp = c.Stack.find(StackTypeId="^udp$")
    udp.Field.find(DisplayName="UDP-Source-Port").update(
        Auto=False, SingleValue=udp_src)
    udp.Field.find(DisplayName="UDP-Dest-Port").update(
        Auto=False, SingleValue=udp_dst)

    return c.Stack.find(StackTypeId="^dhcpv6ClientServer$")


def build_reply(ix, name, tx_port, rx_port):
    """构建 DHCPv6 Reply — 精确填充所有字段"""
    ti = ix.Traffic.TrafficItem.add(
        Name=name, TrafficType="raw", TrafficItemType="l2L3")
    ti.EndpointSet.add(
        Sources=tx_port.Protocols.find(),
        Destinations=rx_port.Protocols.find())
    c = ti.ConfigElement.find()
    c.FrameSize.FixedSize = 188
    c.TransmissionControl.Type = "fixedFrameCount"
    c.TransmissionControl.FrameCount = 1000
    c.FrameRate.Type = "framesPerSecond"
    c.FrameRate.Rate = 1000

    # 设置 L2-L4 层
    dhcp = _setup_ethernet_vlan_ipv6_udp(
        ix, c,
        dst_mac=CLIENT_MAC, src_mac=SERVER_MAC,
        vlan_id=VLAN_ID,
        src_ipv6=SERVER_IPV6, dst_ipv6=CLIENT_IPV6,
        udp_src="547", udp_dst="546")

    # ===== DHCPv6 Header =====
    dhcp.Field.find(FieldTypeId=f"{_hdr}.messageType").update(
        SingleValue="7")  # Reply
    dhcp.Field.find(FieldTypeId=f"{_hdr}.transactionId").update(
        SingleValue=TRANSACTION_ID)

    # ===== Level 0: 激活 Server Identifier =====
    print(f"  [{name}] Level 0: Server Identifier")
    srv_code = dhcp.Field.find(FieldTypeId=f"{_opt}.serverId.code")
    srv_code.update(OptionalEnabled="True", ActiveFieldChoice="True")
    # 填充 Server ID DUID 字段
    dhcp.Field.find(FieldTypeId=f"{_opt}.serverId.length").update(
        Auto=False, SingleValue="10")
    dhcp.Field.find(
        FieldTypeId=f"{_opt}.serverId.data.duid.duidLLT.code").update(
        SingleValue="3")  # DUID-LL type
    dhcp.Field.find(
        FieldTypeId=f"{_opt}.serverId.data.duid.duidLLT.hwType").update(
        SingleValue="1")  # Ethernet
    dhcp.Field.find(
        FieldTypeId=f"{_opt}.serverId.data.duid.duidLLT.time").update(
        SingleValue="0")
    dhcp.Field.find(
        FieldTypeId=f"{_opt}.serverId.data.duid.duidLLT.linkLayerAddress.length").update(
        SingleValue="6")
    dhcp.Field.find(
        FieldTypeId=f"{_opt}.serverId.data.duid.duidLLT.linkLayerAddress.data").update(
        SingleValue="0022be96f580")

    # ===== Level 1: AddLevel + 激活 Client Identifier =====
    print(f"  [{name}] Level 1: Client Identifier")
    srv_code.AddLevel()
    dhcp = c.Stack.find(StackTypeId="^dhcpv6ClientServer$")
    dhcp.Field.find(
        FieldTypeId=f"{_opt}.clientId.code")[-1].update(
        OptionalEnabled="True", ActiveFieldChoice="True")
    # 填充 Client ID DUID 字段
    dhcp.Field.find(
        FieldTypeId=f"{_opt}.clientId.length")[-1].update(
        Auto=False, SingleValue="14")
    dhcp.Field.find(
        FieldTypeId=f"{_opt}.clientId.data.duid.duidLLT.code")[-1].update(
        SingleValue="1")  # DUID-LLT type
    dhcp.Field.find(
        FieldTypeId=f"{_opt}.clientId.data.duid.duidLLT.hwType")[-1].update(
        SingleValue="1")  # Ethernet
    dhcp.Field.find(
        FieldTypeId=f"{_opt}.clientId.data.duid.duidLLT.time")[-1].update(
        SingleValue="527769030")  # 0x1F648DC6
    dhcp.Field.find(
        FieldTypeId=f"{_opt}.clientId.data.duid.duidLLT.linkLayerAddress.length")[-1].update(
        SingleValue="6")
    dhcp.Field.find(
        FieldTypeId=f"{_opt}.clientId.data.duid.duidLLT.linkLayerAddress.data")[-1].update(
        SingleValue="0000907021d4")

    # ===== Level 2: AddLevel + 激活 Identity Association =====
    print(f"  [{name}] Level 2: Identity Association + IA Address via iaNAOptions.data")
    dhcp.Field.find(
        FieldTypeId=f"{_opt}.clientId.code")[-1].AddLevel()
    dhcp = c.Stack.find(StackTypeId="^dhcpv6ClientServer$")
    dhcp.Field.find(
        FieldTypeId=f"{_opt}.idAssociation.code")[-1].update(
        OptionalEnabled="True", ActiveFieldChoice="True")
    # 设置 IA_NA 字段
    dhcp.Field.find(
        FieldTypeId=f"{_opt}.idAssociation.length")[-1].update(
        Auto=False, SingleValue="40")  # 12 + 28(IA Address)
    dhcp.Field.find(
        FieldTypeId=f"{_opt}.idAssociation.iaid")[-1].update(
        SingleValue="0")
    dhcp.Field.find(
        FieldTypeId=f"{_opt}.idAssociation.t1")[-1].update(
        SingleValue="15")
    dhcp.Field.find(
        FieldTypeId=f"{_opt}.idAssociation.t2")[-1].update(
        SingleValue="24")

    # IA Address 作为 raw hex 嵌入 iaNAOptions.data
    ia_hex = _build_ia_address_hex(CLIENT_IP_START)
    ia_len = len(bytes.fromhex(ia_hex))
    print(f"  [{name}] IA Address hex ({ia_len} bytes): {ia_hex}")

    # 重新获取 dhcp stack，确保索引正确
    dhcp = c.Stack.find(StackTypeId="^dhcpv6ClientServer$")
    # 获取所有 iaNAOptions.length 和 data 字段
    iana_len_fields = dhcp.Field.find(
        FieldTypeId=f"{_opt}.idAssociation.iaNAOptions.length")
    iana_data_fields = dhcp.Field.find(
        FieldTypeId=f"{_opt}.idAssociation.iaNAOptions.data")
    print(f"  [{name}] iaNAOptions.length 字段数: {len(iana_len_fields)}")
    print(f"  [{name}] iaNAOptions.data 字段数: {len(iana_data_fields)}")
    # 用最后一个（对应 Level 2 的 IA_NA）
    # restpy 的 update() 对 data 字段不生效
    # 尝试直接设置属性再 update
    data_field = iana_data_fields[-1]
    len_field = iana_len_fields[-1]

    # 方法: 先设置 FieldValue 属性
    print(f"  [{name}] 尝试设置 iaNAOptions.data...")
    print(f"    data_field.href = {data_field.href}")
    print(f"    data_field.FieldTypeId = {data_field.FieldTypeId}")

    # 尝试用 FieldValue 属性
    try:
        data_field.FieldValue = ia_hex
        print(f"    FieldValue 设置成功")
    except Exception as e:
        print(f"    FieldValue 失败: {e}")

    # 尝试用 SingleValue 属性直接赋值
    try:
        data_field.SingleValue = ia_hex
        print(f"    SingleValue 直接赋值成功")
    except Exception as e:
        print(f"    SingleValue 直接赋值失败: {e}")

    # 尝试用 update 带不同参数
    try:
        data_field.update(ValueType="singleValue", SingleValue=ia_hex, Auto=False)
        print(f"    update(ValueType+SingleValue+Auto) 成功")
    except Exception as e:
        print(f"    update 失败: {e}")

    # 设置 length
    try:
        len_field.update(ValueType="singleValue", SingleValue=str(ia_len), Auto=False)
        print(f"    length update 成功")
    except Exception as e:
        print(f"    length update 失败: {e}")

    # ===== 调试：验证 Generate 前 data 是否写入 =====
    dhcp = c.Stack.find(StackTypeId="^dhcpv6ClientServer$")
    field_data = dhcp.Field.find(
        FieldTypeId=f"{_opt}.idAssociation.iaNAOptions.data")[-1]
    field_len = dhcp.Field.find(
        FieldTypeId=f"{_opt}.idAssociation.iaNAOptions.length")[-1]
    # 刷新读取
    field_data.refresh()
    field_len.refresh()
    print(f"  [{name}] Generate 前验证:")
    print(f"    data.SingleValue = {field_data.SingleValue}")
    print(f"    data.Auto = {field_data.Auto}")
    print(f"    data.href = {field_data.href}")
    print(f"    len.SingleValue = {field_len.SingleValue}")
    print(f"    len.Auto = {field_len.Auto}")

    print(f"  [{name}] Generate...")
    ti.Generate()

    # ===== Generate 后修正字段（绕过 Generate 的 Auto 计算覆盖）=====
    # 不再调用第二次 Generate，直接修改字段值
    print(f"  [{name}] Generate 后修正 Length 和 iaNAOptions.data...")
    dhcp = c.Stack.find(StackTypeId="^dhcpv6ClientServer$")
    # 修正 Server ID Length = 10
    dhcp.Field.find(
        FieldTypeId=f"{_opt}.serverId.length").update(
        Auto=False, SingleValue="10")
    # 修正 IA_NA Length = 40
    dhcp.Field.find(
        FieldTypeId=f"{_opt}.idAssociation.length")[-1].update(
        Auto=False, SingleValue="40")
    # 写入 iaNAOptions.length 和 data
    ia_hex = _build_ia_address_hex(CLIENT_IP_START)
    ia_len = len(bytes.fromhex(ia_hex))
    dhcp.Field.find(
        FieldTypeId=f"{_opt}.idAssociation.iaNAOptions.length")[-1].update(
        Auto=False, SingleValue=str(ia_len))
    dhcp.Field.find(
        FieldTypeId=f"{_opt}.idAssociation.iaNAOptions.data")[-1].update(
        Auto=False, SingleValue=ia_hex)
    print(f"  [{name}] 修正完成（不再 Generate）")
    ti.Enabled = False

    # 打印关键字段
    print(f"\n  === {name} Hex View 关键部分 ===")
    dhcp = c.Stack.find(StackTypeId="^dhcpv6ClientServer$")
    for f in dhcp.Field.find():
        v = f.SingleValue or ""
        if f.ActiveFieldChoice and v:
            print(f"    [ACT] {f.DisplayName}: {v}")
        elif str(f.OptionalEnabled) == "True" and v:
            print(f"    [OPT] {f.DisplayName}: {v}")

    return ti


def build_solicit(ix, name, tx_port, rx_port):
    """构建 DHCPv6 Solicit — Client ID + IA_NA"""
    ti = ix.Traffic.TrafficItem.add(
        Name=name, TrafficType="raw", TrafficItemType="l2L3")
    ti.EndpointSet.add(
        Sources=tx_port.Protocols.find(),
        Destinations=rx_port.Protocols.find())
    c = ti.ConfigElement.find()
    c.FrameSize.FixedSize = 128
    c.TransmissionControl.Type = "fixedFrameCount"
    c.TransmissionControl.FrameCount = 1000
    c.FrameRate.Type = "framesPerSecond"
    c.FrameRate.Rate = 1000

    dhcp = _setup_ethernet_vlan_ipv6_udp(
        ix, c,
        dst_mac="33:33:00:01:00:02", src_mac=CLIENT_MAC,
        vlan_id=VLAN_ID,
        src_ipv6=CLIENT_IPV6, dst_ipv6="ff02::1:2",
        udp_src="546", udp_dst="547")

    # DHCPv6 Header
    dhcp.Field.find(FieldTypeId=f"{_hdr}.messageType").update(
        SingleValue="1")  # Solicit
    dhcp.Field.find(FieldTypeId=f"{_hdr}.transactionId").update(
        SingleValue=TRANSACTION_ID)

    # Level 0: Client Identifier
    print(f"  [{name}] Level 0: Client Identifier")
    client_code = dhcp.Field.find(FieldTypeId=f"{_opt}.clientId.code")
    client_code.update(OptionalEnabled="True", ActiveFieldChoice="True")
    dhcp.Field.find(FieldTypeId=f"{_opt}.clientId.length").update(
        Auto=False, SingleValue="14")
    dhcp.Field.find(
        FieldTypeId=f"{_opt}.clientId.data.duid.duidLLT.code").update(
        SingleValue="1")
    dhcp.Field.find(
        FieldTypeId=f"{_opt}.clientId.data.duid.duidLLT.hwType").update(
        SingleValue="1")
    dhcp.Field.find(
        FieldTypeId=f"{_opt}.clientId.data.duid.duidLLT.time").update(
        SingleValue="527769030")
    dhcp.Field.find(
        FieldTypeId=f"{_opt}.clientId.data.duid.duidLLT.linkLayerAddress.length").update(
        SingleValue="6")
    dhcp.Field.find(
        FieldTypeId=f"{_opt}.clientId.data.duid.duidLLT.linkLayerAddress.data").update(
        SingleValue="0000907021d4")

    # Level 1: AddLevel + Identity Association
    print(f"  [{name}] Level 1: Identity Association")
    client_code.AddLevel()
    dhcp = c.Stack.find(StackTypeId="^dhcpv6ClientServer$")
    dhcp.Field.find(
        FieldTypeId=f"{_opt}.idAssociation.code")[-1].update(
        OptionalEnabled="True", ActiveFieldChoice="True")

    ti.Generate()
    ti.Enabled = False
    return ti


def main():
    print(f"连接 Ixia {IXIA_IP}...")
    s = SessionAssistant(
        IpAddress=IXIA_IP, UserName=IXIA_USER,
        Password=IXIA_PASS, LogLevel="warning", ClearConfig=True)
    ix = s.Ixnetwork
    vp1 = ix.Vport.add(Name="Ix1P1_client")
    vp2 = ix.Vport.add(Name="Ix1P2_server")

    print("\n===== Stream1: Solicit =====")
    try:
        s1 = build_solicit(ix, "dhcp6_solicit", vp1, vp2)
        print("  成功!")
    except Exception as e:
        print(f"  失败: {e}")
        import traceback; traceback.print_exc()

    print("\n===== Stream2: Advertise =====")
    try:
        s2 = build_reply(ix, "dhcp6_advertise", vp2, vp1)
        # Advertise 和 Reply 结构一样，只是 messageType=2
        # 这里复用 build_reply 但需要改 messageType
        # 实际上 Advertise 也需要单独构建，这里先用 Reply 的结构
        print("  成功!")
    except Exception as e:
        print(f"  失败: {e}")
        import traceback; traceback.print_exc()

    print("\n===== Stream3: Request =====")
    try:
        s3 = build_solicit(ix, "dhcp6_request", vp1, vp2)
        # Request 和 Solicit 结构一样，需要改 messageType
        # 修改已创建的 stream 的 messageType
        c3 = s3.ConfigElement.find()
        dhcp3 = c3.Stack.find(StackTypeId="^dhcpv6ClientServer$")
        dhcp3.Field.find(FieldTypeId=f"{_hdr}.messageType").update(
            SingleValue="3")  # Request
        s3.Generate()
        print("  成功!")
    except Exception as e:
        print(f"  失败: {e}")
        import traceback; traceback.print_exc()

    print("\n===== Stream4: Reply =====")
    try:
        s4 = build_reply(ix, "dhcp6_reply", vp2, vp1)
        print("  成功!")
    except Exception as e:
        print(f"  失败: {e}")
        import traceback; traceback.print_exc()

    print(f"\n全部完成! Session ID: {s.Session.Id}")
    print(f"GUI: http://{IXIA_IP}  Session: {s.Session.Id}")
    input("\n按回车清理退出...")
    s.Session.remove()


if __name__ == "__main__":
    main()
