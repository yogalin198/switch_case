#!/usr/bin/env python3
# -*- encoding: utf-8 -*-
"""
DHCPv6 AddLevel 探测脚本 — 构建完整四步 DHCPv6 交互报文
用法: python tests/ipv6sg/debug_dhcpv6_addlevel.py

构建 4 条流:
  Stream1: Solicit   (client→server, Ix1P1→Ix1P2)
  Stream2: Advertise (server→client, Ix1P2→Ix1P1) — AddLevel 方式
  Stream3: Request   (client→server, Ix1P1→Ix1P2)
  Stream4: Reply     (server→client, Ix1P2→Ix1P1) — AddLevel 方式

Generate 后暂停，可在 IxNetwork GUI 上查看报文结构和 Hex View
"""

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

# ===== field 路径常量 =====
_base = "dhcpv6ClientServer.header"
_opt = f"{_base}.nextOption.option"
_ia = f"{_opt}.iaAddress"


def build_client_msg(ix, name, msg_type, tx_port, rx_port):
    """
    构建 DHCPv6 客户端报文（Solicit/Request）
    包含 Client ID + IA_NA option（通过 AddLevel 方式）
    """
    ti = ix.Traffic.TrafficItem.add(
        Name=name, TrafficType="raw", TrafficItemType="l2L3"
    )
    ti.EndpointSet.add(
        Sources=tx_port.Protocols.find(),
        Destinations=rx_port.Protocols.find(),
    )
    c = ti.ConfigElement.find()
    c.FrameSize.FixedSize = 128
    c.TransmissionControl.Type = "fixedFrameCount"
    c.TransmissionControl.FrameCount = 1000
    c.FrameRate.Type = "framesPerSecond"
    c.FrameRate.Rate = 1000

    # Ethernet
    eth = c.Stack.find(StackTypeId="^ethernet$")
    eth.Field.find(DisplayName="Destination MAC Address").update(
        SingleValue="33:33:00:01:00:02"
    )
    eth.Field.find(DisplayName="Source MAC Address").update(
        SingleValue=CLIENT_MAC
    )

    # VLAN
    vlan_t = ix.Traffic.ProtocolTemplate.find(StackTypeId="^vlan$")
    eth.AppendProtocol(vlan_t)
    c.Stack.find(StackTypeId="^vlan$").Field.find(
        DisplayName="VLAN-ID"
    ).update(SingleValue=VLAN_ID)

    # IPv6
    ipv6_t = ix.Traffic.ProtocolTemplate.find(StackTypeId="^ipv6$")
    c.Stack.find(StackTypeId="^vlan$").AppendProtocol(ipv6_t)
    ipv6 = c.Stack.find(StackTypeId="^ipv6$")
    ipv6.Field.find(DisplayName="Source Address").update(
        SingleValue=CLIENT_IPV6
    )
    ipv6.Field.find(DisplayName="Destination Address").update(
        SingleValue="ff02::1:2"
    )

    # UDP
    udp_t = ix.Traffic.ProtocolTemplate.find(StackTypeId="^udp$")
    ipv6.AppendProtocol(udp_t)
    udp = c.Stack.find(StackTypeId="^udp$")
    udp.Field.find(DisplayName="UDP-Source-Port").update(
        Auto=False, SingleValue="546"
    )
    udp.Field.find(DisplayName="UDP-Dest-Port").update(
        Auto=False, SingleValue="547"
    )

    # DHCPv6
    dhcp_t = ix.Traffic.ProtocolTemplate.find(
        StackTypeId="^dhcpv6ClientServer$"
    )
    udp.AppendProtocol(dhcp_t)
    dhcp = c.Stack.find(StackTypeId="^dhcpv6ClientServer$")

    # messageType: 1=Solicit, 3=Request
    msg_val = "1" if msg_type == "solicit" else "3"
    dhcp.Field.find(
        FieldTypeId=f"{_base}.messageType"
    ).update(SingleValue=msg_val)

    # ===== AddLevel 添加 Client ID + IA_NA option =====
    print(f"  [{name}] Level 0: 激活 Client Identifier...")
    client_code = dhcp.Field.find(FieldTypeId=f"{_opt}.clientId.code")
    client_code.update(OptionalEnabled="True", ActiveFieldChoice="True")

    print(f"  [{name}] Level 1: AddLevel + 激活 Identity Association...")
    client_code.AddLevel()
    dhcp = c.Stack.find(StackTypeId="^dhcpv6ClientServer$")
    dhcp.Field.find(
        FieldTypeId=f"{_opt}.idAssociation.code"
    )[-1].update(OptionalEnabled="True", ActiveFieldChoice="True")

    # 打印关键字段
    print(f"\n  === {name} 关键字段 ===")
    dhcp = c.Stack.find(StackTypeId="^dhcpv6ClientServer$")
    for f in dhcp.Field.find():
        v = f.SingleValue or ""
        if f.ActiveFieldChoice and v:
            print(f"    [ACT] {f.DisplayName}: {v}")
        elif str(f.OptionalEnabled) == "True" and v:
            print(f"    [OPT] {f.DisplayName}: {v}")

    ti.Generate()
    ti.Enabled = False
    return ti


def build_server_msg(ix, name, msg_type_val, tx_port, rx_port):
    """
    构建 DHCPv6 服务器报文（Advertise/Reply）
    使用 AddLevel 方式创建完整 option 结构:
      Level 0: Server Identifier
      Level 1: Client Identifier
      Level 2: Identity Association (IA_NA)
      Level 3: IA Address (IPv6 地址递增)
    """
    ti = ix.Traffic.TrafficItem.add(
        Name=name, TrafficType="raw", TrafficItemType="l2L3"
    )
    ti.EndpointSet.add(
        Sources=tx_port.Protocols.find(),
        Destinations=rx_port.Protocols.find(),
    )
    c = ti.ConfigElement.find()
    c.FrameSize.FixedSize = 188
    c.TransmissionControl.Type = "fixedFrameCount"
    c.TransmissionControl.FrameCount = 1000
    c.FrameRate.Type = "framesPerSecond"
    c.FrameRate.Rate = 1000

    # Ethernet
    eth = c.Stack.find(StackTypeId="^ethernet$")
    eth.Field.find(DisplayName="Destination MAC Address").update(
        SingleValue=CLIENT_MAC
    )
    eth.Field.find(DisplayName="Source MAC Address").update(
        SingleValue=SERVER_MAC
    )

    # VLAN
    vlan_t = ix.Traffic.ProtocolTemplate.find(StackTypeId="^vlan$")
    eth.AppendProtocol(vlan_t)
    vlan_s = c.Stack.find(StackTypeId="^vlan$")
    vlan_s.Field.find(DisplayName="VLAN-ID").update(SingleValue=VLAN_ID)

    # IPv6
    ipv6_t = ix.Traffic.ProtocolTemplate.find(StackTypeId="^ipv6$")
    vlan_s.AppendProtocol(ipv6_t)
    ipv6 = c.Stack.find(StackTypeId="^ipv6$")
    ipv6.Field.find(DisplayName="Source Address").update(
        SingleValue=SERVER_IPV6
    )
    ipv6.Field.find(DisplayName="Destination Address").update(
        SingleValue=CLIENT_IPV6
    )

    # UDP (server: src=547, dst=546)
    udp_t = ix.Traffic.ProtocolTemplate.find(StackTypeId="^udp$")
    ipv6.AppendProtocol(udp_t)

    # DHCPv6
    dhcp_t = ix.Traffic.ProtocolTemplate.find(
        StackTypeId="^dhcpv6ClientServer$"
    )
    c.Stack.find(StackTypeId="^udp$").AppendProtocol(dhcp_t)

    dhcp = c.Stack.find(StackTypeId="^dhcpv6ClientServer$")
    dhcp.Field.find(
        FieldTypeId=f"{_base}.messageType"
    ).update(SingleValue=msg_type_val)

    # ===== 打印 Stack 和 Field 的所有可用方法 =====
    print(f"\n  === Stack 对象方法 ===")
    print([m for m in dir(dhcp) if not m.startswith('_')])
    f0 = dhcp.Field.find()[0]
    print(f"\n  === Field 对象方法 ===")
    print([m for m in dir(f0) if not m.startswith('_')])

    # UDP Auto=False（DHCPv6 追加后重新设置）
    udp = c.Stack.find(StackTypeId="^udp$")
    udp.Field.find(DisplayName="UDP-Source-Port").update(
        Auto=False, SingleValue="547"
    )
    udp.Field.find(DisplayName="UDP-Dest-Port").update(
        Auto=False, SingleValue="546"
    )

    # ===== AddLevel 构建 option 结构 =====
    print(f"  [{name}] Level 0: 激活 Server Identifier...")
    srv_code = dhcp.Field.find(FieldTypeId=f"{_opt}.serverId.code")
    srv_code.update(OptionalEnabled="True", ActiveFieldChoice="True")

    print(f"  [{name}] Level 1: AddLevel + 激活 Client Identifier...")
    srv_code.AddLevel()
    dhcp = c.Stack.find(StackTypeId="^dhcpv6ClientServer$")
    dhcp.Field.find(
        FieldTypeId=f"{_opt}.clientId.code"
    )[-1].update(OptionalEnabled="True", ActiveFieldChoice="True")

    print(f"  [{name}] Level 2: AddLevel + 激活 Identity Association...")
    dhcp.Field.find(
        FieldTypeId=f"{_opt}.clientId.code"
    )[-1].AddLevel()
    dhcp = c.Stack.find(StackTypeId="^dhcpv6ClientServer$")
    dhcp.Field.find(
        FieldTypeId=f"{_opt}.idAssociation.code"
    )[-1].update(OptionalEnabled="True", ActiveFieldChoice="True")

    print(f"  [{name}] Level 3: AddChildLevel + 激活 IA Address...")
    dhcp.Field.find(
        FieldTypeId=f"{_opt}.idAssociation.code"
    )[-1].AddChildLevel()
    dhcp = c.Stack.find(StackTypeId="^dhcpv6ClientServer$")
    dhcp.Field.find(
        FieldTypeId=f"{_opt}.iaAddress.code"
    )[-1].update(
        OptionalEnabled="True", ActiveFieldChoice="True", SingleValue="5"
    )

    # 手动修正 IA_NA 的 Length = 12 (IAID+T1+T2) + 28 (IA Address) = 40
    print(f"  [{name}] 修正 IA_NA Length: 12 → 40")
    dhcp.Field.find(
        FieldTypeId=f"{_opt}.idAssociation.length"
    )[-1].update(Auto=False, SingleValue="40")

    # 设置 IA Address 字段（level 3，索引 [3]）
    print(f"  [{name}] 设置 IA Address: start={CLIENT_IP_START}, count={CLIENT_IP_COUNT}")
    dhcp = c.Stack.find(StackTypeId="^dhcpv6ClientServer$")
    dhcp.Field.find(FieldTypeId=f"{_ia}.ipv6Address")[3].update(
        OptionalEnabled="True",
        ValueType="increment",
        StartValue=CLIENT_IP_START,
        StepValue="::1",
        CountValue=str(CLIENT_IP_COUNT),
    )
    dhcp.Field.find(FieldTypeId=f"{_ia}.preferredLifetime")[3].update(
        OptionalEnabled="True", SingleValue="30"
    )
    dhcp.Field.find(FieldTypeId=f"{_ia}.validLifetime")[3].update(
        OptionalEnabled="True", SingleValue="60"
    )

    print(f"  [{name}] Generate...")
    ti.Generate()
    ti.Enabled = False

    # 打印关键字段
    print(f"\n  === {name} 关键字段 ===")
    for hl in ti.HighLevelStream.find():
        for stack in hl.Stack.find():
            if stack.StackTypeId in ("udp", "dhcpv6ClientServer"):
                print(f"  Stack: {stack.StackTypeId}")
                for f in stack.Field.find():
                    v = f.SingleValue or f.StartValue or ""
                    if f.ActiveFieldChoice and v:
                        print(f"    [ACT] {f.DisplayName}: {v}")
                    elif str(f.OptionalEnabled) == "True" and v:
                        print(f"    [OPT] {f.DisplayName}: {v}")

    return ti


def main():
    print(f"连接 Ixia {IXIA_IP}...")
    s = SessionAssistant(
        IpAddress=IXIA_IP,
        UserName=IXIA_USER,
        Password=IXIA_PASS,
        LogLevel="warning",
        ClearConfig=True,
    )
    ix = s.Ixnetwork

    # 创建虚拟端口
    vp1 = ix.Vport.add(Name="Ix1P1_client")
    vp2 = ix.Vport.add(Name="Ix1P2_server")

    print("\n===== 构建 Stream1: DHCPv6 Solicit =====")
    try:
        s1 = build_client_msg(ix, "dhcp6_solicit", "solicit", vp1, vp2)
        print("  Solicit 构建成功!")
    except Exception as e:
        print(f"  Solicit 构建失败: {e}")
        import traceback; traceback.print_exc()

    print("\n===== 构建 Stream2: DHCPv6 Advertise =====")
    try:
        s2 = build_server_msg(ix, "dhcp6_advertise", "2", vp2, vp1)
        print("  Advertise 构建成功!")
    except Exception as e:
        print(f"  Advertise 构建失败: {e}")
        import traceback; traceback.print_exc()

    print("\n===== 构建 Stream3: DHCPv6 Request =====")
    try:
        s3 = build_client_msg(ix, "dhcp6_request", "request", vp1, vp2)
        print("  Request 构建成功!")
    except Exception as e:
        print(f"  Request 构建失败: {e}")
        import traceback; traceback.print_exc()

    print("\n===== 构建 Stream4: DHCPv6 Reply =====")
    try:
        s4 = build_server_msg(ix, "dhcp6_reply", "7", vp2, vp1)
        print("  Reply 构建成功!")
    except Exception as e:
        print(f"  Reply 构建失败: {e}")
        import traceback; traceback.print_exc()

    print(f"\n全部构建完成! Session ID: {s.Session.Id}")
    print("请在 IxNetwork GUI 上连接此 Session 查看报文结构")
    print(f"  GUI 地址: http://{IXIA_IP}")
    print(f"  Session ID: {s.Session.Id}")
    input("\n按回车清理退出...")
    s.Session.remove()


if __name__ == "__main__":
    main()
