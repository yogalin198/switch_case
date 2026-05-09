#!/usr/bin/env python3
# -*- encoding: utf-8 -*-
"""
DHCPv6 v14 - 最简版
只激活 3 个 option + 设置 IA_NA 的 iaNAOptions.data 嵌入 IA Address hex
不设置 DUID 子字段（先验证嵌套 IA Address 能否被 snooping 识别）

用法: $env:PYTHONPATH="."; python3 tests/ipv6sg/debug_dhcpv6_build.py
"""
import struct
import socket
from ixnetwork_restpy import SessionAssistant

IXIA_IP = "10.28.164.200"
IXIA_USER = "JoshYu"
IXIA_PASS = "Yuxuan3507!@#$"

_base = "dhcpv6ClientServer.header"
_opt = f"{_base}.nextOption.option"


def build(ix):
    vp1 = ix.Vport.add(Name="tx")
    vp2 = ix.Vport.add(Name="rx")
    ti = ix.Traffic.TrafficItem.add(
        Name="dhcp6_advertise", TrafficType="raw",
        TrafficItemType="l2L3",
    )
    ti.EndpointSet.add(
        Sources=vp1.Protocols.find(),
        Destinations=vp2.Protocols.find(),
    )
    c = ti.ConfigElement.find()
    c.FrameSize.FixedSize = 256
    c.TransmissionControl.Type = "fixedFrameCount"
    c.TransmissionControl.FrameCount = 1000
    c.FrameRate.Type = "framesPerSecond"
    c.FrameRate.Rate = 1000

    eth = c.Stack.find(StackTypeId="^ethernet$")
    eth.Field.find(DisplayName="Destination MAC Address").update(
        SingleValue="00:00:8c:46:b0:79")
    eth.Field.find(DisplayName="Source MAC Address").update(
        SingleValue="18:5a:58:3c:48:a1")

    vlan_t = ix.Traffic.ProtocolTemplate.find(StackTypeId="^vlan$")
    eth.AppendProtocol(vlan_t)
    c.Stack.find(StackTypeId="^vlan$").Field.find(
        DisplayName="VLAN-ID").update(SingleValue="100")

    ipv6_t = ix.Traffic.ProtocolTemplate.find(StackTypeId="^ipv6$")
    c.Stack.find(StackTypeId="^vlan$").AppendProtocol(ipv6_t)
    ipv6 = c.Stack.find(StackTypeId="^ipv6$")
    ipv6.Field.find(DisplayName="Source Address").update(
        SingleValue="fe80::1a5a:5810:13c:48a1")
    ipv6.Field.find(DisplayName="Destination Address").update(
        SingleValue="fe80::200:8cff:fe46:b079")

    udp_t = ix.Traffic.ProtocolTemplate.find(StackTypeId="^udp$")
    ipv6.AppendProtocol(udp_t)
    udp = c.Stack.find(StackTypeId="^udp$")

    dhcp_t = ix.Traffic.ProtocolTemplate.find(
        StackTypeId="^dhcpv6ClientServer$")
    udp.AppendProtocol(dhcp_t)

    # UDP Auto=False
    udp = c.Stack.find(StackTypeId="^udp$")
    udp.Field.find(DisplayName="UDP-Source-Port").update(
        Auto=False, SingleValue="547")
    udp.Field.find(DisplayName="UDP-Dest-Port").update(
        Auto=False, SingleValue="546")

    dhcp = c.Stack.find(StackTypeId="^dhcpv6ClientServer$")
    dhcp.Field.find(FieldTypeId=f"{_base}.messageType").update(
        SingleValue="2")

    # === 只用 IA_NA，把 IA Address 嵌入 iaNAOptions.data ===
    # 不用 AddLevel，只激活 idAssociation
    print("  激活 Identity Association...")
    dhcp.Field.find(FieldTypeId=f"{_opt}.idAssociation.code").update(
        OptionalEnabled="True", ActiveFieldChoice="True")

    # 设置 IA_NA 字段
    dhcp.Field.find(FieldTypeId=f"{_opt}.idAssociation.t1").update(
        OptionalEnabled="True", SingleValue="15")
    dhcp.Field.find(FieldTypeId=f"{_opt}.idAssociation.t2").update(
        OptionalEnabled="True", SingleValue="24")

    # 构建 IA Address hex 嵌入 iaNAOptions.data
    addr = "2003:1::c822:950d:b66f:f72e"
    ia_hex = struct.pack("!HH", 5, 24)  # code=5, len=24
    ia_hex += socket.inet_pton(socket.AF_INET6, addr)
    ia_hex += struct.pack("!II", 30, 60)  # preferred=30, valid=60
    ia_hex_str = ia_hex.hex()
    ia_len = len(ia_hex)
    print(f"  IA Address hex ({ia_len} bytes): {ia_hex_str}")

    dhcp.Field.find(
        FieldTypeId=f"{_opt}.idAssociation.iaNAOptions.length"
    ).update(SingleValue=str(ia_len))
    dhcp.Field.find(
        FieldTypeId=f"{_opt}.idAssociation.iaNAOptions.data"
    ).update(SingleValue=ia_hex_str)

    # 更新 IA_NA length = 12 (IAID+T1+T2) + ia_len
    dhcp.Field.find(FieldTypeId=f"{_opt}.idAssociation.length").update(
        SingleValue=str(12 + ia_len))

    print("  Generate...")
    ti.Generate()
    ti.Enabled = True

    # 打印关键字段
    print("\n  === Packet Hex ===")
    for hl in ti.HighLevelStream.find():
        for stack in hl.Stack.find():
            if stack.StackTypeId in ("udp", "dhcpv6ClientServer"):
                print(f"\n  Stack: {stack.StackTypeId}")
                for f in stack.Field.find():
                    v = f.SingleValue or ""
                    if f.ActiveFieldChoice and v:
                        print(f"    [ACT] {f.DisplayName}: {v}")
                    elif str(f.OptionalEnabled) == "True" and v:
                        print(f"    [OPT] {f.DisplayName}: {v}")

    return ti


def main():
    print(f"连接 Ixia {IXIA_IP}...")
    s = SessionAssistant(
        IpAddress=IXIA_IP, UserName=IXIA_USER,
        Password=IXIA_PASS, LogLevel="warning",
        ClearConfig=True,
    )
    ix = s.Ixnetwork

    print("\n构建 DHCPv6 Advertise v14（IA_NA + 嵌入 IA Address hex）...")
    try:
        ti = build(ix)
        print("\nGenerate 成功!")
    except Exception as e:
        print(f"\n构建失败: {e}")
        import traceback
        traceback.print_exc()

    print(f"\nSession ID: {s.Session.Id}")
    input("\n按回车清理退出...")
    s.Session.remove()


if __name__ == "__main__":
    main()
