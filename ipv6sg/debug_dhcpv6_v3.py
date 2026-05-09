#!/usr/bin/env python3
"""
DHCPv6 探测脚本 v3 — AddLevel 4 个平级 option + Generate 后改 Length + 再 Generate
验证 IA Address 是否在 Hex View 中出现
"""
from ixnetwork_restpy import SessionAssistant

IXIA_IP = "10.28.164.200"
IXIA_USER = "JoshYu"
IXIA_PASS = "Yuxuan3507!@#$"

_hdr = "dhcpv6ClientServer.header"
_opt = f"{_hdr}.nextOption.option"
_ia = f"{_opt}.iaAddress"


def build_reply(ix):
    vp1 = ix.Vport.add(Name="client")
    vp2 = ix.Vport.add(Name="server")

    ti = ix.Traffic.TrafficItem.add(
        Name="dhcp6_reply", TrafficType="raw", TrafficItemType="l2L3")
    ti.EndpointSet.add(
        Sources=vp2.Protocols.find(), Destinations=vp1.Protocols.find())
    c = ti.ConfigElement.find()
    c.FrameSize.FixedSize = 188
    c.TransmissionControl.Type = "fixedFrameCount"
    c.TransmissionControl.FrameCount = 1000
    c.FrameRate.Type = "framesPerSecond"
    c.FrameRate.Rate = 1000

    # Ethernet
    eth = c.Stack.find(StackTypeId="^ethernet$")
    eth.Field.find(DisplayName="Destination MAC Address").update(
        SingleValue="00:00:8c:46:b0:79")
    eth.Field.find(DisplayName="Source MAC Address").update(
        SingleValue="18:5a:58:3c:48:a1")

    # VLAN
    vlan_t = ix.Traffic.ProtocolTemplate.find(StackTypeId="^vlan$")
    eth.AppendProtocol(vlan_t)
    c.Stack.find(StackTypeId="^vlan$").Field.find(
        DisplayName="VLAN-ID").update(SingleValue="100")

    # IPv6
    ipv6_t = ix.Traffic.ProtocolTemplate.find(StackTypeId="^ipv6$")
    c.Stack.find(StackTypeId="^vlan$").AppendProtocol(ipv6_t)
    ipv6 = c.Stack.find(StackTypeId="^ipv6$")
    ipv6.Field.find(DisplayName="Source Address").update(
        SingleValue="fe80::1a5a:5810:13c:48a1")
    ipv6.Field.find(DisplayName="Destination Address").update(
        SingleValue="fe80::200:8cff:fe46:b079")
    ipv6.Field.find(DisplayName="Hop Limit").update(SingleValue="255")

    # UDP
    udp_t = ix.Traffic.ProtocolTemplate.find(StackTypeId="^udp$")
    ipv6.AppendProtocol(udp_t)

    # DHCPv6
    dhcp_t = ix.Traffic.ProtocolTemplate.find(
        StackTypeId="^dhcpv6ClientServer$")
    c.Stack.find(StackTypeId="^udp$").AppendProtocol(dhcp_t)
    dhcp = c.Stack.find(StackTypeId="^dhcpv6ClientServer$")

    # messageType + transactionId
    dhcp.Field.find(FieldTypeId=f"{_hdr}.messageType").update(SingleValue="7")
    dhcp.Field.find(FieldTypeId=f"{_hdr}.transactionId").update(
        SingleValue="334873")

    # UDP ports
    udp = c.Stack.find(StackTypeId="^udp$")
    udp.Field.find(DisplayName="UDP-Source-Port").update(
        Auto=False, SingleValue="547")
    udp.Field.find(DisplayName="UDP-Dest-Port").update(
        Auto=False, SingleValue="546")

    # Level 0: Server Identifier
    print("  Level 0: Server Identifier")
    srv = dhcp.Field.find(FieldTypeId=f"{_opt}.serverId.code")
    srv.update(OptionalEnabled="True", ActiveFieldChoice="True")
    dhcp.Field.find(FieldTypeId=f"{_opt}.serverId.length").update(
        SingleValue="10")
    dhcp.Field.find(
        FieldTypeId=f"{_opt}.serverId.data.duid.duidLLT.code").update(
        SingleValue="3")
    dhcp.Field.find(
        FieldTypeId=f"{_opt}.serverId.data.duid.duidLLT.hwType").update(
        SingleValue="1")
    dhcp.Field.find(
        FieldTypeId=f"{_opt}.serverId.data.duid.duidLLT.linkLayerAddress.length").update(
        SingleValue="6")
    dhcp.Field.find(
        FieldTypeId=f"{_opt}.serverId.data.duid.duidLLT.linkLayerAddress.data").update(
        SingleValue="0022be96f580")

    # Level 1: Client Identifier
    print("  Level 1: Client Identifier")
    srv.AddLevel()
    dhcp = c.Stack.find(StackTypeId="^dhcpv6ClientServer$")
    dhcp.Field.find(FieldTypeId=f"{_opt}.clientId.code")[-1].update(
        OptionalEnabled="True", ActiveFieldChoice="True")
    dhcp.Field.find(FieldTypeId=f"{_opt}.clientId.length")[-1].update(
        SingleValue="14")
    dhcp.Field.find(
        FieldTypeId=f"{_opt}.clientId.data.duid.duidLLT.code")[-1].update(
        SingleValue="1")
    dhcp.Field.find(
        FieldTypeId=f"{_opt}.clientId.data.duid.duidLLT.hwType")[-1].update(
        SingleValue="1")
    dhcp.Field.find(
        FieldTypeId=f"{_opt}.clientId.data.duid.duidLLT.time")[-1].update(
        SingleValue="527769030")
    dhcp.Field.find(
        FieldTypeId=f"{_opt}.clientId.data.duid.duidLLT.linkLayerAddress.length")[-1].update(
        SingleValue="6")
    dhcp.Field.find(
        FieldTypeId=f"{_opt}.clientId.data.duid.duidLLT.linkLayerAddress.data")[-1].update(
        SingleValue="0000907021d4")

    # Level 2: Identity Association (IA_NA)
    print("  Level 2: Identity Association")
    dhcp.Field.find(FieldTypeId=f"{_opt}.clientId.code")[-1].AddLevel()
    dhcp = c.Stack.find(StackTypeId="^dhcpv6ClientServer$")
    dhcp.Field.find(FieldTypeId=f"{_opt}.idAssociation.code")[-1].update(
        OptionalEnabled="True", ActiveFieldChoice="True")
    dhcp.Field.find(FieldTypeId=f"{_opt}.idAssociation.t1")[-1].update(
        SingleValue="15")
    dhcp.Field.find(FieldTypeId=f"{_opt}.idAssociation.t2")[-1].update(
        SingleValue="24")

    # Level 3: IA Address (平级)
    print("  Level 3: IA Address")
    dhcp.Field.find(FieldTypeId=f"{_opt}.idAssociation.code")[-1].AddLevel()
    dhcp = c.Stack.find(StackTypeId="^dhcpv6ClientServer$")
    dhcp.Field.find(FieldTypeId=f"{_ia}.code")[-1].update(
        OptionalEnabled="True", ActiveFieldChoice="True", SingleValue="5")
    dhcp.Field.find(FieldTypeId=f"{_ia}.ipv6Address")[-1].update(
        OptionalEnabled="True", SingleValue="2003:1::c822:950d:b66f:f72e")
    dhcp.Field.find(FieldTypeId=f"{_ia}.preferredLifetime")[-1].update(
        OptionalEnabled="True", SingleValue="30")
    dhcp.Field.find(FieldTypeId=f"{_ia}.validLifetime")[-1].update(
        OptionalEnabled="True", SingleValue="60")

    # 第一次 Generate
    print("  第一次 Generate...")
    ti.Generate()

    # Generate 后修改 IA_NA Length = 40
    print("  修改 IA_NA Length = 40...")
    dhcp = c.Stack.find(StackTypeId="^dhcpv6ClientServer$")
    dhcp.Field.find(FieldTypeId=f"{_opt}.idAssociation.length")[-1].update(
        Auto=False, SingleValue="40")

    # 第二次 Generate（让你在 GUI 上看 Hex View）
    print("  第二次 Generate...")
    ti.Generate()

    # 第二次 Generate 后再改一次 Length（因为 Generate 会覆盖）
    print("  再次修改 IA_NA Length = 40...")
    dhcp = c.Stack.find(StackTypeId="^dhcpv6ClientServer$")
    dhcp.Field.find(FieldTypeId=f"{_opt}.idAssociation.length")[-1].update(
        Auto=False, SingleValue="40")

    ti.Enabled = True
    return ti


def main():
    print(f"连接 Ixia {IXIA_IP}...")
    s = SessionAssistant(
        IpAddress=IXIA_IP, UserName=IXIA_USER,
        Password=IXIA_PASS, LogLevel="warning", ClearConfig=True)
    ix = s.Ixnetwork

    print("\n构建 Reply...")
    ti = build_reply(ix)
    print(f"\n完成! Session ID: {s.Session.Id}")
    print("去 GUI 上看 Hex View，确认 IA Address 是否在 IA_NA 后面")
    print("重点看 IA_NA Length 是 40(0x28) 还是 12(0x0C)")
    input("\n按回车清理退出...")
    s.Session.remove()


if __name__ == "__main__":
    main()
