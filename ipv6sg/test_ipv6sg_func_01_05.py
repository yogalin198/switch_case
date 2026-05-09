#!/usr/bin/env python3
# -*- encoding: utf-8 -*-"
"""
@File    :   test_ipv6sg_func_01_05.py
@Time    :   2026/04/13 20:00
@Author  :   Josh.Yu
@Email   :   Josh.Yu@feisu.com
@TCL_Source :   pica8Ipv6sgFunc_01_05.tcl
@description   :   IPv6 Source Guard: 1.2.4 Same vlan with different ipv6 address
"""

from tests import *
import re
import random


@allure.epic("IPv6 Source Guard")
@allure.feature("Function Test")
@allure.severity(severity_level="critical")
@allure.story("1.2 DHCPv6 Snooping + IPv6SG")
@allure.title("1.2.4 Same vlan with different ipv6 address")
@allure.description(
    "Enable DHCPv6 snooping and IPv6 source guard on the same VLAN, "
    "verify multiple IPv6 addresses learned via DHCPv6 snooping are "
    "reflected in IPv6SG binding table. Test disable/rollback scenarios."
)
@pytest.mark.function
@pytest.mark.topo("L_1_2")
def test_ipv6sg_func_01_05(
    use_device: Dut | list[Dut],
    use_device_port: str | list[str],
    use_ixia: PicosIxNetwork | list[PicosIxNetwork],
    use_ixia_port: Vport | list[Vport],
):
    with allure.step("Step 0: Init (including variable init, ixia init)"):
        logger.info("Step 0: Init (including variable init, ixia init)")
        # 初始化设备
        Dut1 = use_device
        # 初始化设备端口
        Dut1P1, Dut1P2 = use_device_port
        # 初始化 Ixia
        Ix1 = use_ixia
        Ix1P1, Ix1P2 = use_ixia_port

        # 检查是否支持 ipv6-source-guard
        ret = Dut1.exec("set ipv6-source-guard \t")
        if "Not a XORP configure mode command" in ret:
            pytest.skip("This switch doesn't support ipv6-source-guard")

        # 生成 11 个随机 VLAN ID（范围 2~4079，互不重复）
        vlan_list = random.sample(range(2, 4080), 11)
        vlan_list.sort()

        # 获取 L3 接口名称（vlan-interface 类型）
        l3_intf_type = getattr(
            Dut1, "l3InterfaceType", "vlan-interface"
        )
        if "vlan-interface" in l3_intf_type:
            l3_names = [f"vlan{v}" for v in vlan_list]
        elif "routed-interface" in l3_intf_type:
            l3_names = [f"rif-{v}" for v in vlan_list]
        else:
            l3_names = [f"vlan{v}" for v in vlan_list]

        # 配置 VLAN
        vlan_cmds = "\n".join(
            [f"set vlans vlan-id {v}" for v in vlan_list]
        )
        Dut1.exec(f"""{vlan_cmds}
commit""")

        # 配置 Dut1P1: native-vlan = vlan_list[0], trunk members = vlan_list[1:10]
        trunk_members_p1 = ",".join(str(v) for v in vlan_list[1:10])
        Dut1.exec(f"""set interface gigabit-ethernet {Dut1P1} family ethernet-switching native-vlan-id {vlan_list[0]}
set interface gigabit-ethernet {Dut1P1} family ethernet-switching port-mode trunk
set interface gigabit-ethernet {Dut1P1} family ethernet-switching vlan members {trunk_members_p1}
commit""")

        # 配置 Dut1P2: native-vlan = vlan_list[0], trunk members = vlan_list[1:11]
        trunk_members_p2 = ",".join(str(v) for v in vlan_list[1:11])
        Dut1.exec(f"""set interface gigabit-ethernet {Dut1P2} family ethernet-switching native-vlan-id {vlan_list[0]}
set interface gigabit-ethernet {Dut1P2} family ethernet-switching port-mode trunk
set interface gigabit-ethernet {Dut1P2} family ethernet-switching vlan members {trunk_members_p2}
commit""")

        # 配置 DHCPv6 snooping
        Dut1.exec(f"""set protocols dhcp6 snooping vlan {vlan_list[2]} disable false
set protocols dhcp6 snooping trust-port {Dut1P2}
commit""")

        # ---- 构建 DHCPv6 流量 ----
        # TCL 原始逻辑（来自 wixBuildDHCPV6Packet_）：
        # - solicit/request: 框架封装的 DHCPv6 + raw hex pattern
        # - advertise/reply: raw hex pattern 包含 1 个 IA Address，
        #   用 UDF 在 IA Address 的 IPv6 地址最后 2 字节递增，repeat=11
        #   即发 1000 帧，UDF 循环 11 个地址（F72E→F738）
        #
        # Python 对齐方式：
        # - solicit/request: 框架 build_packets + dhcpv6 key
        # - advertise/reply: native API 构建 1 个 IA Address，
        #   在 iaAddress.ipv6Address 上用 ValueType=increment 递增

        # DHCPv6 snooping 绑定的 11 个 IPv6 地址
        client_ipv6_addrs = [
            "2003:1::c822:950d:b66f:f72e",
            "2003:1::c822:950d:b66f:f72f",
            "2003:1::c822:950d:b66f:f730",
            "2003:1::c822:950d:b66f:f731",
            "2003:1::c822:950d:b66f:f732",
            "2003:1::c822:950d:b66f:f733",
            "2003:1::c822:950d:b66f:f734",
            "2003:1::c822:950d:b66f:f735",
            "2003:1::c822:950d:b66f:f736",
            "2003:1::c822:950d:b66f:f737",
            "2003:1::c822:950d:b66f:f738",
        ]

        # --- DHCPv6 报文构建：全部使用 native API + AddLevel ---
        _base = "dhcpv6ClientServer.header"
        _opt = f"{_base}.nextOption.option"
        _ia = f"{_opt}.iaAddress"

        def _build_dhcpv6_client_msg(ix, name, msg_type_val, tx_port, rx_port,
                                     dst_mac, src_mac, vlan_id,
                                     src_ipv6, dst_ipv6):
            """构建 DHCPv6 客户端报文（Solicit/Request）
            包含 Client ID + IA_NA option（通过 AddLevel 方式）
            """
            ti = ix.ixnetwork.Traffic.TrafficItem.add(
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
                SingleValue=dst_mac)
            eth.Field.find(DisplayName="Source MAC Address").update(
                SingleValue=src_mac)
            # VLAN
            vlan_t = ix.ixnetwork.Traffic.ProtocolTemplate.find(
                StackTypeId="^vlan$")
            eth.AppendProtocol(vlan_t)
            c.Stack.find(StackTypeId="^vlan$").Field.find(
                DisplayName="VLAN-ID").update(SingleValue=str(vlan_id))
            # IPv6
            ipv6_t = ix.ixnetwork.Traffic.ProtocolTemplate.find(
                StackTypeId="^ipv6$")
            c.Stack.find(StackTypeId="^vlan$").AppendProtocol(ipv6_t)
            ipv6 = c.Stack.find(StackTypeId="^ipv6$")
            ipv6.Field.find(DisplayName="Source Address").update(
                SingleValue=src_ipv6)
            ipv6.Field.find(DisplayName="Destination Address").update(
                SingleValue=dst_ipv6)
            # UDP (client: src=546, dst=547)
            udp_t = ix.ixnetwork.Traffic.ProtocolTemplate.find(
                StackTypeId="^udp$")
            ipv6.AppendProtocol(udp_t)
            udp = c.Stack.find(StackTypeId="^udp$")
            udp.Field.find(DisplayName="UDP-Source-Port").update(
                Auto=False, SingleValue="546")
            udp.Field.find(DisplayName="UDP-Dest-Port").update(
                Auto=False, SingleValue="547")
            # DHCPv6
            dhcp_t = ix.ixnetwork.Traffic.ProtocolTemplate.find(
                StackTypeId="^dhcpv6ClientServer$")
            udp.AppendProtocol(dhcp_t)
            dhcp = c.Stack.find(StackTypeId="^dhcpv6ClientServer$")
            dhcp.Field.find(
                FieldTypeId=f"{_base}.messageType"
            ).update(SingleValue=msg_type_val)
            # Level 0: 激活 Client Identifier
            client_code = dhcp.Field.find(
                FieldTypeId=f"{_opt}.clientId.code")
            client_code.update(
                OptionalEnabled="True", ActiveFieldChoice="True")
            # AddLevel + Level 1: 激活 Identity Association (IA_NA)
            client_code.AddLevel()
            dhcp = c.Stack.find(StackTypeId="^dhcpv6ClientServer$")
            dhcp.Field.find(
                FieldTypeId=f"{_opt}.idAssociation.code"
            )[-1].update(OptionalEnabled="True", ActiveFieldChoice="True")
            ti.Generate()
            ti.Tracking.find().TrackBy = ["trackingenabled0"]
            ti.Enabled = False
            return ti

        def _build_dhcpv6_server_msg(ix, name, msg_type_val, tx_port, rx_port,
                                     dst_mac, src_mac, vlan_id,
                                     src_ipv6, dst_ipv6,
                                     client_ip_start, client_count):
            """构建 DHCPv6 服务器报文（Advertise/Reply）
            使用 AddLevel 方式创建完整 option 结构:
              Level 0: Server Identifier
              Level 1: Client Identifier
              Level 2: Identity Association (IA_NA)
              Level 3: IA Address (IPv6 地址递增)
            """
            ti = ix.ixnetwork.Traffic.TrafficItem.add(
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
                SingleValue=dst_mac)
            eth.Field.find(DisplayName="Source MAC Address").update(
                SingleValue=src_mac)
            # VLAN
            vlan_t = ix.ixnetwork.Traffic.ProtocolTemplate.find(
                StackTypeId="^vlan$")
            eth.AppendProtocol(vlan_t)
            vlan_s = c.Stack.find(StackTypeId="^vlan$")
            vlan_s.Field.find(DisplayName="VLAN-ID").update(
                SingleValue=str(vlan_id))
            # IPv6
            ipv6_t = ix.ixnetwork.Traffic.ProtocolTemplate.find(
                StackTypeId="^ipv6$")
            vlan_s.AppendProtocol(ipv6_t)
            ipv6 = c.Stack.find(StackTypeId="^ipv6$")
            ipv6.Field.find(DisplayName="Source Address").update(
                SingleValue=src_ipv6)
            ipv6.Field.find(DisplayName="Destination Address").update(
                SingleValue=dst_ipv6)
            # UDP (server: src=547, dst=546)
            udp_t = ix.ixnetwork.Traffic.ProtocolTemplate.find(
                StackTypeId="^udp$")
            ipv6.AppendProtocol(udp_t)
            # DHCPv6
            dhcp_t = ix.ixnetwork.Traffic.ProtocolTemplate.find(
                StackTypeId="^dhcpv6ClientServer$")
            c.Stack.find(StackTypeId="^udp$").AppendProtocol(dhcp_t)
            dhcp = c.Stack.find(StackTypeId="^dhcpv6ClientServer$")
            if not dhcp:
                c = ti.ConfigElement.find()
                dhcp = c.Stack.find(StackTypeId="^dhcpv6ClientServer$")
            dhcp.Field.find(
                FieldTypeId=f"{_base}.messageType"
            ).update(SingleValue=msg_type_val)
            # DHCPv6 追加后重新设置 UDP 端口（Auto=False）
            udp = c.Stack.find(StackTypeId="^udp$")
            udp.Field.find(DisplayName="UDP-Source-Port").update(
                Auto=False, SingleValue="547")
            udp.Field.find(DisplayName="UDP-Dest-Port").update(
                Auto=False, SingleValue="546")
            # Level 0: 激活 Server Identifier
            srv_code = dhcp.Field.find(
                FieldTypeId=f"{_opt}.serverId.code")
            srv_code.update(
                OptionalEnabled="True", ActiveFieldChoice="True")
            # AddLevel + Level 1: 激活 Client Identifier
            srv_code.AddLevel()
            dhcp = c.Stack.find(StackTypeId="^dhcpv6ClientServer$")
            dhcp.Field.find(
                FieldTypeId=f"{_opt}.clientId.code"
            )[-1].update(OptionalEnabled="True", ActiveFieldChoice="True")
            # AddLevel + Level 2: 激活 Identity Association
            dhcp.Field.find(
                FieldTypeId=f"{_opt}.clientId.code"
            )[-1].AddLevel()
            dhcp = c.Stack.find(StackTypeId="^dhcpv6ClientServer$")
            dhcp.Field.find(
                FieldTypeId=f"{_opt}.idAssociation.code"
            )[-1].update(OptionalEnabled="True", ActiveFieldChoice="True")
            # 设置 IA_NA 字段（Generate 前设置，Generate 后会被覆盖再修正）
            dhcp.Field.find(
                FieldTypeId=f"{_opt}.idAssociation.t1"
            )[-1].update(SingleValue="15")
            dhcp.Field.find(
                FieldTypeId=f"{_opt}.idAssociation.t2"
            )[-1].update(SingleValue="24")
            # AddLevel + Level 3: 激活 IA Address
            dhcp.Field.find(
                FieldTypeId=f"{_opt}.idAssociation.code"
            )[-1].AddLevel()
            dhcp = c.Stack.find(StackTypeId="^dhcpv6ClientServer$")
            dhcp.Field.find(
                FieldTypeId=f"{_opt}.iaAddress.code"
            )[-1].update(
                OptionalEnabled="True", ActiveFieldChoice="True",
                SingleValue="5")
            # 设置 IA Address 字段
            dhcp = c.Stack.find(StackTypeId="^dhcpv6ClientServer$")
            dhcp.Field.find(
                FieldTypeId=f"{_ia}.ipv6Address"
            )[-1].update(
                OptionalEnabled="True",
                ValueType="increment",
                StartValue=client_ip_start,
                StepValue="::1",
                CountValue=str(client_count),
            )
            dhcp.Field.find(
                FieldTypeId=f"{_ia}.preferredLifetime"
            )[-1].update(OptionalEnabled="True", SingleValue="30")
            dhcp.Field.find(
                FieldTypeId=f"{_ia}.validLifetime"
            )[-1].update(OptionalEnabled="True", SingleValue="60")
            # Generate
            ti.Generate()
            # Generate 后修正被覆盖的字段（不再 Generate）
            dhcp = c.Stack.find(StackTypeId="^dhcpv6ClientServer$")
            dhcp.Field.find(
                FieldTypeId=f"{_opt}.idAssociation.length"
            )[-1].update(Auto=False, SingleValue="40")
            dhcp.Field.find(
                FieldTypeId=f"{_opt}.serverId.length"
            ).update(Auto=False, SingleValue="10")
            dhcp.Field.find(
                FieldTypeId=f"{_opt}.clientId.length"
            )[-1].update(Auto=False, SingleValue="14")
            dhcp.Field.find(
                FieldTypeId=f"{_opt}.idAssociation.t1"
            )[-1].update(Auto=False, SingleValue="15")
            dhcp.Field.find(
                FieldTypeId=f"{_opt}.idAssociation.t2"
            )[-1].update(Auto=False, SingleValue="24")
            ti.Tracking.find().TrackBy = ["trackingenabled0"]
            ti.Enabled = False
            return ti

        # Stream1: DHCPv6 Solicit (Ix1P1 → Ix1P2)
        stream1 = _build_dhcpv6_client_msg(
            ix=Ix1, name="dhcp6_solicit", msg_type_val="1",
            tx_port=Ix1P1, rx_port=Ix1P2,
            dst_mac="33:33:00:01:00:02", src_mac="00:00:8c:46:b0:79",
            vlan_id=vlan_list[2],
            src_ipv6="fe80::200:8cff:fe46:b079",
            dst_ipv6="ff02::1:2",
        )

        # Stream3: DHCPv6 Request (Ix1P1 → Ix1P2)
        stream3 = _build_dhcpv6_client_msg(
            ix=Ix1, name="dhcp6_request", msg_type_val="3",
            tx_port=Ix1P1, rx_port=Ix1P2,
            dst_mac="33:33:00:01:00:02", src_mac="00:00:8c:46:b0:79",
            vlan_id=vlan_list[2],
            src_ipv6="fe80::200:8cff:fe46:b079",
            dst_ipv6="ff02::1:2",
        )

        # Stream2: DHCPv6 Advertise (Ix1P2 → Ix1P1)
        stream2 = _build_dhcpv6_server_msg(
            ix=Ix1, name="dhcp6_advertise", msg_type_val="2",
            tx_port=Ix1P2, rx_port=Ix1P1,
            dst_mac="00:00:8c:46:b0:79", src_mac="18:5a:58:3c:48:a1",
            vlan_id=vlan_list[2],
            src_ipv6="fe80::1a5a:5810:13c:48a1",
            dst_ipv6="fe80::200:8cff:fe46:b079",
            client_ip_start="2003:1::c822:950d:b66f:f72e",
            client_count=11,
        )

        # Stream4: DHCPv6 Reply (Ix1P2 → Ix1P1)
        stream4 = _build_dhcpv6_server_msg(
            ix=Ix1, name="dhcp6_reply", msg_type_val="7",
            tx_port=Ix1P2, rx_port=Ix1P1,
            dst_mac="00:00:8c:46:b0:79", src_mac="18:5a:58:3c:48:a1",
            vlan_id=vlan_list[2],
            src_ipv6="fe80::1a5a:5810:13c:48a1",
            dst_ipv6="fe80::200:8cff:fe46:b079",
            client_ip_start="2003:1::c822:950d:b66f:f72e",
            client_count=11,
        )

        # 发送 DHCPv6 四步交互流量
        Ix1.enable_traffic(traffic_items=[stream1, stream2, stream3, stream4])
        Ix1.start_enabled_traffic()
        psleep(5, "等待 DHCPv6 流量发送完成")
        Ix1.stop_enabled_traffic()

    # 引用 Step 0 中定义的地址列表
    ipv6_addrs = client_ipv6_addrs

    with allure.step("Step 1: Check dhcp6 snooping table"):
        logger.info("Step 1: Check dhcp6 snooping table")
        Dut1.connect()
        for addr in ipv6_addrs:
            Dut1.check_text_loop(
                command="run show dhcp6 snooping binding | no-more",
                checktext=rf"00:00:8c:46:b0:79\s+{re.escape(addr)}\s+{Dut1P1}\s+{vlan_list[2]}\s+",
                max_loop=5,
            )

    with allure.step("Step 2: Config ipv6sg on vlan3"):
        logger.info("Step 2: Config ipv6sg on vlan3")
        Dut1.exec(f"""set ipv6-source-guard interface {Dut1P1} vlan {vlan_list[2]} enable true
commit""")
        for addr in ipv6_addrs:
            Dut1.check_text_loop(
                command="run show ipv6-source-guard binding | no-more",
                checktext=rf"00:00:8c:46:b0:79\s+{re.escape(addr)}\s+{Dut1P1}\s+{vlan_list[2]}\s+dhcp6.+snooping\s+ip\s+effective",
                max_loop=5,
            )

    with allure.step("Step 3: Disable dhcp6 snooping on vlan 3"):
        logger.info("Step 3: Disable dhcp6 snooping on vlan 3")
        Dut1.connect()
        Dut1.exec(f"""set protocols dhcp6 snooping vlan {vlan_list[2]} disable true
commit""")

    with allure.step("Step 4: Check snooping table and ipv6sg table"):
        logger.info("Step 4: Check snooping table and ipv6sg table")
        Dut1.check_text_loop(
            command="run show dhcp6 snooping binding | no-more",
            checktext=r"No binding host available yet.",
            max_loop=5,
        )
        Dut1.check_text_loop(
            command="run show ipv6-source-guard binding | no-more",
            checktext=r"No binding host available yet.",
            max_loop=5,
        )

    with allure.step("Step 5: Rollback1 and then Check dhcp6 snooping table and ipv6sg table"):
        logger.info("Step 5: Rollback1 and then Check dhcp6 snooping table and ipv6sg table")
        Dut1.connect()
        Dut1.exec("""rollback 1
commit""")

        # 重新发送 DHCPv6 流量
        Ix1.enable_traffic(traffic_items=[stream1, stream2, stream3, stream4])
        Ix1.start_enabled_traffic()
        psleep(5, "等待 DHCPv6 流量发送完成")
        Ix1.stop_enabled_traffic()

        Dut1.connect()
        # 检查 dhcp6 snooping binding
        for addr in ipv6_addrs:
            Dut1.check_text_loop(
                command="run show dhcp6 snooping binding | no-more",
                checktext=rf"00:00:8c:46:b0:79\s+{re.escape(addr)}\s+{Dut1P1}\s+{vlan_list[2]}\s+",
                max_loop=5,
            )
        # 检查 ipv6-source-guard binding
        for addr in ipv6_addrs:
            Dut1.check_text_loop(
                command="run show ipv6-source-guard binding | no-more",
                checktext=rf"00:00:8c:46:b0:79\s+{re.escape(addr)}\s+{Dut1P1}\s+{vlan_list[2]}\s+dhcp6.+snooping\s+ip\s+effective",
                max_loop=5,
            )

    with allure.step("Step 7: Disable ipv6sg on vlan3"):
        logger.info("Step 7: Disable ipv6sg on vlan3")
        Dut1.connect()
        Dut1.exec(f"""set ipv6-source-guard interface {Dut1P1} vlan {vlan_list[2]} enable false
commit""")
        Dut1.check_text_loop(
            command="run show ipv6-source-guard binding | no-more",
            checktext=r"No binding host available yet.",
            max_loop=5,
        )

    with allure.step("Step 8: Clean all the configuration"):
        logger.info("Step 8: Clean all the configuration")
        Dut1.connect()
        Dut1.exec("""delete ip routing
delete protocols dhcp6
delete ipv6-source-guard
commit""", timeout=500)

        # 删除端口配置
        Dut1.exec(f"""delete interface gigabit-ethernet {Dut1P2} family
delete interface gigabit-ethernet {Dut1P1} family
commit""", timeout=500)

        # 删除 VLAN 配置
        vlan_del_cmds = "\n".join(
            [f"delete vlans vlan-id {v}" for v in vlan_list]
        )
        Dut1.exec(f"""{vlan_del_cmds}
commit""", timeout=500)
