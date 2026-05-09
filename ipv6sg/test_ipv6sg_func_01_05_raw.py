#!/usr/bin/env python3
# -*- encoding: utf-8 -*-
"""
@File    :   test_ipv6sg_func_01_05_raw.py
@Time    :   2026/04/29 18:00
@Author  :   Josh.Yu
@Email   :   Josh.Yu@feisu.com
@TCL_Source :   pica8Ipv6sgFunc_01_05.tcl
@description   :   IPv6 Source Guard: 1.2.4 Same vlan with different ipv6 address
                   使用 Raw Payload 方案构建 DHCPv6 报文
"""

from tests import *
import re
import random
import struct
import socket as _socket


@allure.epic("IPv6 Source Guard")
@allure.feature("Function Test")
@allure.severity(severity_level="critical")
@allure.story("1.2 DHCPv6 Snooping + IPv6SG")
@allure.title("1.2.4 Same vlan with different ipv6 address (raw payload)")
@allure.description(
    "Enable DHCPv6 snooping and IPv6 source guard on the same VLAN, "
    "verify multiple IPv6 addresses learned via DHCPv6 snooping are "
    "reflected in IPv6SG binding table. Uses raw payload for DHCPv6."
)
@pytest.mark.function
@pytest.mark.topo("L_1_2")
def test_ipv6sg_func_01_05_raw(
    use_device: Dut | list[Dut],
    use_device_port: str | list[str],
    use_ixia: PicosIxNetwork | list[PicosIxNetwork],
    use_ixia_port: Vport | list[Vport],
):
    with allure.step("Step 0: Init (including variable init, ixia init)"):
        logger.info("Step 0: Init (including variable init, ixia init)")
        Dut1 = use_device
        Dut1P1, Dut1P2 = use_device_port
        Ix1 = use_ixia
        Ix1P1, Ix1P2 = use_ixia_port

        ret = Dut1.exec("set ipv6-source-guard \t")
        if "Not a XORP configure mode command" in ret:
            pytest.skip("This switch doesn't support ipv6-source-guard")

        vlan_list = random.sample(range(2, 4080), 11)
        vlan_list.sort()

        # 配置 VLAN
        vlan_cmds = "\n".join([f"set vlans vlan-id {v}" for v in vlan_list])
        Dut1.exec(f"""{vlan_cmds}
commit""")

        # 配置端口
        trunk_members_p1 = ",".join(str(v) for v in vlan_list[1:10])
        Dut1.exec(f"""set interface gigabit-ethernet {Dut1P1} family ethernet-switching native-vlan-id {vlan_list[0]}
set interface gigabit-ethernet {Dut1P1} family ethernet-switching port-mode trunk
set interface gigabit-ethernet {Dut1P1} family ethernet-switching vlan members {trunk_members_p1}
commit""")

        trunk_members_p2 = ",".join(str(v) for v in vlan_list[1:11])
        Dut1.exec(f"""set interface gigabit-ethernet {Dut1P2} family ethernet-switching native-vlan-id {vlan_list[0]}
set interface gigabit-ethernet {Dut1P2} family ethernet-switching port-mode trunk
set interface gigabit-ethernet {Dut1P2} family ethernet-switching vlan members {trunk_members_p2}
commit""")

        # 配置 DHCPv6 snooping
        Dut1.exec(f"""set protocols dhcp6 snooping vlan {vlan_list[2]} disable false
set protocols dhcp6 snooping trust-port {Dut1P2}
commit""")

        # ===== DHCPv6 Raw Payload 构建 =====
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

        def _build_dhcpv6_hex(msg_type, include_ia_address=False, ipv6_addr="2003:1::c822:950d:b66f:f72e"):
            """构建 DHCPv6 payload raw hex"""
            data = b""
            data += struct.pack("!B", msg_type) + bytes.fromhex("334873")
            if msg_type in (2, 7, 3):
                data += struct.pack("!HH", 2, 10)
                data += struct.pack("!HH", 3, 1)
                data += bytes.fromhex("0022be96f580")
            data += struct.pack("!HH", 1, 14)
            data += struct.pack("!HH", 1, 1)
            data += struct.pack("!I", 0x1F648DC6)
            data += bytes.fromhex("0000907021d4")
            if include_ia_address:
                ia_na_data = struct.pack("!III", 0, 15, 24)
                ia_addr = struct.pack("!HH", 5, 24)
                ia_addr += _socket.inet_pton(_socket.AF_INET6, ipv6_addr)
                ia_addr += struct.pack("!II", 30, 60)
                ia_na_data += ia_addr
                data += struct.pack("!HH", 3, len(ia_na_data))
                data += ia_na_data
            else:
                data += struct.pack("!HH", 3, 12)
                data += struct.pack("!III", 0, 0, 0)
            return data.hex()

        def _build_raw_stream(ix, name, tx_port, rx_port,
                              dst_mac, src_mac, vlan_id,
                              src_ipv6, dst_ipv6,
                              udp_src, udp_dst,
                              dhcpv6_hex, frame_size=188,
                              udf_offset=None, udf_init=None,
                              udf_width=16, udf_count=1):
            """构建流：Ethernet + VLAN + IPv6 + UDP + Custom(raw hex)
            udf_offset: UDF 字节偏移（从帧开始算），None 表示不启用 UDF
            udf_init: UDF 初始值（hex 字符串）
            udf_width: UDF 位宽（默认 16）
            udf_count: UDF 循环次数
            """
            ti = ix.ixnetwork.Traffic.TrafficItem.add(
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
            eth = c.Stack.find(StackTypeId="^ethernet$")
            eth.Field.find(DisplayName="Destination MAC Address").update(
                SingleValue=dst_mac)
            eth.Field.find(DisplayName="Source MAC Address").update(
                SingleValue=src_mac)
            vlan_t = ix.ixnetwork.Traffic.ProtocolTemplate.find(
                StackTypeId="^vlan$")
            eth.AppendProtocol(vlan_t)
            c.Stack.find(StackTypeId="^vlan$").Field.find(
                DisplayName="VLAN-ID").update(SingleValue=str(vlan_id))
            ipv6_t = ix.ixnetwork.Traffic.ProtocolTemplate.find(
                StackTypeId="^ipv6$")
            c.Stack.find(StackTypeId="^vlan$").AppendProtocol(ipv6_t)
            ipv6 = c.Stack.find(StackTypeId="^ipv6$")
            ipv6.Field.find(DisplayName="Source Address").update(
                SingleValue=src_ipv6)
            ipv6.Field.find(DisplayName="Destination Address").update(
                SingleValue=dst_ipv6)
            ipv6.Field.find(DisplayName="Hop Limit").update(
                SingleValue="255")
            udp_t = ix.ixnetwork.Traffic.ProtocolTemplate.find(
                StackTypeId="^udp$")
            ipv6.AppendProtocol(udp_t)
            udp = c.Stack.find(StackTypeId="^udp$")
            udp.Field.find(DisplayName="UDP-Source-Port").update(
                Auto=False, SingleValue=udp_src)
            udp.Field.find(DisplayName="UDP-Dest-Port").update(
                Auto=False, SingleValue=udp_dst)
            custom_t = ix.ixnetwork.Traffic.ProtocolTemplate.find(
                StackTypeId="^custom$")
            c.Stack.find(StackTypeId="^udp$").AppendProtocol(custom_t)
            custom = c.Stack.find(StackTypeId="^custom$")
            custom_len = len(bytes.fromhex(
                dhcpv6_hex[0] if isinstance(dhcpv6_hex, list) else dhcpv6_hex))
            custom.Field.find(DisplayName="Length").update(
                Auto=False, SingleValue=str(custom_len * 8))
            if isinstance(dhcpv6_hex, list):
                custom.Field.find(DisplayName="Data").update(
                    ValueType="valueList", ValueList=dhcpv6_hex)
            else:
                custom.Field.find(DisplayName="Data").update(
                    SingleValue=dhcpv6_hex)
            ti.Generate()
            # 配置 UDF（Generate 后在 HighLevelStream 上设置）
            if udf_offset is not None and udf_init is not None:
                # UDF 暂不支持，后续优化
                # 当前使用 ValueList 方案替代
                pass
            ti.Tracking.find().TrackBy = ["trackingenabled0"]
            ti.Enabled = False
            return ti

        solicit_hex = _build_dhcpv6_hex(msg_type=1)
        request_hex = _build_dhcpv6_hex(msg_type=3)
        # Advertise/Reply: 11 个不同的 hex（ValueList 方式）
        advertise_hex_list = [
            _build_dhcpv6_hex(msg_type=2, include_ia_address=True, ipv6_addr=addr)
            for addr in client_ipv6_addrs
        ]
        reply_hex_list = [
            _build_dhcpv6_hex(msg_type=7, include_ia_address=True, ipv6_addr=addr)
            for addr in client_ipv6_addrs
        ]

        stream1 = _build_raw_stream(
            Ix1, "dhcp6_solicit", Ix1P1, Ix1P2,
            "33:33:00:01:00:02", "00:00:8c:46:b0:79",
            vlan_list[2], "fe80::200:8cff:fe46:b079", "ff02::1:2",
            "546", "547", solicit_hex, frame_size=128)
        stream2 = _build_raw_stream(
            Ix1, "dhcp6_advertise", Ix1P2, Ix1P1,
            "00:00:8c:46:b0:79", "18:5a:58:3c:48:a1",
            vlan_list[2], "fe80::1a5a:5810:13c:48a1",
            "fe80::200:8cff:fe46:b079",
            "547", "546", advertise_hex_list)
        stream3 = _build_raw_stream(
            Ix1, "dhcp6_request", Ix1P1, Ix1P2,
            "33:33:00:01:00:02", "00:00:8c:46:b0:79",
            vlan_list[2], "fe80::200:8cff:fe46:b079", "ff02::1:2",
            "546", "547", request_hex, frame_size=128)
        stream4 = _build_raw_stream(
            Ix1, "dhcp6_reply", Ix1P2, Ix1P1,
            "00:00:8c:46:b0:79", "18:5a:58:3c:48:a1",
            vlan_list[2], "fe80::1a5a:5810:13c:48a1",
            "fe80::200:8cff:fe46:b079",
            "547", "546", reply_hex_list)

        # 发送 DHCPv6 四步交互流量
        Ix1.enable_traffic(traffic_items=[stream1, stream2, stream3, stream4])
        Ix1.start_enabled_traffic()
        psleep(5, "等待 DHCPv6 流量发送完成")
        Ix1.stop_enabled_traffic()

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

    with allure.step("Step 5: Rollback1 and check"):
        logger.info("Step 5: Rollback1 and check")
        Dut1.connect()
        Dut1.exec("""rollback 1
commit""")
        Ix1.enable_traffic(traffic_items=[stream1, stream2, stream3, stream4])
        Ix1.start_enabled_traffic()
        psleep(5, "等待 DHCPv6 流量发送完成")
        Ix1.stop_enabled_traffic()
        Dut1.connect()
        for addr in ipv6_addrs:
            Dut1.check_text_loop(
                command="run show dhcp6 snooping binding | no-more",
                checktext=rf"00:00:8c:46:b0:79\s+{re.escape(addr)}\s+{Dut1P1}\s+{vlan_list[2]}\s+",
                max_loop=5,
            )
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
        Dut1.exec(f"""delete interface gigabit-ethernet {Dut1P2} family
delete interface gigabit-ethernet {Dut1P1} family
commit""", timeout=500)
        vlan_del_cmds = "\n".join(
            [f"delete vlans vlan-id {v}" for v in vlan_list])
        Dut1.exec(f"""{vlan_del_cmds}
commit""", timeout=500)
