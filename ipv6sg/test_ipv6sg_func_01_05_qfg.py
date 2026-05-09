#!/usr/bin/env python3
# -*- encoding: utf-8 -*-
"""
@File    :   test_ipv6sg_func_01_05_qfg.py
@Time    :   2026/04/30 12:00
@Author  :   Josh.Yu
@Email   :   Josh.Yu@feisu.com
@TCL_Source :   pica8Ipv6sgFunc_01_05.tcl
@description   :   IPv6 Source Guard: 1.2.4 Same vlan with different ipv6 address
                   使用 Quick Flow Group + UDF 方案（和 TCL 完全一致）
"""

from tests import *
import re
import random
import struct
import socket as _socket
import json as _json
import urllib3
urllib3.disable_warnings()


@allure.epic("IPv6 Source Guard")
@allure.feature("Function Test")
@allure.severity(severity_level="critical")
@allure.story("1.2 DHCPv6 Snooping + IPv6SG")
@allure.title("1.2.4 Same vlan with different ipv6 address (QFG+UDF)")
@allure.description(
    "Enable DHCPv6 snooping and IPv6 source guard on the same VLAN, "
    "verify multiple IPv6 addresses learned via DHCPv6 snooping. "
    "Uses Quick Flow Group + UDF for IPv6 address increment."
)
@pytest.mark.function
@pytest.mark.topo("L_1_2")
def test_ipv6sg_func_01_05_qfg(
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

        # ===== DHCPv6 报文构建（Quick Flow Group + UDF）=====
        client_ipv6_addrs = [
            "2003:1::c822:950d:b66f:f72e", "2003:1::c822:950d:b66f:f72f",
            "2003:1::c822:950d:b66f:f730", "2003:1::c822:950d:b66f:f731",
            "2003:1::c822:950d:b66f:f732", "2003:1::c822:950d:b66f:f733",
            "2003:1::c822:950d:b66f:f734", "2003:1::c822:950d:b66f:f735",
            "2003:1::c822:950d:b66f:f736", "2003:1::c822:950d:b66f:f737",
            "2003:1::c822:950d:b66f:f738",
        ]

        def _build_dhcpv6_hex(msg_type, include_ia_address=False):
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
                ia = struct.pack("!III", 0, 15, 24)
                ia += struct.pack("!HH", 5, 24)
                ia += _socket.inet_pton(_socket.AF_INET6, "2003:1::c822:950d:b66f:f72e")
                ia += struct.pack("!II", 30, 60)
                data += struct.pack("!HH", 3, len(ia)) + ia
            else:
                data += struct.pack("!HH", 3, 12)
                data += struct.pack("!III", 0, 0, 0)
            return data.hex()

        # 底层 HTTP（用 restpy 内部 session，带认证）
        _conn = Ix1.ixnetwork._connection
        _http = _conn._session
        _hdrs = dict(_conn._headers)
        _hdrs["content-type"] = "application/json"
        _sid = Ix1.session.Session.Id
        _base = f"https://{Ix1._ixip}:443/api/v1/sessions/{_sid}/ixnetwork"

        def _build_raw_stream(name, tx_port, rx_port,
                              dst_mac, src_mac, vlan_id,
                              src_ipv6, dst_ipv6,
                              udp_src, udp_dst,
                              dhcpv6_hex, frame_size=188):
            """用普通 l2L3 raw TrafficItem 构建流（不需要 UDF 的流）"""
            ix = Ix1.ixnetwork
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
            eth.Field.find(DisplayName="Destination MAC Address").update(SingleValue=dst_mac)
            eth.Field.find(DisplayName="Source MAC Address").update(SingleValue=src_mac)
            # VLAN
            vlan_t = ix.Traffic.ProtocolTemplate.find(StackTypeId="^vlan$")
            eth.AppendProtocol(vlan_t)
            c.Stack.find(StackTypeId="^vlan$").Field.find(
                DisplayName="VLAN-ID").update(SingleValue=str(vlan_id))
            # IPv6
            ipv6_t = ix.Traffic.ProtocolTemplate.find(StackTypeId="^ipv6$")
            c.Stack.find(StackTypeId="^vlan$").AppendProtocol(ipv6_t)
            ipv6 = c.Stack.find(StackTypeId="^ipv6$")
            ipv6.Field.find(DisplayName="Source Address").update(SingleValue=src_ipv6)
            ipv6.Field.find(DisplayName="Destination Address").update(SingleValue=dst_ipv6)
            ipv6.Field.find(DisplayName="Hop Limit").update(SingleValue="255")
            # UDP
            udp_t = ix.Traffic.ProtocolTemplate.find(StackTypeId="^udp$")
            ipv6.AppendProtocol(udp_t)
            udp = c.Stack.find(StackTypeId="^udp$")
            udp.Field.find(DisplayName="UDP-Source-Port").update(Auto=False, SingleValue=udp_src)
            udp.Field.find(DisplayName="UDP-Dest-Port").update(Auto=False, SingleValue=udp_dst)
            # Custom
            custom_t = ix.Traffic.ProtocolTemplate.find(StackTypeId="^custom$")
            c.Stack.find(StackTypeId="^udp$").AppendProtocol(custom_t)
            custom = c.Stack.find(StackTypeId="^custom$")
            custom_len = len(bytes.fromhex(dhcpv6_hex))
            custom.Field.find(DisplayName="Length").update(
                Auto=False, SingleValue=str(custom_len * 8))
            custom.Field.find(DisplayName="Data").update(SingleValue=dhcpv6_hex)
            ti.Generate()
            ti.Tracking.find().TrackBy = ["trackingenabled0"]
            ti.Enabled = False
            return ti

        # 唯一的 QFG TrafficItem（session 只允许一个）
        _the_qfg = None

        def _build_qfg_stream(name, tx_port, rx_port,
                              dst_mac, src_mac, vlan_id,
                              src_ipv6, dst_ipv6,
                              udp_src, udp_dst,
                              dhcpv6_hex, frame_size=188,
                              udf_offset=None, udf_init=None, udf_count=1):
            """用 Quick Flow Group 构建流（需要 UDF 的流）

            IxNetwork 只允许一个 QFG TrafficItem，第一次调用创建 QFG，
            后续调用通过 duplicate HighLevelStream 在同一个 QFG 内添加流。
            """
            nonlocal _the_qfg
            ix = Ix1.ixnetwork

            if _the_qfg is None:
                # 第一次：创建 QFG + EndpointSet + 构建协议栈
                resp = _http.post(f"{_base}/traffic/trafficItem", headers=_hdrs,
                    data=_json.dumps({"trafficItemType": "quick", "trafficType": "raw", "name": "dhcpv6_udf"}),
                    verify=False)
                logger.info(f"QFG create POST: {resp.status_code}")
                if resp.status_code != 201:
                    raise Exception(f"创建 QFG 失败, status={resp.status_code}, resp={resp.text}")
                for item in ix.Traffic.TrafficItem.find():
                    if item.Name == "dhcpv6_udf":
                        _the_qfg = item
                        break
                if not _the_qfg:
                    raise Exception("无法找到 QFG")
                # EndpointSet（单方向：第一条流的方向）
                _http.post(f"https://{Ix1._ixip}:443{_the_qfg.href}/endpointSet", headers=_hdrs,
                    data=_json.dumps({"sources": [tx_port.href + "/protocols"],
                                      "destinations": [rx_port.href + "/protocols"]}),
                    verify=False)
                # HighLevelStream 自动生成
                hl = _the_qfg.HighLevelStream.find()
                if not hl:
                    raise Exception("QFG: EndpointSet 后无 HighLevelStream")
                hl_index = 1
                # AppendProtocol: VLAN → IPv6 → UDP → Custom
                eth = hl.Stack.find(DisplayName="Ethernet II")
                vlan_t = ix.Traffic.ProtocolTemplate.find(StackTypeId="^vlan$")
                _http.post(f"https://{Ix1._ixip}:443{eth.href}/operations/appendprotocol",
                    headers=_hdrs,
                    data=_json.dumps({"Arg1": eth.href, "Arg2": vlan_t.href}),
                    verify=False)
                hl = _the_qfg.HighLevelStream.find()
                vlan_s = hl.Stack.find(DisplayName="VLAN")
                ipv6_t = ix.Traffic.ProtocolTemplate.find(StackTypeId="^ipv6$")
                _http.post(f"https://{Ix1._ixip}:443{vlan_s.href}/operations/appendprotocol",
                    headers=_hdrs,
                    data=_json.dumps({"Arg1": vlan_s.href, "Arg2": ipv6_t.href}),
                    verify=False)
                hl = _the_qfg.HighLevelStream.find()
                ipv6_s = hl.Stack.find(DisplayName="IPv6")
                udp_t = ix.Traffic.ProtocolTemplate.find(StackTypeId="^udp$")
                _http.post(f"https://{Ix1._ixip}:443{ipv6_s.href}/operations/appendprotocol",
                    headers=_hdrs,
                    data=_json.dumps({"Arg1": ipv6_s.href, "Arg2": udp_t.href}),
                    verify=False)
                hl = _the_qfg.HighLevelStream.find()
                udp_s = hl.Stack.find(DisplayName="UDP")
                custom_t = ix.Traffic.ProtocolTemplate.find(StackTypeId="^custom$")
                _http.post(f"https://{Ix1._ixip}:443{udp_s.href}/operations/appendprotocol",
                    headers=_hdrs,
                    data=_json.dumps({"Arg1": udp_s.href, "Arg2": custom_t.href}),
                    verify=False)
            else:
                # 后续流：duplicate 已有的 HighLevelStream
                last_hl = _the_qfg.HighLevelStream.find()[-1]
                resp = _http.post(
                    f"https://{Ix1._ixip}:443{_the_qfg.href}/highLevelStream/operations/duplicate",
                    headers=_hdrs,
                    data=_json.dumps({"Arg1": [last_hl.href]}),
                    verify=False)
                logger.info(f"Duplicate HighLevelStream for {name}: {resp.status_code}")
                hl_index = len(_the_qfg.HighLevelStream.find())

            # 设置字段
            hl = _the_qfg.HighLevelStream.find()[hl_index - 1]
            hl.Stack.find(DisplayName="Ethernet II").Field.find(
                DisplayName="Destination MAC Address").update(SingleValue=dst_mac)
            hl.Stack.find(DisplayName="Ethernet II").Field.find(
                DisplayName="Source MAC Address").update(SingleValue=src_mac)
            hl.Stack.find(DisplayName="VLAN").Field.find(
                DisplayName="VLAN-ID").update(SingleValue=str(vlan_id))
            ipv6 = hl.Stack.find(DisplayName="IPv6")
            ipv6.Field.find(DisplayName="Source Address").update(SingleValue=src_ipv6)
            ipv6.Field.find(DisplayName="Destination Address").update(SingleValue=dst_ipv6)
            ipv6.Field.find(DisplayName="Hop Limit").update(SingleValue="255")
            udp = hl.Stack.find(DisplayName="UDP")
            udp.Field.find(DisplayName="UDP-Source-Port").update(Auto=False, SingleValue=udp_src)
            udp.Field.find(DisplayName="UDP-Dest-Port").update(Auto=False, SingleValue=udp_dst)
            custom = hl.Stack.find(DisplayName="Custom")
            custom_len = len(bytes.fromhex(dhcpv6_hex))
            custom.Field.find(DisplayName="Length").update(
                Auto=False, SingleValue=str(custom_len * 8))
            custom.Field.find(DisplayName="Data").update(SingleValue=dhcpv6_hex)
            # FrameSize
            _http.patch(f"https://{Ix1._ixip}:443{hl.href}",
                headers=_hdrs,
                data=_json.dumps({"frameSize": frame_size}),
                verify=False)
            # UDF 配置延迟到 Apply 之后，这里只记录参数
            _the_qfg.Enabled = False
            return (_the_qfg, hl_index, udf_offset, udf_init, udf_count)

        # UDF 偏移量: Ethernet(14)+VLAN(4)+IPv6(40)+UDP(8) = 66 bytes 到 DHCPv6 payload
        # DHCPv6 payload 中 IA Address 的 IPv6 地址最后 2 字节偏移 = 70
        # 总偏移 = 66 + 70 = 136（和 TCL 的 [expr 132 + 4] 一致）
        _udf_offset = 136
        # UDF 初始值: IPv6 地址 2003:1::c822:950d:b66f:f72e 最后 2 字节 = 0xF72E = 63278
        _udf_init = 0xF72E  # 63278

        solicit_hex = _build_dhcpv6_hex(msg_type=1)
        advertise_hex = _build_dhcpv6_hex(msg_type=2, include_ia_address=True)
        request_hex = _build_dhcpv6_hex(msg_type=3)
        reply_hex = _build_dhcpv6_hex(msg_type=7, include_ia_address=True)

        stream1 = _build_raw_stream("solicit", Ix1P1, Ix1P2,
            "33:33:00:01:00:02", "00:00:8c:46:b0:79",
            vlan_list[2], "fe80::200:8cff:fe46:b079", "ff02::1:2",
            "546", "547", solicit_hex, frame_size=128)
        qfg_info_adv = _build_qfg_stream("advertise", Ix1P2, Ix1P1,
            "00:00:8c:46:b0:79", "18:5a:58:3c:48:a1",
            vlan_list[2], "fe80::1a5a:5810:13c:48a1", "fe80::200:8cff:fe46:b079",
            "547", "546", advertise_hex,
            udf_offset=_udf_offset, udf_init=_udf_init, udf_count=11)
        stream3 = _build_raw_stream("request", Ix1P1, Ix1P2,
            "33:33:00:01:00:02", "00:00:8c:46:b0:79",
            vlan_list[2], "fe80::200:8cff:fe46:b079", "ff02::1:2",
            "546", "547", request_hex, frame_size=128)
        qfg_info_reply = _build_qfg_stream("reply", Ix1P2, Ix1P1,
            "00:00:8c:46:b0:79", "18:5a:58:3c:48:a1",
            vlan_list[2], "fe80::1a5a:5810:13c:48a1", "fe80::200:8cff:fe46:b079",
            "547", "546", reply_hex,
            udf_offset=_udf_offset, udf_init=_udf_init, udf_count=11)

        def _apply_and_start_traffic():
            """Apply → 配置 UDF → Start"""
            # Enable 所有 TrafficItem
            stream1.Enabled = True
            _the_qfg.Enabled = True
            stream3.Enabled = True
            # Apply（将配置下发到硬件，此时 HighLevelStream 已固化）
            Ix1.ixnetwork.Traffic.Apply()
            # Apply 之后配置 UDF（不会被覆盖）
            for qfg_obj, hl_idx, udf_off, udf_ini, udf_cnt in [qfg_info_adv, qfg_info_reply]:
                if udf_off is not None and udf_ini is not None:
                    udf_url = f"https://{Ix1._ixip}:443{qfg_obj.href}/highLevelStream/{hl_idx}/udf/1"
                    _http.patch(udf_url, headers=_hdrs,
                        data=_json.dumps({"enabled": True, "byteOffset": udf_off, "type": "counter"}),
                        verify=False)
                    _http.patch(f"{udf_url}/counter", headers=_hdrs,
                        data=_json.dumps({"width": "16", "startValue": str(udf_ini),
                                          "stepValue": "1", "count": udf_cnt, "direction": "increment"}),
                        verify=False)
            # UDF 修改使状态变脏，需要再 Apply 一次
            Ix1.ixnetwork.Traffic.Apply()
            # Start
            Ix1.ixnetwork.Traffic.StartStatelessTrafficBlocking()
            psleep(5, "等待 DHCPv6 流量发送完成")
            Ix1.ixnetwork.Traffic.StopStatelessTrafficBlocking()
            # Disable
            stream1.Enabled = False
            _the_qfg.Enabled = False
            stream3.Enabled = False

        _apply_and_start_traffic()

    ipv6_addrs = client_ipv6_addrs

    with allure.step("Step 1: Check dhcp6 snooping table"):
        logger.info("Step 1: Check dhcp6 snooping table")
        Dut1.connect()
        for addr in ipv6_addrs:
            Dut1.check_text_loop(
                command="run show dhcp6 snooping binding | no-more",
                checktext=rf"00:00:8c:46:b0:79\s+{re.escape(addr)}\s+{Dut1P1}\s+{vlan_list[2]}\s+",
                max_loop=5)

    with allure.step("Step 2: Config ipv6sg on vlan3"):
        logger.info("Step 2: Config ipv6sg on vlan3")
        Dut1.exec(f"""set ipv6-source-guard interface {Dut1P1} vlan {vlan_list[2]} enable true
commit""")
        for addr in ipv6_addrs:
            Dut1.check_text_loop(
                command="run show ipv6-source-guard binding | no-more",
                checktext=rf"00:00:8c:46:b0:79\s+{re.escape(addr)}\s+{Dut1P1}\s+{vlan_list[2]}\s+dhcp6.+snooping\s+ip\s+effective",
                max_loop=5)

    with allure.step("Step 3: Disable dhcp6 snooping on vlan 3"):
        logger.info("Step 3: Disable dhcp6 snooping on vlan 3")
        Dut1.connect()
        Dut1.exec(f"""set protocols dhcp6 snooping vlan {vlan_list[2]} disable true
commit""")

    with allure.step("Step 4: Check snooping table and ipv6sg table"):
        logger.info("Step 4: Check snooping table and ipv6sg table")
        Dut1.check_text_loop(command="run show dhcp6 snooping binding | no-more",
            checktext=r"No binding host available yet.", max_loop=5)
        Dut1.check_text_loop(command="run show ipv6-source-guard binding | no-more",
            checktext=r"No binding host available yet.", max_loop=5)

    with allure.step("Step 5: Rollback1 and check"):
        logger.info("Step 5: Rollback1 and check")
        Dut1.connect()
        Dut1.exec("""rollback 1
commit""")
        _apply_and_start_traffic()
        Dut1.connect()
        for addr in ipv6_addrs:
            Dut1.check_text_loop(command="run show dhcp6 snooping binding | no-more",
                checktext=rf"00:00:8c:46:b0:79\s+{re.escape(addr)}\s+{Dut1P1}\s+{vlan_list[2]}\s+",
                max_loop=5)
        for addr in ipv6_addrs:
            Dut1.check_text_loop(command="run show ipv6-source-guard binding | no-more",
                checktext=rf"00:00:8c:46:b0:79\s+{re.escape(addr)}\s+{Dut1P1}\s+{vlan_list[2]}\s+dhcp6.+snooping\s+ip\s+effective",
                max_loop=5)

    with allure.step("Step 7: Disable ipv6sg on vlan3"):
        logger.info("Step 7: Disable ipv6sg on vlan3")
        Dut1.connect()
        Dut1.exec(f"""set ipv6-source-guard interface {Dut1P1} vlan {vlan_list[2]} enable false
commit""")
        Dut1.check_text_loop(command="run show ipv6-source-guard binding | no-more",
            checktext=r"No binding host available yet.", max_loop=5)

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
        vlan_del_cmds = "\n".join([f"delete vlans vlan-id {v}" for v in vlan_list])
        Dut1.exec(f"""{vlan_del_cmds}
commit""", timeout=500)
