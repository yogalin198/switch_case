#!/usr/bin/env python3
"""Quick Flow Group + UDF 探测脚本 — 完整协议栈 + UDF"""
import struct, socket, json, urllib3
from ixnetwork_restpy import SessionAssistant
urllib3.disable_warnings()

IXIA_IP = "10.28.164.200"
IXIA_USER = "JoshYu"
IXIA_PASS = "Yuxuan3507!@#$"

def build_reply_hex():
    data = b""
    data += struct.pack("!B", 7) + bytes.fromhex("334873")
    data += struct.pack("!HH", 2, 10) + struct.pack("!HH", 3, 1) + bytes.fromhex("0022be96f580")
    data += struct.pack("!HH", 1, 14) + struct.pack("!HH", 1, 1)
    data += struct.pack("!I", 0x1F648DC6) + bytes.fromhex("0000907021d4")
    ia = struct.pack("!III", 0, 15, 24)
    ia += struct.pack("!HH", 5, 24)
    ia += socket.inet_pton(socket.AF_INET6, "2003:1::c822:950d:b66f:f72e")
    ia += struct.pack("!II", 30, 60)
    data += struct.pack("!HH", 3, len(ia)) + ia
    return data.hex()

def main():
    print(f"连接 {IXIA_IP}...")
    s = SessionAssistant(IpAddress=IXIA_IP, UserName=IXIA_USER,
        Password=IXIA_PASS, LogLevel="warning", ClearConfig=True)
    ix = s.Ixnetwork
    sid = s.Session.Id
    conn = ix._connection
    http = conn._session
    hdrs = dict(conn._headers)
    hdrs["content-type"] = "application/json"
    base = f"https://{IXIA_IP}:443/api/v1/sessions/{sid}/ixnetwork"

    vp1 = ix.Vport.add(Name="client")
    vp2 = ix.Vport.add(Name="server")

    # 1. 创建 QFG
    print("\n1. 创建 QFG...")
    resp = http.post(f"{base}/traffic/trafficItem", headers=hdrs,
        data=json.dumps({"trafficItemType": "quick", "trafficType": "raw", "name": "reply_qfg"}),
        verify=False)
    print(f"   POST: {resp.status_code}")

    qfg = ix.Traffic.TrafficItem.find(TrafficItemType="quick")
    if not qfg:
        print("找不到 QFG!"); return
    print(f"   href: {qfg.href}")

    # 2. EndpointSet
    print("\n2. EndpointSet...")
    resp = http.post(f"https://{IXIA_IP}:443{qfg.href}/endpointSet", headers=hdrs,
        data=json.dumps({"sources": [vp2.href + "/protocols"], "destinations": [vp1.href + "/protocols"]}),
        verify=False)
    print(f"   POST: {resp.status_code}")

    # 3. 获取 HighLevelStream（创建后自动生成 1 个）
    hl = qfg.HighLevelStream.find()
    print(f"\n3. HighLevelStream: {len(hl)}")
    if not hl:
        print("   无 HighLevelStream!"); return

    # 4. AppendProtocol 添加协议栈
    print("\n4. 添加协议栈...")
    # 找到 Ethernet stack
    eth_stack = hl.Stack.find(DisplayName="Ethernet II")
    print(f"   Ethernet: {eth_stack.href}")

    # 获取协议模板
    def get_template(name):
        resp = http.post(f"https://{IXIA_IP}:443{eth_stack.href}/operations/getvalidprotocols",
            headers=hdrs, data=json.dumps({"Arg1": eth_stack.href}), verify=False)
        # 用 ProtocolTemplate 查找
        return ix.Traffic.ProtocolTemplate.find(StackTypeId=name)

    # VLAN
    vlan_t = ix.Traffic.ProtocolTemplate.find(StackTypeId="^vlan$")
    print(f"   VLAN template: {vlan_t.href}")
    resp = http.post(f"https://{IXIA_IP}:443{eth_stack.href}/operations/appendprotocol",
        headers=hdrs,
        data=json.dumps({"Arg1": eth_stack.href, "Arg2": vlan_t.href}),
        verify=False)
    print(f"   Append VLAN: {resp.status_code}")

    # 刷新 stack
    hl = qfg.HighLevelStream.find()
    vlan_stack = hl.Stack.find(DisplayName="VLAN")
    if vlan_stack:
        print(f"   VLAN stack: {vlan_stack.href}")
        # IPv6
        ipv6_t = ix.Traffic.ProtocolTemplate.find(StackTypeId="^ipv6$")
        resp = http.post(f"https://{IXIA_IP}:443{vlan_stack.href}/operations/appendprotocol",
            headers=hdrs,
            data=json.dumps({"Arg1": vlan_stack.href, "Arg2": ipv6_t.href}),
            verify=False)
        print(f"   Append IPv6: {resp.status_code}")

    hl = qfg.HighLevelStream.find()
    ipv6_stack = hl.Stack.find(DisplayName="IPv6")
    if ipv6_stack:
        print(f"   IPv6 stack: {ipv6_stack.href}")
        # UDP
        udp_t = ix.Traffic.ProtocolTemplate.find(StackTypeId="^udp$")
        resp = http.post(f"https://{IXIA_IP}:443{ipv6_stack.href}/operations/appendprotocol",
            headers=hdrs,
            data=json.dumps({"Arg1": ipv6_stack.href, "Arg2": udp_t.href}),
            verify=False)
        print(f"   Append UDP: {resp.status_code}")

    hl = qfg.HighLevelStream.find()
    udp_stack = hl.Stack.find(DisplayName="UDP")
    if udp_stack:
        print(f"   UDP stack: {udp_stack.href}")
        # Custom
        custom_t = ix.Traffic.ProtocolTemplate.find(StackTypeId="^custom$")
        resp = http.post(f"https://{IXIA_IP}:443{udp_stack.href}/operations/appendprotocol",
            headers=hdrs,
            data=json.dumps({"Arg1": udp_stack.href, "Arg2": custom_t.href}),
            verify=False)
        print(f"   Append Custom: {resp.status_code}")

    # 5. 设置字段值
    print("\n5. 设置字段...")
    hl = qfg.HighLevelStream.find()
    for st in hl.Stack.find():
        print(f"   Stack: {st.DisplayName}")

    # Ethernet
    eth = hl.Stack.find(DisplayName="Ethernet II")
    eth.Field.find(DisplayName="Destination MAC Address").update(SingleValue="00:00:8c:46:b0:79")
    eth.Field.find(DisplayName="Source MAC Address").update(SingleValue="18:5a:58:3c:48:a1")

    # VLAN
    vlan = hl.Stack.find(DisplayName="VLAN")
    if vlan:
        vlan.Field.find(DisplayName="VLAN-ID").update(SingleValue="100")

    # IPv6
    ipv6 = hl.Stack.find(DisplayName="IPv6")
    if ipv6:
        ipv6.Field.find(DisplayName="Source Address").update(SingleValue="fe80::1a5a:5810:13c:48a1")
        ipv6.Field.find(DisplayName="Destination Address").update(SingleValue="fe80::200:8cff:fe46:b079")
        ipv6.Field.find(DisplayName="Hop Limit").update(SingleValue="255")

    # UDP
    udp = hl.Stack.find(DisplayName="UDP")
    if udp:
        udp.Field.find(DisplayName="UDP-Source-Port").update(Auto=False, SingleValue="547")
        udp.Field.find(DisplayName="UDP-Dest-Port").update(Auto=False, SingleValue="546")

    # Custom
    custom = hl.Stack.find(DisplayName="Custom")
    if custom:
        dhcp_hex = build_reply_hex()
        custom_len = len(bytes.fromhex(dhcp_hex))
        custom.Field.find(DisplayName="Length").update(Auto=False, SingleValue=str(custom_len * 8))
        custom.Field.find(DisplayName="Data").update(SingleValue=dhcp_hex)

    # 6. 帧大小
    resp = http.patch(
        f"https://{IXIA_IP}:443{qfg.href}/highLevelStream/1",
        headers=hdrs,
        data=json.dumps({"frameSize": 188}),
        verify=False)
    print(f"\n6. FrameSize: {resp.status_code}")

    # 7. Generate
    print("\n6. Generate...")
    resp = http.post(f"https://{IXIA_IP}:443{qfg.href}/operations/generate",
        headers=hdrs,
        data=json.dumps({"Arg1": qfg.href}),
        verify=False)
    print(f"   Generate: {resp.status_code}")

    # 8. 配置 UDF
    print("\n7. 配置 UDF...")
    udf_url = f"https://{IXIA_IP}:443{qfg.href}/highLevelStream/1/udf/1"
    resp = http.patch(udf_url, headers=hdrs,
        data=json.dumps({"enabled": True, "byteOffset": 136, "type": "counter"}),
        verify=False)
    print(f"   PATCH udf: {resp.status_code}")

    counter_url = f"{udf_url}/counter"
    resp = http.patch(counter_url, headers=hdrs,
        data=json.dumps({"width": "16", "startValue": "62254", "stepValue": "1", "count": 11, "direction": "increment"}),
        verify=False)
    print(f"   PATCH counter: {resp.status_code}")

    # 验证
    resp = http.get(counter_url, headers=hdrs, verify=False)
    d = resp.json()
    print(f"   Counter: w={d.get('width')}, start={d.get('startValue')}, step={d.get('stepValue')}, count={d.get('count')}")

    print(f"\n完成! Session: {sid}")
    print("去 GUI 上查看 QFG 的报文结构和 UDF")
    input("按回车退出...")
    s.Session.remove()

if __name__ == "__main__":
    main()
