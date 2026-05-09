from ixnetwork_restpy.testplatform.sessions.ixnetwork.traffic.trafficitem.configelement.stack.stack import Stack
print("=== Stack methods ===")
for m in sorted(dir(Stack)):
    if not m.startswith('_'):
        print(f"  {m}")

from ixnetwork_restpy.testplatform.sessions.ixnetwork.traffic.trafficitem.configelement.configelement import ConfigElement
print("\n=== ConfigElement methods ===")
for m in sorted(dir(ConfigElement)):
    if not m.startswith('_'):
        print(f"  {m}")
