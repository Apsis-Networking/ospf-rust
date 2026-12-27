# 0003 Stable Linux netlink

Use compatible stable versions of rtnetlink and netlink-packet-route.
Lock application dependencies. Check the resolved graph for prereleases,
exercise the full workspace and retain current route semantics. No protocol
changes or kernel configuration changes.
