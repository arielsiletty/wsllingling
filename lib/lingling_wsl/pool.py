"""Split a routed /56 (or smaller) prefix into one ::2 address per /64 lane."""

from __future__ import annotations

import ipaddress

LANE_BITS = 64


class Pool:
    """Every /64 lane inside one routed prefix, in order."""

    def __init__(self, prefix: str, host_offset: int = 2) -> None:
        net = ipaddress.ip_network(prefix.strip(), strict=False)
        if net.version != 6:
            raise ValueError("prefix harus IPv6")
        if net.prefixlen > LANE_BITS:
            raise ValueError("prefix harus /64 atau lebih besar (mis. /56)")
        count = 1 << (LANE_BITS - net.prefixlen)
        if count > 65536:
            raise ValueError("prefix terlalu besar")
        if not 0 <= host_offset < (1 << 64):
            raise ValueError("host offset tidak valid")
        self.prefix = str(net)
        self.host_offset = host_offset
        self.lanes = [
            str(subnet.network_address + host_offset)
            for subnet in net.subnets(new_prefix=LANE_BITS)
        ]

    def __len__(self) -> int:
        return len(self.lanes)

    def __contains__(self, lane: object) -> bool:
        return lane in self.lanes

    def subnet(self, lane: str) -> ipaddress.IPv6Network:
        addr = ipaddress.ip_address(lane)
        return ipaddress.ip_network(f"{addr}/64", strict=False)
