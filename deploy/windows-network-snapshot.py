#!/usr/bin/env python3
"""Read the complete local Windows network inventory without CIM or a shell.

The caller owns this one process and its existing 20-second inspection bound.
No socket, notification registration, configuration write, or child is created.
All MIB allocations are freed; adapter pointers remain inside their original
caller-owned buffer. An incomplete or changing observation produces no JSON.

The fixed-width amd64/arm64 layouts follow the Windows SDK and the repository's
internal/desktopnetwork/observer_windows.go. Primary API/structure references:
https://learn.microsoft.com/windows/win32/api/netioapi/nf-netioapi-getiftable2
https://learn.microsoft.com/windows/win32/api/netioapi/ns-netioapi-mib_if_row2
https://learn.microsoft.com/windows/win32/api/netioapi/nf-netioapi-getipforwardtable2
https://learn.microsoft.com/windows/win32/api/netioapi/nf-netioapi-getipinterfacetable
https://learn.microsoft.com/windows/win32/api/netioapi/nf-netioapi-getunicastipaddresstable
https://learn.microsoft.com/windows/win32/api/iphlpapi/nf-iphlpapi-getadaptersaddresses
https://learn.microsoft.com/windows/win32/api/iptypes/ns-iptypes-ip_adapter_addresses_lh
"""

import ctypes as C
import ipaddress
import json
import platform
import sys
import uuid


U8, U16, U32, U64 = C.c_uint8, C.c_uint16, C.c_uint32, C.c_uint64
I32, I64, PTR = C.c_int32, C.c_int64, C.c_void_p
AF_UNSPEC, AF_INET, AF_INET6 = 0, 2, 23
MAX_ROWS = 32768
MAX_BUFFER = 16 << 20
MAX_OUTPUT = 1 << 20


class SnapshotError(RuntimeError):
    pass


class Record(C.Structure):
    _pack_ = 8
    _layout_ = "ms"


class GUID(Record):
    _fields_ = [("Data1", U32), ("Data2", U16), ("Data3", U16), ("Data4", U8 * 8)]


class Sockaddr(C.Union):
    _pack_ = 8
    _layout_ = "ms"
    _fields_ = [("Family", U16), ("Raw", U8 * 28), ("Alignment", U32)]


class Prefix(Record):
    _fields_ = [("Address", Sockaddr), ("Length", U8)]


class RouteRow(Record):
    _fields_ = [
        ("Luid", U64), ("Index", U32), ("Prefix", Prefix), ("NextHop", Sockaddr),
        ("SitePrefixLength", U8), ("ValidLifetime", U32), ("PreferredLifetime", U32),
        ("Metric", U32), ("Protocol", U32), ("Loopback", U8),
        ("Autoconfigure", U8), ("Publish", U8), ("Immortal", U8),
        ("Age", U32), ("Origin", U32),
    ]


class IPInterfaceRow(Record):
    _fields_ = [
        ("Family", U16), ("Luid", U64), ("Index", U32), ("MaxReassembly", U32),
        ("Identifier", U64), ("MinAdvertisement", U32), ("MaxAdvertisement", U32),
        ("Advertising", U8), ("Forwarding", U8), ("WeakSend", U8), ("WeakReceive", U8),
        ("AutoMetric", U8), ("NeighbourDetect", U8), ("ManagedAddress", U8),
        ("OtherStateful", U8), ("AdvertiseDefault", U8), ("Discovery", U32),
        ("DadTransmits", U32), ("BaseReachable", U32), ("Retransmit", U32),
        ("PathMTU", U32), ("LinkLocalBehavior", U32), ("LinkLocalTimeout", U32),
        ("Zones", U32 * 16), ("SitePrefix", U32), ("Metric", U32), ("MTU", U32),
        ("Connected", U8), ("Wake", U8), ("Neighbour", U8), ("DiscoverySupport", U8),
        ("Reachable", U32), ("TransmitOffload", U8), ("ReceiveOffload", U8),
        ("DisableDefault", U8),
    ]


class AddressRow(Record):
    _fields_ = [
        ("Address", Sockaddr), ("Luid", U64), ("Index", U32),
        ("PrefixOrigin", U32), ("SuffixOrigin", U32), ("ValidLifetime", U32),
        ("PreferredLifetime", U32), ("PrefixLength", U8), ("SkipAsSource", U8),
        ("DadState", U32), ("Scope", U32), ("Created", I64),
    ]


class InterfaceRow(Record):
    _fields_ = [
        ("Luid", U64), ("Index", U32), ("Guid", GUID),
        ("Alias", U16 * 257), ("Description", U16 * 257),
        ("PhysicalLength", U32), ("Physical", U8 * 32), ("PermanentPhysical", U8 * 32),
        ("MTU", U32), ("Type", U32), ("TunnelType", U32), ("MediaType", U32),
        ("PhysicalMedium", U32), ("AccessType", U32), ("Direction", U32),
        ("StatusFlags", U8), ("OperStatus", U32), ("AdminStatus", U32),
        ("MediaState", U32), ("NetworkGuid", GUID), ("ConnectionType", U32),
    ] + [(name, U64) for name in (
        "TransmitSpeed", "ReceiveSpeed", "InOctets", "InUcastPkts", "InNUcastPkts",
        "InDiscards", "InErrors", "InUnknownProtos", "InUcastOctets", "InMulticastOctets",
        "InBroadcastOctets", "OutOctets", "OutUcastPkts", "OutNUcastPkts", "OutDiscards",
        "OutErrors", "OutUcastOctets", "OutMulticastOctets", "OutBroadcastOctets", "OutQLen",
    )]


class SocketAddress(Record):
    _fields_ = [("Address", PTR), ("Length", I32)]


class AdapterPrefix(Record):
    # Only the documented LH prefix through Luid is read. Length must cover it.
    _fields_ = [
        ("Length", U32), ("Index", U32), ("Next", PTR), ("AdapterName", PTR),
        ("FirstUnicast", PTR), ("FirstAnycast", PTR), ("FirstMulticast", PTR),
        ("FirstDNS", PTR), ("DnsSuffix", PTR), ("Description", PTR), ("FriendlyName", PTR),
        ("Physical", U8 * 8), ("PhysicalLength", U32), ("Flags", U32), ("MTU", U32),
        ("Type", U32), ("OperStatus", U32), ("IPv6Index", U32), ("Zones", U32 * 16),
        ("FirstPrefix", PTR), ("TransmitSpeed", U64), ("ReceiveSpeed", U64),
        ("FirstWins", PTR), ("FirstGateway", PTR), ("IPv4Metric", U32),
        ("IPv6Metric", U32), ("Luid", U64),
    ]


class DNSServer(Record):
    _fields_ = [("Length", U32), ("Reserved", U32), ("Next", PTR), ("Socket", SocketAddress)]


def table_type(row_type):
    return type("NativeTable", (Record,), {"_fields_": [("Count", U32), ("Rows", row_type * 1)]})


def check_abi():
    if C.sizeof(PTR) != 8 or sys.byteorder != "little":
        raise SnapshotError("Only the Windows amd64/arm64 ABI is supported")
    expected = (
        (GUID, 16, {}), (Sockaddr, 28, {}), (Prefix, 32, {"Length": 28}),
        (RouteRow, 104, {"Prefix": 12, "NextHop": 44, "Metric": 84}),
        (IPInterfaceRow, 168, {"Luid": 8, "Metric": 148, "MTU": 152}),
        (AddressRow, 80, {"Luid": 32, "PrefixLength": 60, "Scope": 68}),
        (InterfaceRow, 1352, {"Guid": 12, "Alias": 28, "OperStatus": 1156, "TransmitSpeed": 1192}),
        (SocketAddress, 16, {"Length": 8}),
        (AdapterPrefix, 232, {"FirstDNS": 48, "Flags": 92, "IPv6Index": 108, "Luid": 224}),
        (DNSServer, 32, {"Next": 8, "Socket": 16}),
    )
    for record, size, offsets in expected:
        if C.sizeof(record) != size or any(getattr(record, key).offset != value for key, value in offsets.items()):
            raise SnapshotError("Windows IP Helper ABI mismatch: " + record.__name__)
    for row in (RouteRow, IPInterfaceRow, AddressRow, InterfaceRow):
        if table_type(row).Rows.offset != 8 or C.alignment(row) != 8:
            raise SnapshotError("Windows native table alignment changed")


def address_bytes(raw):
    family = int.from_bytes(raw[:2], "little")
    if family == AF_INET and len(raw) in (16, 28):
        return family, ipaddress.IPv4Address(raw[4:8]), 0
    if family == AF_INET6 and len(raw) == 28:
        return family, ipaddress.IPv6Address(raw[8:24]), int.from_bytes(raw[24:28], "little")
    raise SnapshotError("Native address family or length is unsupported")


def address_text(address, scope=0):
    return str(address) + ("%" + str(scope) if address.version == 6 and scope else "")


def alias_text(value):
    try:
        end = list(value).index(0)
    except ValueError as error:
        raise SnapshotError("Native interface alias has no bounded terminator") from error
    return bytes(value)[:end * 2].decode("utf-16-le", errors="strict")


def interface_status(row):
    names = {1: "Up", 2: "Down", 3: "Testing", 4: "Unknown", 5: "Dormant",
             6: "Not Present", 7: "Lower Layer Down"}
    if row.OperStatus not in names or row.AdminStatus not in (1, 2, 3) or row.MediaState not in (0, 1, 2):
        raise SnapshotError("Native interface status is unsupported")
    if row.OperStatus == 6:
        return "Not Present"
    if row.AdminStatus == 2:
        return "Disabled"
    if row.OperStatus == 2 and row.MediaState == 2:
        return "Disconnected"
    return names[row.OperStatus]


class Buffer:
    def __init__(self, allocation, size):
        self.allocation = allocation
        self.start, self.size = C.addressof(allocation), size

    def read(self, pointer, size, alignment=1):
        if (not pointer or size < 0 or pointer % alignment or pointer < self.start
                or pointer > self.start + self.size - size):
            raise SnapshotError("Adapter data escaped its original bounded buffer")
        return C.string_at(pointer, size)

    def row(self, pointer, record):
        value = record.from_buffer_copy(self.read(pointer, C.sizeof(record), C.alignment(record)))
        if value.Length < C.sizeof(record):
            raise SnapshotError("Adapter record does not contain the required ABI prefix")
        self.read(pointer, value.Length)
        return value


class Native:
    def __init__(self):
        check_abi()
        if sys.platform != "win32" or platform.machine().lower() not in ("amd64", "x86_64", "arm64", "aarch64"):
            raise SnapshotError("A native Windows amd64/arm64 process is required")
        # LOAD_LIBRARY_SEARCH_SYSTEM32: neither cwd nor PATH supplies this DLL.
        self.dll = C.WinDLL("iphlpapi.dll", winmode=0x00000800, use_last_error=True)
        for name in ("GetIfTable2", "GetIpForwardTable2", "GetIpInterfaceTable", "GetUnicastIpAddressTable"):
            function = getattr(self.dll, name)
            function.argtypes = ([U16] if name != "GetIfTable2" else []) + [C.POINTER(PTR)]
            function.restype = U32
        self.dll.FreeMibTable.argtypes = [PTR]
        self.dll.FreeMibTable.restype = None
        self.dll.GetAdaptersAddresses.argtypes = [U32, U32, PTR, PTR, C.POINTER(U32)]
        self.dll.GetAdaptersAddresses.restype = U32

    def table(self, name, row_type):
        pointer = PTR()
        function = getattr(self.dll, name)
        code = function(*([AF_UNSPEC] if name != "GetIfTable2" else []), C.byref(pointer))
        try:
            if code != 0 or not pointer.value:
                raise SnapshotError(name + " failed: " + str(code))
            if pointer.value % C.alignment(row_type):
                raise SnapshotError("Native MIB table alignment changed")
            count = U32.from_address(pointer.value).value
            if count > MAX_ROWS:
                raise SnapshotError("Native MIB table exceeds the complete inventory bound")
            offset = table_type(row_type).Rows.offset
            size = C.sizeof(row_type)
            # Each row is copied while the original allocation is still owned.
            return [row_type.from_buffer_copy(C.string_at(pointer.value + offset + i * size, size))
                    for i in range(count)]
        finally:
            if pointer.value:
                self.dll.FreeMibTable(pointer)

    def adapters(self):
        size = 15 * 1024
        for _ in range(4):
            allocation = (U64 * ((size + 7) // 8))()
            length = U32(size)
            # Keep every NDIS adapter and all DNS, including down/loopback/fec0
            # entries. Unicast addresses come from the separate complete MIB.
            code = self.dll.GetAdaptersAddresses(AF_UNSPEC, 0x0100 | 0x0001 | 0x0002 | 0x0004,
                                                None, C.byref(allocation), C.byref(length))
            if code == 111:  # ERROR_BUFFER_OVERFLOW; bounded fresh allocation.
                size = max(size * 2, length.value)
                if size > MAX_BUFFER:
                    raise SnapshotError("Adapter inventory exceeds its original buffer bound")
                continue
            if code == 232:  # ERROR_NO_DATA; coverage is checked against the MIB.
                return []
            if code != 0 or length.value > size:
                raise SnapshotError("GetAdaptersAddresses failed: " + str(code))
            return read_adapters(Buffer(allocation, size))
        raise SnapshotError("Adapter inventory changed during bounded allocation")


def read_adapters(buffer):
    rows, seen, pointer, dns_count = [], set(), buffer.start, 0
    while pointer:
        if pointer in seen or len(seen) >= MAX_ROWS:
            raise SnapshotError("Adapter chain repeated or exceeded its complete inventory bound")
        seen.add(pointer)
        row = buffer.row(pointer, AdapterPrefix)
        servers, visited, entry = {AF_INET: [], AF_INET6: []}, set(), row.FirstDNS
        while entry:
            dns_count += 1
            if entry in visited or dns_count > MAX_ROWS:
                raise SnapshotError("DNS chain repeated or exceeded its complete inventory bound")
            visited.add(entry)
            dns = buffer.row(entry, DNSServer)
            if dns.Socket.Length not in (16, 28):
                raise SnapshotError("DNS socket address has no complete native length")
            raw = buffer.read(dns.Socket.Address, dns.Socket.Length, 2)
            family, address, scope = address_bytes(raw)
            if (family == AF_INET and dns.Socket.Length != 16) or (family == AF_INET6 and dns.Socket.Length != 28):
                raise SnapshotError("DNS socket address length differs from its native family")
            servers[family].append(address_text(address, scope))
            entry = dns.Next
        rows.append((row.Luid, row.Index, row.IPv6Index, servers))
        pointer = row.Next
    return rows


def observe(native):
    interfaces, by_index, by_luid, guids = [], {}, {}, set()
    for row in native.table("GetIfTable2", InterfaceRow):
        guid = "{" + str(uuid.UUID(bytes_le=bytes(row.Guid))).upper() + "}"
        if (not row.Index or not row.Luid or not any(bytes(row.Guid)) or row.Index in by_index
                or row.Luid in by_luid or guid in guids):
            raise SnapshotError("Native interface inventory has no unique index/LUID/GUID owner")
        by_index[row.Index], by_luid[row.Luid] = row.Luid, row.Index
        guids.add(guid)
        interfaces.append({"index": row.Index, "id": guid, "luid": row.Luid,
                           "name": alias_text(row.Alias), "status": interface_status(row)})
    if not interfaces:
        raise SnapshotError("Native interface inventory is empty")

    def require_owner(index, luid):
        if not index or not luid or by_index.get(index) != luid or by_luid.get(luid) != index:
            raise SnapshotError("Network table contains an unobserved or replaced interface owner")

    metrics = {}
    for row in native.table("GetIpInterfaceTable", IPInterfaceRow):
        require_owner(row.Index, row.Luid)
        key = row.Index, row.Family
        if row.Family not in (AF_INET, AF_INET6) or key in metrics:
            raise SnapshotError("IP interface family is missing, unsupported, or repeated")
        metrics[key] = row.Metric

    addresses = []
    for row in native.table("GetUnicastIpAddressTable", AddressRow):
        require_owner(row.Index, row.Luid)
        family, address, scope = address_bytes(bytes(row.Address))
        if (row.Index, family) not in metrics or row.PrefixLength > address.max_prefixlen:
            raise SnapshotError("Unicast address lost its native family or prefix")
        # SCOPE_ID has a 28-bit Zone and a 4-bit Level. Retain the actual zone;
        # a site-local zone is not an interface index and is never synthesized.
        zone = row.Scope & 0x0fffffff if family == AF_INET6 else 0
        if scope and zone and scope != zone:
            raise SnapshotError("Unicast address has inconsistent native scope readback")
        addresses.append({"index": row.Index, "address": address_text(address, scope or zone), "prefix": row.PrefixLength})

    routes = []
    for row in native.table("GetIpForwardTable2", RouteRow):
        require_owner(row.Index, row.Luid)
        family, address, prefix_scope = address_bytes(bytes(row.Prefix.Address))
        hop_family, gateway, gateway_scope = address_bytes(bytes(row.NextHop))
        if family != hop_family or (row.Index, family) not in metrics or row.Prefix.Length > address.max_prefixlen:
            raise SnapshotError("Route lost its native family, prefix, or interface metric")
        prefix = str(ipaddress.ip_network(str(address) + "/" + str(row.Prefix.Length), strict=False))
        routes.append({"index": row.Index, "prefix": prefix, "gateway": str(gateway),
                       "metric": row.Metric, "interface_metric": metrics[row.Index, family],
                       "prefix_scope": prefix_scope, "gateway_scope": gateway_scope})

    dns, observed_adapters = [], set()
    for luid, index4, index6, servers in native.adapters():
        index = by_luid.get(luid)
        if not index or index4 not in (0, index) or index6 not in (0, index) or luid in observed_adapters:
            raise SnapshotError("DNS adapter lost its unique original interface owner")
        observed_adapters.add(luid)
        for family in (AF_INET, AF_INET6):
            dns.append({"index": index, "family": str(family), "servers": servers[family]})
    if any(by_index[index] not in observed_adapters for index, _ in metrics):
        raise SnapshotError("DNS readback omitted an observed IP interface")
    result = {"interfaces": interfaces, "addresses": addresses, "routes": routes, "dns": dns}
    for values in result.values():
        values.sort(key=lambda value: json.dumps(value, sort_keys=True))
    return result


def snapshot(native):
    first = observe(native)
    if observe(native) != first:
        raise SnapshotError("The complete native network inventory changed during observation")
    return first


def main():
    try:
        if len(sys.argv) != 1:
            raise SnapshotError("This fixed read-only inspection takes no arguments")
        value = snapshot(Native())
        encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        if len(encoded) + 1 > MAX_OUTPUT:
            raise SnapshotError("Complete network JSON exceeds the existing inspection output bound")
        print(encoded)
        return 0
    except Exception as error:
        print("Windows network snapshot failed: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
