# SPDX-FileCopyrightText: (c) 2026 Tempesta Technologies, Inc.
# SPDX-License-Identifier: GPL-2.0-or-later
"""Test both sides of the XDP and netfilter SYN proxy on a routed gateway."""

import asyncio
import ipaddress
import json
import socket
from contextlib import AsyncExitStack, asynccontextmanager
from pathlib import Path

import pytest
from scapy.layers.inet import IP, TCP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Ether

from config import NetworkType
from framework.metrics import ClickhouseSingleMetric, PrometheusMetricsDiff
from framework.namespaces import Netns
from framework.utils import run_cmd
from framework.xfw import XfwMode

pytestmark = [
    pytest.mark.only_in_gate_mode,
    pytest.mark.xfw_mode(XfwMode.normal),
    pytest.mark.not_in_fast_mode,
]

CLIENT_TS = 1000
SERVER_TS = 3000


def proxy_port(config, slot):
    # Bound the number of tuples left in conntrack to five per IP family.
    # Slot 0 is for real sockets, 1..4 for hand-crafted packets.
    assert 0 <= slot <= 4
    return config.client_port - 100 + slot


@pytest.fixture(scope="module", autouse=True)
async def gateway(config, xfw_global, prepare_network):
    if config.network_type != NetworkType.veth_gate:
        pytest.skip("SYN proxy needs a routed gateway")

    async def run(command):
        code, output, error = await run_cmd(command, xfw_global.logger)
        assert not code, error
        return output

    async with AsyncExitStack() as cleanup:
        cleanup.callback(setattr, xfw_global, "deployment_mode", xfw_global.deployment_mode)
        xfw_global.deployment_mode = "gw"
        # XDP verifies the SYN checksum before the veth peer can complete it.
        ethtool = f"ip netns exec {config.client_namespace} ethtool"
        if "tx-checksumming: on" in await run(f"{ethtool} -k {config.client_interface}"):
            await run(f"{ethtool} -K {config.client_interface} tx off")
            cleanup.push_async_callback(run, f"{ethtool} -K {config.client_interface} tx on")

        # Suppress the kernels' automatic resets only for raw test flows.
        # Explicit resets sent via AF_PACKET bypass the OUTPUT hook.
        for namespace, field in (
            (config.client_namespace, "sport"),
            (config.backend_namespace, "dport"),
        ):
            for tool in ("iptables", "ip6tables"):
                command = f"ip netns exec {namespace} {tool}"
                rule = (
                    f"OUTPUT -p tcp --tcp-flags RST RST "
                    f"--{field} {proxy_port(config, 1)}:{proxy_port(config, 4)} -j DROP"
                )
                await run(f"{command} -I {rule}")
                cleanup.push_async_callback(run, f"{command} -D {rule}")
        yield


@pytest.fixture
async def synproxy(xfw):
    await xfw.rules_set("xfw { tcp_synproxy; }")
    return xfw


@asynccontextmanager
async def packet_socket(namespace, interface, logger):
    # Observe the actual wire headers, including invalid checksums and
    # packets which the receiving TCP stack would silently discard.
    async with Netns(namespace, logger):
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    with sock:
        sock.bind((interface, 0))
        sock.setblocking(False)
        yield sock


def gateway_mac(interface):
    return (Path("/sys/class/net") / interface / "address").read_text().strip()


@pytest.fixture
async def wire(config, synproxy, ip_version, request):
    async with (
        packet_socket(config.client_namespace, config.client_interface, synproxy.logger) as client,
        packet_socket(
            config.backend_namespace, config.backend_interface, synproxy.logger
        ) as server,
    ):
        slot = getattr(request, "param", 1)
        wire = ProxyWire(config, ip_version, client, server, slot)
        # Slot 1 never completes a handshake. The other slots can still
        # belong to a previous test or a recent run of the same suite.
        if slot != 1:
            await wire.wait_for_tuple("time_wait" if slot == 0 else "close")
        yield wire


def conntrack_timeout(state):
    return int(Path(f"/proc/sys/net/netfilter/nf_conntrack_tcp_timeout_{state}").read_text())


class ProxyWire:
    def __init__(self, config, ip_version, client, server, slot):
        self.client = client
        self.server = server
        self.ip = IP if ip_version == "ip4" else IPv6
        self.client_ip = config.client_ipv4 if self.ip is IP else config.client_ipv6
        self.server_ip = config.backend_ipv4 if self.ip is IP else config.backend_ipv6
        self.port = proxy_port(config, slot)
        self.server_port = config.backend_port
        self.client_eth = Ether(
            src=client.getsockname()[4], dst=gateway_mac(config.client_interface_host)
        )
        self.server_eth = Ether(
            src=server.getsockname()[4], dst=gateway_mac(config.backend_interface_host)
        )

    async def send_client(self, tcp, corrupt=None, trailer=b""):
        tcp.sport, tcp.dport = self.port, self.server_port
        frame = self.client_eth / self.ip(src=self.client_ip, dst=self.server_ip) / tcp
        if corrupt:
            frame = Ether(bytes(frame))
            frame[corrupt].chksum ^= 1
        # The trailer follows the IP datagram like Ethernet padding does.
        await asyncio.get_running_loop().sock_sendall(self.client, bytes(frame) + trailer)

    async def invalid_ack(self, cookie):
        # Changing a low bit can select another valid MSS index. Change
        # the encoded cookie time instead, well beyond its validity window.
        wrong_ack = ((cookie.seq + 1) & 0xFFFFFFFF) ^ 0x80000000
        await self.send_client(TCP(flags="A", seq=cookie.ack, ack=wrong_ack))

    async def send_server(self, tcp):
        tcp.sport, tcp.dport = self.server_port, self.port
        frame = self.server_eth / self.ip(src=self.server_ip, dst=self.client_ip) / tcp
        await asyncio.get_running_loop().sock_sendall(self.server, bytes(frame))

    async def _receive(self, sock, src, dst, sport, dport, timeout):
        loop = asyncio.get_running_loop()
        try:
            async with asyncio.timeout(timeout):
                while True:
                    frame = Ether(await loop.sock_recv(sock, 65535))
                    if self.ip not in frame or TCP not in frame:
                        continue
                    ip, tcp = frame[self.ip], frame[TCP]
                    if (ip.src, ip.dst, tcp.sport, tcp.dport) == (src, dst, sport, dport):
                        return tcp
        except TimeoutError:
            return None

    async def receive_client(self, timeout=0.3):
        return await self._receive(
            self.client, self.server_ip, self.client_ip, self.server_port, self.port, timeout
        )

    async def receive_server(self, timeout=0.3):
        return await self._receive(
            self.server, self.client_ip, self.server_ip, self.port, self.server_port, timeout
        )

    async def challenge(self, seq, options=None, flags="S", trailer=b""):
        if options is None:
            options = [("MSS", 1460)]
        await self.send_client(TCP(flags=flags, seq=seq, options=options), trailer=trailer)
        reply = await self.receive_client()
        assert reply is not None, "Missing SYN-ACK from XDP"
        assert str(reply.flags) in ("SA", "SAE")
        assert reply.ack == (seq + 1) & 0xFFFFFFFF
        assert reply.window == 0
        ip = reply.underlayer
        assert (ip.ttl if self.ip is IP else ip.hlim) == 64
        # The Ethernet frame can have padding beyond the new IP length.
        check = ip.copy()
        del check[TCP].chksum
        if self.ip is IP:
            del check.chksum
        check = self.ip(bytes(check))
        assert check[TCP].chksum == reply.chksum
        if self.ip is IP:
            assert check.chksum == ip.chksum
        return reply

    async def connect(
        self, seq, backend_seq, options=None, cookie=None, expected_mss=None, before_synack=None
    ):
        if cookie is None:
            cookie = await self.challenge(seq, options)
        assert await self.receive_server(timeout=0.05) is None
        self.client_seq = seq + 1
        self.proxy_seq = (cookie.seq + 1) & 0xFFFFFFFF
        ack_options = []
        server_options = [("MSS", 1460)]
        negotiated = dict(cookie.options)
        if "Timestamp" in negotiated:
            ack_options = [("Timestamp", (CLIENT_TS + 1, negotiated["Timestamp"][0]))]
            server_options.append(("Timestamp", (SERVER_TS, CLIENT_TS + 1)))
        if "SAckOK" in negotiated:
            server_options.append(("SAckOK", b""))
        if "WScale" in negotiated:
            # The proxy must advertise the window scale of the server.
            server_options.append(("WScale", negotiated["WScale"]))
        await self.send_client(
            TCP(flags="A", seq=self.client_seq, ack=self.proxy_seq, options=ack_options)
        )
        syn = await self.receive_server()
        # Linux relays the cookie ISN in the SYN ack_seq with ACK clear.
        _assert_segment(syn, "S", seq, cookie.seq)
        if expected_mss is not None:
            assert dict(syn.options)["MSS"] == expected_mss
        assert ("SAckOK" in dict(syn.options)) == ("SAckOK" in negotiated)
        if "WScale" in negotiated:
            assert dict(syn.options)["WScale"] == dict(options)["WScale"]
        if before_synack:
            await before_synack()
        await self.send_server(
            TCP(flags="SA", seq=backend_seq, ack=self.client_seq, options=server_options)
        )
        _assert_segment(await self.receive_server(), "A", self.client_seq, backend_seq + 1)
        update = await self.receive_client()
        _assert_segment(update, "A", self.proxy_seq, self.client_seq)
        # Linux scales the server window only by the shift of the server.
        assert update.window == TCP().window >> negotiated.get("WScale", 0)
        return cookie

    async def reset(self):
        await self.send_client(TCP(flags="RA", seq=self.client_seq, ack=self.proxy_seq))
        rst = await self.receive_server()
        assert rst is not None and str(rst.flags) == "RA"

    async def wait_for_tuple(self, state):
        # Probe before collecting metrics. Never flush the gateway's conntrack table.
        async with asyncio.timeout(conntrack_timeout(state) + 5):
            while True:
                await self.send_client(TCP(flags="S", seq=42))
                reply = await self.receive_client()
                if reply is not None:
                    assert str(reply.flags) == "SA" and reply.ack == 43
                    return
                await asyncio.sleep(1)


@asynccontextmanager
async def tcp_endpoint(namespace, address, family, logger):
    # The socket stays in its network namespace after we switch back.
    async with Netns(namespace, logger):
        endpoint = socket.socket(family, socket.SOCK_STREAM)
    with endpoint:
        endpoint.setblocking(False)
        endpoint.bind(address)
        yield endpoint


async def check_closed(client, server):
    # Linux moves TIME_WAIT to a separate socket. Both original sockets
    # should reach TCP_CLOSE (tcp_info.tcpi_state), including the peer
    # waiting for the final ACK in LAST_ACK.
    tcp_close = 7
    for endpoint in (client, server):
        for _ in range(100):
            state = endpoint.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 1)[0]
            if state == tcp_close:
                break
            await asyncio.sleep(0.01)
        assert state == tcp_close, f"TCP state {state} after FIN exchange on {endpoint}"


@pytest.mark.parametrize("wire", [0], indirect=True)
async def test_normal_connection_under_invalid_cookie_acks(
    synproxy, wire, ip_version, config, metric_analyzer
):
    """Reject invalid cookies while a real client connects, exchanges data and closes."""
    family = socket.AF_INET if ip_version == "ip4" else socket.AF_INET6
    client_address = (wire.client_ip, wire.port)
    wire.port = proxy_port(config, 1)
    server_address = (wire.server_ip, wire.server_port)
    loop = asyncio.get_running_loop()
    phase = asyncio.Barrier(2)
    attempts = 4

    async def invalid_acks():
        for seq in range(1000, 1000 + attempts):
            reply = await wire.challenge(seq)
            await wire.invalid_ack(reply)
            await phase.wait()

    async def transfer(sender, receiver, data):
        await loop.sock_sendall(sender, data)
        received = b""
        while len(received) < len(data):
            chunk = await loop.sock_recv(receiver, len(data) - len(received))
            assert chunk, "Unexpected EOF"
            received += chunk
        assert received == data

    expected = PrometheusMetricsDiff(
        xfw_synproxy_generated_packets=attempts + 1,
        xfw_synproxy_received_packets=1,
        xfw_synproxy_failed_packets=attempts,
        xfw_synproxy_failed_bytes=attempts * (54 if ip_version == "ip4" else 74),
    )
    async with (
        tcp_endpoint(config.backend_namespace, server_address, family, synproxy.logger) as listener,
        tcp_endpoint(config.client_namespace, client_address, family, synproxy.logger) as client,
        metric_analyzer.expected_metrics_diff(synproxy, expected),
        asyncio.timeout(10),
        asyncio.TaskGroup() as tasks,
    ):
        listener.listen(1)
        # One rejection before connecting, then one alongside each phase
        # of the legitimate flow. Avoid timing assumptions about the host.
        tasks.create_task(invalid_acks())
        await phase.wait()
        await loop.sock_connect(client, server_address)
        server, peer = await loop.sock_accept(listener)
        with server:
            assert peer[:2] == client.getsockname()[:2]
            await phase.wait()
            await transfer(client, server, b"ping")
            await transfer(server, client, b"pong")
            await phase.wait()
            client.shutdown(socket.SHUT_WR)
            assert await loop.sock_recv(server, 1) == b""
            server.shutdown(socket.SHUT_WR)
            assert await loop.sock_recv(client, 1) == b""
            await phase.wait()
            await check_closed(client, server)

        # Even a backend SYN for the invalid tuple would indicate a leak.
        assert await wire.receive_server(timeout=0.1) is None


def _assert_segment(tcp, flags, seq, ack):
    assert tcp is not None
    assert str(tcp.flags) == flags
    assert tcp.seq == seq & 0xFFFFFFFF
    assert tcp.ack == ack & 0xFFFFFFFF


@pytest.mark.parametrize("wire", [2], indirect=True)
async def test_sack_translation(wire, synproxy):
    await synproxy.rules_patch("xfw { tcp_flow_filter; }")
    options = [
        ("MSS", 1460),
        ("NOP", None),
        ("WScale", 6),
        ("SAckOK", b""),
        ("Timestamp", (CLIENT_TS, 0)),
    ]
    cookie = await wire.connect(seq=10000, backend_seq=20000, options=options)
    assert ("SAckOK", b"") in cookie.options
    cookie_ts = dict(cookie.options)["Timestamp"][0]

    # Leave a four-byte hole. The cumulative ACK stays at the first missing
    # byte while the SACK block covers only the out-of-order data.
    ts = [("Timestamp", (SERVER_TS + 1, CLIENT_TS + 1))]
    await wire.send_server(TCP(flags="PA", seq=20005, ack=10001, options=ts) / b"pong")
    data = await wire.receive_client()
    _assert_segment(data, "PA", cookie.seq + 5, 10001)
    assert bytes(data.payload) == b"pong"
    assert dict(data.options)["Timestamp"] == ((cookie_ts + 1) & 0xFFFFFFFF, CLIENT_TS + 1)

    block = (data.seq, (data.seq + len(data.payload)) & 0xFFFFFFFF)
    options = [("Timestamp", (CLIENT_TS + 2, cookie_ts)), ("SAck", block)]
    await wire.send_client(
        TCP(flags="A", seq=10001, ack=(cookie.seq + 1) & 0xFFFFFFFF, options=options)
    )
    ack = await wire.receive_server()
    _assert_segment(ack, "A", 10001, 20001)
    assert dict(ack.options)["SAck"] == (20005, 20009)
    assert dict(ack.options)["Timestamp"] == (CLIENT_TS + 2, SERVER_TS)
    await wire.reset()


async def _close_connection(wire, termination, client, backend, proxy):
    if termination == "client-rst":
        await wire.send_client(TCP(flags="RA", seq=client, ack=proxy))
        _assert_segment(await wire.receive_server(), "RA", client, backend)
    elif termination == "server-rst":
        await wire.send_server(TCP(flags="RA", seq=backend, ack=client))
        _assert_segment(await wire.receive_client(), "RA", proxy, client)
    else:
        await wire.send_client(TCP(flags="FA", seq=client, ack=proxy))
        _assert_segment(await wire.receive_server(), "FA", client, backend)
        # The old flow is only half closed. A new ISN cannot distinguish
        # another connection with the same tuple or interrupt this close.
        await wire.send_client(TCP(flags="S", seq=client + 100))
        assert await wire.receive_client() is None
        assert await wire.receive_server() is None
        await wire.send_server(TCP(flags="A", seq=backend, ack=client + 1))
        _assert_segment(await wire.receive_client(), "A", proxy, client + 1)
        await wire.send_server(TCP(flags="FA", seq=backend, ack=client + 1))
        _assert_segment(await wire.receive_client(), "FA", proxy, client + 1)
        await wire.send_client(TCP(flags="A", seq=client + 1, ack=(proxy + 1) & 0xFFFFFFFF))
        _assert_segment(await wire.receive_server(), "A", client + 1, backend + 1)


@pytest.mark.long
@pytest.mark.parametrize(
    ("termination", "wire"), [("client-rst", 3), ("server-rst", 4), ("fin", 2)], indirect=["wire"]
)
async def test_reconnect_after_close(wire, synproxy, metric_analyzer, ip_version, termination):
    seq = 10000
    # Offer opposite MSS extremes on the two connections. Linux recovers
    # the lowest and highest entry in its per-family SYN cookie MSS table.
    cookie = await wire.connect(
        seq=seq,
        backend_seq=20000,
        options=[("MSS", 1)],
        expected_mss=536 if wire.ip is IP else 1220,
    )
    await _close_connection(wire, termination, seq + 1, 20001, (cookie.seq + 1) & 0xFFFFFFFF)

    # Conntrack still owns this tuple. xFW must neither challenge the SYN
    # nor forward it to the backend until the old connection expires.
    expected = PrometheusMetricsDiff(
        xfw_synproxy_generated_packets=0,
        xfw_synproxy_received_packets=0,
        xfw_synproxy_failed_packets=1,
        xfw_synproxy_failed_bytes=58 if ip_version == "ip4" else 78,
    )
    async with metric_analyzer.expected_metrics_diff(synproxy, expected):
        await wire.send_client(TCP(flags="S", seq=seq, options=[("MSS", 1460)]))
        assert await wire.receive_client() is None
        assert await wire.receive_server() is None

    await asyncio.sleep(conntrack_timeout("time_wait" if termination == "fin" else "close") + 1)

    # Reuse the client ISN but change the backend ISN. Both data and its
    # ACK must use the new sequence offset even if the cookie repeats.
    expected = PrometheusMetricsDiff(
        xfw_synproxy_generated_packets=1,
        xfw_synproxy_received_packets=1,
        xfw_synproxy_failed_packets=0,
        xfw_synproxy_failed_bytes=0,
    )
    async with metric_analyzer.expected_metrics_diff(synproxy, expected):
        cookie = await wire.connect(
            seq=seq,
            backend_seq=30000,
            options=[("MSS", 65535)],
            expected_mss=1460 if wire.ip is IP else 8940,
        )
        await wire.send_server(TCP(flags="PA", seq=30001, ack=seq + 1) / b"pong")
        data = await wire.receive_client()
        _assert_segment(data, "PA", cookie.seq + 1, seq + 1)
        assert bytes(data.payload) == b"pong"
        await wire.send_client(TCP(flags="A", seq=seq + 1, ack=(cookie.seq + 5) & 0xFFFFFFFF))
        _assert_segment(await wire.receive_server(), "A", seq + 1, 30005)
        await wire.send_client(TCP(flags="R", seq=seq + 1))
        rst = await wire.receive_server()
        assert rst is not None and str(rst.flags) == "R"


async def test_synack_options(wire, synproxy, metric_analyzer):
    """Check what fits in the received SYN and what Linux can recover from TS."""
    mss = ("MSS", 536 if wire.ip is IP else 1220)
    ts = ("Timestamp", (CLIENT_TS, 0))
    zero_ts = ("Timestamp", (0, 0))
    sack = ("SAckOK", b"")
    ws = ("WScale", 7)
    nop = ("NOP", None)
    offer = ("MSS", 1460)
    # The low six TS bits encode the client's window shift (15 if absent),
    # SACK permission and ECN. The proxy advertises its own shift of 7.
    cases = [
        # Offered options, SYN flags, expected options before TS, TS bits.
        ([], "S", [], None),
        ([offer, sack, ws], "SEC", [mss], None),
        ([offer, ts], "S", [mss, nop, nop], 15),
        ([offer, sack, ts], "S", [mss, sack], 15 | 16),
        ([ws, ts], "S", [mss, nop, nop], 15),
        ([offer, ws, ts], "S", [mss, nop, ws, nop, nop], 7),
        ([offer, ("WScale", 0), sack, zero_ts], "S", [mss, nop, ws, sack], 16),
        ([offer, ("WScale", 255), sack, ts], "SEC", [mss, nop, ws, sack], 14 | 16 | 32),
        ([offer, sack, ts], "SE", [mss, sack], 15 | 16),
        ([offer, sack, ts], "SC", [mss, sack], 15 | 16),
    ]
    expected = PrometheusMetricsDiff(
        xfw_synproxy_generated_packets=len(cases),
        xfw_synproxy_received_packets=0,
        xfw_synproxy_failed_packets=0,
        xfw_synproxy_failed_bytes=0,
    )
    async with metric_analyzer.expected_metrics_diff(synproxy, expected):
        for seq, (options, flags, prefix, bits) in enumerate(cases):
            reply = await wire.challenge(seq, options, flags)
            assert bool(reply.flags.E) == bool(bits and bits & 32), options
            if bits is None:
                assert reply.options == prefix, options
            else:
                assert reply.options[:-1] == prefix, options
                value, echo = dict(reply.options)["Timestamp"]
                assert echo == dict(options)["Timestamp"][0]
                assert value & 63 == bits, options
        assert await wire.receive_server() is None


@pytest.mark.parametrize("wire", [2], indirect=True)
async def test_window_scale(wire, synproxy):
    """Advertise the configured window scale of the protected servers."""
    options = [("MSS", 1460), ("NOP", None), ("WScale", 6), ("Timestamp", (CLIENT_TS, 0))]

    async def advertised(seq):
        return dict((await wire.challenge(seq, options)).options)["WScale"]

    assert await advertised(10000) == 7
    for seq, wscale in ((11000, 0), (12000, 14)):
        await synproxy.rules_patch(f"xfw {{ tcp_synproxy wscale={wscale}; }}")
        assert await advertised(seq) == wscale
    # The rule replaces the previous one, so a missing attribute is the default.
    await synproxy.rules_patch("xfw { tcp_synproxy; }")
    assert await advertised(13000) == 7

    await synproxy.rules_patch("xfw { tcp_synproxy wscale=9; }")
    # A patch omitting tcp_synproxy must preserve the configured scale.
    await synproxy.rules_patch("xfw { tcp_flow_filter; }")
    cookie = await wire.connect(seq=14000, backend_seq=20000, options=options)
    assert dict(cookie.options)["WScale"] == 9
    await wire.reset()


async def test_invalid_syns(wire, synproxy, metric_analyzer):
    # Use a four-byte option area with deliberately inconsistent option
    # lengths. Scapy still computes a valid checksum for the whole SYN.
    malformed = [
        b"\x03\x02\x00\x00",  # short WS
        b"\x04\x03\x00\x00",  # long SACK Permitted
        b"\x08\x04\x00\x00",  # short timestamp
        b"\x02\x01\x00\x00",  # length smaller than the kind and length fields
        b"\x02\x05\x00\x00",  # extends past the TCP header
    ]
    packets = [(TCP(flags="S", dataofs=6) / raw, None) for raw in malformed]
    packets.extend([(TCP(flags="S") / b"data", None), (TCP(flags="S"), TCP)])
    if wire.ip is IP:
        packets.append((TCP(flags="S"), IP))
    header_bytes = 34 if wire.ip is IP else 54
    expected = PrometheusMetricsDiff(
        xfw_synproxy_generated_packets=0,
        xfw_synproxy_received_packets=0,
        xfw_synproxy_failed_packets=len(packets),
        xfw_synproxy_failed_bytes=sum(header_bytes + len(tcp) for tcp, _ in packets),
    )
    async with metric_analyzer.expected_metrics_diff(synproxy, expected):
        for tcp, corrupt in packets:
            await wire.send_client(tcp, corrupt)
        assert await wire.receive_client() is None
        assert await wire.receive_server() is None


async def test_syn_padding_is_not_payload(wire, synproxy, metric_analyzer):
    """The anomaly filter must not take Ethernet padding for TCP data."""
    await synproxy.rules_patch("xfw { tcp_anomaly_filter syn_with_payload; }")
    expected = PrometheusMetricsDiff(
        xfw_synproxy_generated_packets=1,
        xfw_synproxy_failed_packets=0,
        xfw_synproxy_failed_bytes=0,
    )
    async with metric_analyzer.expected_metrics_diff(synproxy, expected):
        # An IPv4 SYN with only MSS is two bytes shorter than the minimum frame.
        await wire.challenge(10000, trailer=bytes(2))
        # The filter drops real data before the proxy can count a failure.
        await wire.send_client(TCP(flags="S", seq=11000, options=[("MSS", 1460)]) / b"x")
        assert await wire.receive_client() is None
        assert await wire.receive_server() is None


@pytest.mark.clickhouse
async def test_invalid_cookie_incident(wire, synproxy, metric_analyzer, clickhouse_client):
    ip = f"::ffff:{wire.client_ip}" if wire.ip is IP else wire.client_ip
    size = 54 if wire.ip is IP else 74
    cookie = await wire.challenge(10000)
    expected = PrometheusMetricsDiff(
        xfw_synproxy_received_packets=0,
        xfw_synproxy_failed_packets=1,
        xfw_synproxy_failed_bytes=size,
    )
    async with (
        metric_analyzer.track_clickhouse_metric(
            clickhouse_client,
            ip_to_search=ipaddress.IPv6Address(ip),
            expected_bit=ClickhouseSingleMetric.blocked_by_tcp_synproxy,
            expected_packets=1,
            expected_bytes=size,
        ),
        metric_analyzer.expected_metrics_diff(synproxy, expected),
    ):
        await wire.invalid_ack(cookie)
        assert await wire.receive_server() is None


async def test_syn_rate_limit_precedes_proxy(wire, synproxy, metric_analyzer):
    size = 58 if wire.ip is IP else 78
    await synproxy.rules_patch(
        f"xfw {{ ratelimit=test pps=1 bps={size}; tcp_flags syn : ratelimit=test; }}"
    )
    expected = PrometheusMetricsDiff(
        xfw_syn_packets=2,
        xfw_synproxy_generated_packets=1,
        xfw_synproxy_generated_bytes=size,
        xfw_synproxy_failed_packets=0,
        xfw_synproxy_failed_bytes=0,
    )
    async with metric_analyzer.expected_metrics_diff(synproxy, expected):
        await wire.challenge(10000)
        await wire.send_client(TCP(flags="S", seq=11000, options=[("MSS", 1460)]))
        assert await wire.receive_client() is None
        assert await wire.receive_server() is None


@pytest.mark.parametrize("wire", [4], indirect=True)
async def test_src_precedes_proxy(wire, synproxy, ip_version, metric_analyzer):
    expected = PrometheusMetricsDiff(
        xfw_src_ip_allowed_packets=1,
        xfw_synproxy_generated_packets=0,
        xfw_synproxy_failed_packets=0,
        xfw_synproxy_failed_bytes=0,
    )
    async with metric_analyzer.expected_metrics_diff(synproxy, expected):
        for action in ("block", "allow"):
            await synproxy.rules_set(
                f"xfw {{ tcp_synproxy; src {ip_version}.tcp : {action} {{ {wire.client_ip} }} }}"
            )
            await wire.send_client(TCP(flags="S", seq=10000))
            assert await wire.receive_client() is None
            if action == "block":
                assert await wire.receive_server() is None
            else:
                _assert_segment(await wire.receive_server(), "S", 10000, 0)
                await wire.send_server(TCP(flags="RA", seq=0, ack=10001))
                _assert_segment(await wire.receive_client(), "RA", 0, 10001)


@pytest.mark.parametrize("wire", [3], indirect=True)
async def test_patch_during_handshake(synproxy, wire, metric_analyzer):
    # A patch omitting tcp_synproxy must preserve the running rule.
    await synproxy.rules_patch("xfw { tcp_anomaly_filter syn_with_payload; }")
    expected = PrometheusMetricsDiff(
        xfw_synproxy_generated_packets=1,
        xfw_synproxy_received_packets=1,
        xfw_synproxy_failed_packets=0,
        xfw_synproxy_failed_bytes=0,
    )
    async with metric_analyzer.expected_metrics_diff(synproxy, expected):
        cookie = await wire.challenge(10000)
        await synproxy.rules_patch("xfw { tcp_synproxy/del; }")

        # New SYNs go directly to the server even while the outstanding
        # cookie is valid. Reset this half-open flow from the server.
        wire.port += 1
        try:
            await wire.send_client(TCP(flags="S", seq=11000, options=[("MSS", 1460)]))
            _assert_segment(await wire.receive_server(), "S", 11000, 0)
            assert await wire.receive_client() is None
            await wire.send_server(TCP(flags="RA", seq=0, ack=11001))
            _assert_segment(await wire.receive_client(), "RA", 0, 11001)
        finally:
            wire.port -= 1

        # The old cookie still completes the proxied handshake.
        await wire.connect(seq=10000, backend_seq=20000, cookie=cookie)
        await wire.reset()


@pytest.mark.parametrize("wire", [3], indirect=True)
async def test_duplicate_syn_during_server_handshake(wire, synproxy, metric_analyzer):
    """A repeated SYN must not replace the cookie ISN saved by Linux SYNPROXY."""
    seq = 10000

    async def duplicate_syn():
        expected = PrometheusMetricsDiff(
            xfw_synproxy_generated_packets=0,
            xfw_synproxy_received_packets=0,
            xfw_synproxy_failed_packets=1,
            xfw_synproxy_failed_bytes=58 if wire.ip is IP else 78,
        )
        async with metric_analyzer.expected_metrics_diff(synproxy, expected):
            await wire.send_client(TCP(flags="S", seq=seq, options=[("MSS", 1460)]))
            assert await wire.receive_client() is None
            assert await wire.receive_server() is None

    # The server has not answered the SYN of the proxy yet.
    cookie = await wire.connect(seq=seq, backend_seq=20000, before_synack=duplicate_syn)

    # Linux still translates the server data to the acknowledged cookie.
    await wire.send_server(TCP(flags="PA", seq=20001, ack=seq + 1) / b"pong")
    data = await wire.receive_client()
    _assert_segment(data, "PA", cookie.seq + 1, seq + 1)
    assert bytes(data.payload) == b"pong"
    await wire.reset()


@pytest.mark.parametrize("wire", [4], indirect=True)
async def test_flow_filter_ack(wire, synproxy, metric_analyzer):
    """A valid cookie ACK adds the flow, whose ACKs pass until it is reset."""
    await synproxy.rules_patch("xfw { tcp_flow_filter; }")
    cookie = await wire.challenge(10000)
    expected = PrometheusMetricsDiff(
        xfw_synproxy_generated_packets=0,
        xfw_synproxy_received_packets=1,
        xfw_synproxy_failed_packets=1,
        xfw_synproxy_failed_bytes=54 if wire.ip is IP else 74,
    )
    async with metric_analyzer.expected_metrics_diff(synproxy, expected):
        # Neither a flow nor a connection exists: the cookie decides.
        await wire.invalid_ack(cookie)
        assert await wire.receive_server() is None
        await wire.connect(seq=10000, backend_seq=20000, cookie=cookie)

        # The valid cookie ACK added the flow. Its ACKs are not cookies.
        ack = TCP(flags="A", seq=wire.client_seq, ack=wire.proxy_seq)
        await wire.send_client(ack.copy())
        _assert_segment(await wire.receive_server(), "A", 10001, 20001)

        # The reset removes the flow, so the same ACK is unknown again.
        await wire.reset()
        await wire.send_client(ack.copy())
        assert await wire.receive_server() is None


async def test_evaluation_rejected_while_active_or_retiring(synproxy):
    with pytest.raises(ValueError, match="SYN proxy is not allowed in evaluation mode"):
        await synproxy.rules_patch("xfw { evaluation_mode; }")

    # A full replacement omitting the proxy starts retirement. The manager
    # must keep enforcing outstanding challenges until cleanup has finished.
    await synproxy.rules_set("xfw {}")
    with pytest.raises(ValueError, match="finish retirement cleanup"):
        await synproxy.rules_patch("xfw { evaluation_mode; }")


async def _handoff_objects(synproxy):
    code, output, error = await run_cmd("nft -j list table inet xfw_synproxy", synproxy.logger)
    assert not code, error
    return {
        obj["name"]: obj
        for entry in json.loads(output)["nftables"]
        for kind, obj in entry.items()
        if kind in ("chain", "set")
    }


@pytest.mark.long
async def test_retirement_cleanup(synproxy):
    state = Path("/run/tempesta/xfw/synproxy/state.json")
    loose = Path("/proc/sys/net/netfilter/nf_conntrack_tcp_loose")
    original = int(json.loads(state.read_text())["old_loose"])
    assert int(loose.read_text()) == 0
    objects = await _handoff_objects(synproxy)
    assert objects["local_ack"]["hook"] == "input"
    assert objects["ack"]["hook"] == "forward"
    assert objects["handoff_iif"]["elem"]

    await synproxy.rules_set("xfw {}")
    assert (await _handoff_objects(synproxy))["handoff_iif"]["elem"]

    # nftables expires the interfaces after the 120-second cookie grace
    # period even when no new configuration arrives.
    await asyncio.sleep(121)
    assert not (await _handoff_objects(synproxy))["handoff_iif"].get("elem")
    assert int(loose.read_text()) == 0

    # The next update removes the dormant hooks and restores the original
    # sysctl. Keep the named object for translation on established flows.
    await synproxy.rules_reset()
    assert not await _handoff_objects(synproxy)
    assert not state.exists()
    assert int(loose.read_text()) == original
    code, _, error = await run_cmd("nft list synproxy inet xfw_synproxy handoff", synproxy.logger)
    assert not code, error
    await synproxy.rules_set("xfw { evaluation_mode; }")
