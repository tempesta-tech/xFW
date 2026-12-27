# SPDX-FileCopyrightText: (c) 2026 Tempesta Technologies, Inc.
# SPDX-License-Identifier: GPL-2.0-or-later

import asyncio
import random
from typing import AsyncGenerator

import pytest
from scapy.layers.inet import TCP

from framework.asyn import (
    TcpIpV4RawClient,
    TcpIpV6RawClient,
    TcpRawClient,
    TcpRawServer,
)
from framework.fabrics import client_fabric
from framework.metrics import PrometheusMetricsDiff
from framework.xfw import XFW, XfwMode

pytestmark = pytest.mark.usefixtures("xfw_scrubbing")


class TcpRawSynDropClient(TcpRawClient):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.stop_receive = False


class TcpRawSynDropIpv4Client(TcpRawSynDropClient, TcpIpV4RawClient):
    def __init__(self, *args, **kwargs):
        TcpRawSynDropClient.__init__(self, *args, **kwargs)
        TcpIpV4RawClient.__init__(self, *args, **kwargs)


class TcpRawSynDropIpv6Client(TcpRawSynDropClient, TcpIpV6RawClient):
    def __init__(self, *args, **kwargs):
        TcpRawSynDropClient.__init__(self, *args, **kwargs)
        TcpIpV6RawClient.__init__(self, *args, **kwargs)


@pytest.fixture
async def tcp_ip4_raw_syn_drop_client(
    xfw_mode, config, logging_level: int
) -> AsyncGenerator[TcpRawSynDropIpv4Client, None]:
    client = client_fabric(
        xfw_mode=xfw_mode,
        logging_level=logging_level,
        config=config,
        local_class=TcpRawSynDropIpv4Client,
    )
    client.auto_ack_seq = False
    client.filter_packets = False

    await client.start()
    yield client
    await client.stop()


@pytest.fixture
async def tcp_ip6_raw_syn_drop_client(
    xfw_mode, config, logging_level
) -> AsyncGenerator[TcpRawSynDropIpv6Client, None]:
    client = client_fabric(
        xfw_mode=xfw_mode,
        logging_level=logging_level,
        config=config,
        local_class=TcpRawSynDropIpv6Client,
    )
    client.auto_ack_seq = False
    client.filter_packets = False

    await client.start()
    yield client
    await client.stop()


@pytest.fixture
def tcp_syn_drop_client(request, ip_version, veth_cpu_affinity) -> TcpRawSynDropClient:
    # SYN drop keeps per-CPU state, so retries must reach the CPU that saw the first SYN.
    return request.getfixturevalue(f"tcp_{ip_version}_raw_syn_drop_client")


async def expect_synack(client: TcpRawClient, server: TcpRawServer):
    request = await server.receive_packet()

    assert request is not None, "Expected SYN from client side, got no reply"
    assert server.has_flag(request, "S"), f"Unexpected reply flags={request.flags}, expected S"

    await server.send_packet(TCP(flags="SA"))

    response = await client.receive_packet()

    assert response is not None, "Expected SYN-ACK from server side, got no reply"
    assert client.has_flag(response, "SA"), f"Unexpected reply flags={response.flags}, expected SA"

    return response


def syn_packet(seq: int) -> TCP:
    return TCP(
        flags="S",
        seq=seq,
        window=64240,
        options=(("MSS", 1460),),
    )


async def complete_initial_syn_validation(
    client: TcpRawClient,
    server: TcpRawServer,
    packet: TCP,
    min_delay: int,
):
    # First SYN starts validation and must be dropped.
    await client.send_packet(packet)
    assert await server.receive_block()

    # Valid retransmission promotes stage 1 -> stage 2 and is passed.
    await asyncio.sleep(min_delay / 1000 + 0.2)

    await client.send_packet(packet)
    received = await server.receive_packet()

    assert received is not None
    assert server.has_flag(received, "S")


async def test_syn_drop_deleted_by_patch(
    xfw: XFW,
    tcp_raw_server: TcpRawServer,
    tcp_syn_drop_client: TcpRawClient,
    start_tcp_raw_server_and_raw_clients,
):
    await xfw.rules_set("xfw { tcp_syn_drop retry_count=3; }")

    seq = random.randrange(1, 2**31)
    await tcp_syn_drop_client.send_packet(syn_packet(seq))
    await tcp_raw_server.receive_block()

    await xfw.rules_patch("xfw { tcp_syn_drop/del; }")

    # A new sequence number must pass without retransmission validation.
    await tcp_syn_drop_client.send_packet(syn_packet(seq + 1))
    await expect_synack(tcp_syn_drop_client, tcp_raw_server)


async def test_second_syn_before_min_delay_blocks_tuple(
    xfw: XFW,
    tcp_raw_server: TcpRawServer,
    tcp_syn_drop_client: TcpRawClient,
    start_tcp_raw_server_and_raw_clients,
):
    min_delay = 1000
    max_delay = 5000
    seq = random.randrange(1, 2**31)

    await xfw.rules_set(
        "xfw { "
        "tcp_syn_drop "
        f"min_delay={min_delay} "
        f"max_delay={max_delay} "
        f"retry_count=3 "
        f"block_timeout=0; "
        "}"
    )

    packet = syn_packet(seq)

    # Measure from the first send. Waiting for the drop can consume part of
    # min_delay while the raw socket filters unrelated packets.
    loop = asyncio.get_running_loop()
    retry_at = loop.time() + min_delay / 1000 - 0.2
    await tcp_syn_drop_client.send_packet(packet)
    assert await tcp_raw_server.receive_block()

    await asyncio.sleep(max(0, retry_at - loop.time()))
    await tcp_syn_drop_client.send_packet(packet)
    assert await tcp_raw_server.receive_block()

    #
    # The early retransmission permanently poisons the stage 1 entry.
    # Even after entering the otherwise valid window it must stay blocked.
    #
    await asyncio.sleep(min_delay / 1000 + 0.2)

    await tcp_syn_drop_client.send_packet(packet)
    assert await tcp_raw_server.receive_block()


async def test_second_syn_after_max_delay_blocks_tuple(
    xfw: XFW,
    tcp_raw_server: TcpRawServer,
    tcp_syn_drop_client: TcpRawClient,
    start_tcp_raw_server_and_raw_clients,
):
    min_delay = 1000
    max_delay = 2000
    seq = random.randrange(1, 2**31)

    await xfw.rules_set(
        "xfw { "
        "tcp_syn_drop "
        f"min_delay={min_delay} "
        f"max_delay={max_delay} "
        f"retry_count=3 "
        f"block_timeout=0; "
        "}"
    )

    packet = syn_packet(seq)

    await tcp_syn_drop_client.send_packet(packet)
    assert await tcp_raw_server.receive_block()

    # Intentionally miss the initial retransmission window.
    await asyncio.sleep(max_delay / 1000 + 0.2)

    await tcp_syn_drop_client.send_packet(packet)
    assert await tcp_raw_server.receive_block()

    #
    # The later retransmission permanently poisons the stage 1 entry.
    # Even after entering the otherwise valid window it must stay blocked.
    #
    await asyncio.sleep(min_delay / 1000 + 0.2)

    await tcp_syn_drop_client.send_packet(packet)
    assert await tcp_raw_server.receive_block()


async def test_retry_count_blocks_following_syns(
    xfw: XFW,
    tcp_syn_drop_client: TcpRawClient,
    tcp_raw_server: TcpRawServer,
    start_tcp_raw_server_and_raw_clients,
):
    min_delay = 1000
    max_delay = 3000
    retry_count = 3
    seq = random.randrange(1, 2**31)

    await xfw.rules_set(
        "xfw { "
        "tcp_syn_drop "
        f"min_delay={min_delay} "
        f"max_delay={max_delay} "
        f"retry_count={retry_count} "
        f"block_timeout=0; "
        "}"
    )

    packet = syn_packet(seq)
    await complete_initial_syn_validation(tcp_syn_drop_client, tcp_raw_server, packet, min_delay)

    #
    # retry_count valid retransmissions must be passed upstream.
    #
    # The first retransmission promotes the tuple from the stage 1
    # map to the stage 2 map. The SYN which reaches retry_count is
    # still passed upstream.
    #
    for _ in range(retry_count - 1):
        await asyncio.sleep(min_delay / 1000 + 0.2)

        await tcp_syn_drop_client.send_packet(packet)

        received = await tcp_raw_server.receive_packet()
        assert received is not None
        assert tcp_raw_server.has_flag(received, "S")
        assert not tcp_raw_server.has_flag(received, "A")

    #
    # retry_count has been reached. The next timing-valid SYN is dropped
    # and blocks the tuple indefinitely because block_timeout=0.
    #
    await asyncio.sleep(min_delay / 1000 + 0.2)

    await tcp_syn_drop_client.send_packet(packet)
    assert await tcp_raw_server.receive_block()


async def test_finite_block_timeout_restarts_validation(
    xfw: XFW,
    tcp_syn_drop_client: TcpRawClient,
    tcp_raw_server: TcpRawServer,
    start_tcp_raw_server_and_raw_clients,
):
    min_delay = 1000
    max_delay = 5000
    retry_count = 2
    block_timeout = 1000
    seq = random.randrange(1, 2**31)

    await xfw.rules_set(
        "xfw { "
        "tcp_syn_drop "
        f"min_delay={min_delay} "
        f"max_delay={max_delay} "
        f"retry_count={retry_count} "
        f"block_timeout={block_timeout}; "
        "}"
    )

    packet = syn_packet(seq)
    await complete_initial_syn_validation(tcp_syn_drop_client, tcp_raw_server, packet, min_delay)

    #
    # The second valid retransmission reaches retry_count=2 and still
    # passes upstream. The block starts on the next timing-valid SYN.
    #
    await asyncio.sleep(min_delay / 1000 + 0.2)
    await tcp_syn_drop_client.send_packet(packet)
    received = await tcp_raw_server.receive_packet()
    assert received is not None
    assert tcp_raw_server.has_flag(received, "S")

    #
    # The next timing-valid SYN starts the finite block. Sending it before
    # min_delay would permanently block the tuple instead.
    #
    await asyncio.sleep(min_delay / 1000 + 0.2)

    await tcp_syn_drop_client.send_packet(packet)
    assert await tcp_raw_server.receive_block()

    # While the finite block is active, following SYNs must be dropped.
    await asyncio.sleep(0.2)
    await tcp_syn_drop_client.send_packet(packet)
    assert await tcp_raw_server.receive_block()

    #
    # Wait until the finite block expires.
    #
    await asyncio.sleep(block_timeout / 1000 + 0.2)

    #
    # Expiration does not immediately make the tuple trusted again.
    # This SYN starts a new validation cycle:
    #
    #     stage 2 entry -> delete
    #     stage 1 entry -> create
    #     current SYN -> DROP
    #
    await tcp_syn_drop_client.send_packet(packet)
    assert await tcp_raw_server.receive_block()

    #
    # A retransmission inside the new validation window must now be
    # promoted from stage 1 to stage 2 and passed upstream.
    #
    await asyncio.sleep(min_delay / 1000 + 0.2)

    await tcp_syn_drop_client.send_packet(packet)

    received = await tcp_raw_server.receive_packet()
    assert received is not None
    assert tcp_raw_server.has_flag(received, "S")


async def test_retry_max_delay_exponential_backoff(
    xfw: XFW,
    tcp_syn_drop_client: TcpRawClient,
    tcp_raw_server: TcpRawServer,
    start_tcp_raw_server_and_raw_clients,
):
    min_delay = 500
    max_delay = 1000
    seq = random.randrange(1, 2**31)

    await xfw.rules_set(
        "xfw { "
        "tcp_syn_drop "
        f"min_delay={min_delay} "
        f"max_delay={max_delay} "
        f"retry_count=5 "
        f"block_timeout=0; "
        "}"
    )

    packet = syn_packet(seq)
    await complete_initial_syn_validation(tcp_syn_drop_client, tcp_raw_server, packet, min_delay)

    #
    # The first SYN already promoted the tuple and doubles max_delay.
    #
    await asyncio.sleep(min_delay / 1000 + 0.1)

    #
    # max_delay is now 2000 ms.
    #
    # Wait 1200 ms: this would be outside the original 1000 ms window,
    # but must still be accepted after exponential backoff.
    #
    await asyncio.sleep(1.2)

    await tcp_syn_drop_client.send_packet(packet)

    received = await tcp_raw_server.receive_packet()
    assert received is not None
    assert tcp_raw_server.has_flag(received, "S")


async def test_dst_rules_with_tcp_syn_drop_enabled(
    xfw: XFW,
    ip_version: str,
    tcp_syn_drop_client: TcpRawClient,
    tcp_raw_server: TcpRawServer,
    start_tcp_raw_server_and_raw_clients,
):
    min_delay = 1000
    max_delay = 5000
    seq = random.randrange(1, 2**31)

    await xfw.rules_set(f"""
        xfw {{
            defaults {{ dst: allow; }}

            tcp_syn_drop
                min_delay={min_delay}
                max_delay={max_delay}
                retry_count=3
                block_timeout=0;

            dst {ip_version}.tcp : block {{
                {tcp_raw_server.ip_testing}:{tcp_raw_server.port}
            }}
        }}
        """)

    packet = syn_packet(seq)

    # First SYN is dropped by tcp_syn_drop.
    await tcp_syn_drop_client.send_packet(packet)
    assert await tcp_raw_server.receive_block()

    await asyncio.sleep(min_delay / 1000 + 0.2)

    # tcp_syn_drop accepts the retransmission, but dst_filter must
    # still process and block it.
    await tcp_syn_drop_client.send_packet(packet)
    assert await tcp_raw_server.receive_block()


async def test_syn_ratelimit_with_syn_drop(
    xfw: XFW,
    tcp_syn_drop_client: TcpRawClient,
    tcp_raw_server: TcpRawServer,
    start_tcp_raw_server_and_raw_clients,
    metric_analyzer,
):
    min_delay = 1
    max_delay = 5000
    seq = random.randrange(1, 2**31)

    # The sliding window rounds the previous packet count down at rollover.
    # Limit bytes too, so two recent SYNs still leave too little room for a third.
    syn_bytes = 58 if tcp_syn_drop_client.is_ip4 else 78
    await xfw.rules_set(f"""
        xfw {{
            ratelimit=test pps=2 bps={2 * syn_bytes};

            tcp_flags syn : ratelimit=test;

            tcp_syn_drop
                min_delay={min_delay}
                max_delay={max_delay}
                retry_count=3
                block_timeout=0;
        }}
    """)

    packet = syn_packet(seq)
    # In evaluation mode the server sees even rate-limited SYNs. Check that
    # the retransmission never reached the SYN-drop decision counters.
    async with metric_analyzer.expected_metrics_diff(
        xfw,
        PrometheusMetricsDiff(xfw_syn_drop_passed_packets=0, xfw_syn_drop_blocked_packets=0),
    ):
        await tcp_syn_drop_client.send_packet(packet)
        assert await tcp_raw_server.receive_block()

        # Consume the remaining budget with a different stage 1 key.
        await tcp_syn_drop_client.send_packet(syn_packet(seq + 1))
        if xfw.xfw_mode == XfwMode.evaluate:
            filler = await tcp_raw_server.receive_packet()
            assert filler is not None and filler.seq == seq + 1

        await asyncio.sleep(0.005)
        await tcp_syn_drop_client.send_packet(packet)
        assert await tcp_raw_server.receive_block()

    # After the limiter recovers, the original stage 1 key must still be valid.
    await asyncio.sleep(2.0)
    async with metric_analyzer.expected_metrics_diff(
        xfw, PrometheusMetricsDiff(xfw_syn_drop_passed_packets=1)
    ):
        await tcp_syn_drop_client.send_packet(packet)
        received = await tcp_raw_server.receive_packet()
        assert received is not None
        assert received.seq == seq
        assert tcp_raw_server.has_flag(received, "S")


async def test_syn_drop_flood_concurrency(
    xfw: XFW,
    tcp_syn_drop_client: TcpRawClient,
    tcp_raw_server: TcpRawServer,
    start_tcp_raw_server_and_raw_clients,
    metric_analyzer,
):
    """
    The test checks the stability of the tcp_syn_drop under SYN flood
    """
    await xfw.rules_set(f"""
        xfw {{
            tcp_syn_drop
                min_delay=1
                max_delay=1000
                retry_count=3
                block_timeout=10;
        }}
    """)

    legit_packets_n = 3
    flood_pps = 100
    flood_duration = 5
    flood_limit = flood_pps * flood_duration
    # Only the three legitimate SYNs should have matching retransmissions.
    sequences = iter(random.sample(range(1, 2**32), flood_limit + legit_packets_n))
    legit_packets = [syn_packet(next(sequences)) for _ in range(legit_packets_n)]

    async def send_single_spoofed_syn():
        await tcp_syn_drop_client.send_packet(syn_packet(next(sequences)))

    async def receive_legit_syns():
        # One reader owns the socket. Evaluation mode also delivers background SYNs.
        pending = {packet.seq for packet in legit_packets}
        while pending:
            received = await tcp_raw_server.receive_packet()
            assert received is not None, f"Missing SYNs with sequence numbers {pending}"
            if received.seq in pending:
                assert received.flags == "S"
                pending.remove(received.seq)

    async with metric_analyzer.expected_metrics_diff(
        xfw=xfw,
        expected_metrics=PrometheusMetricsDiff(
            xfw_syn_packets=[flood_pps + 2 * legit_packets_n, flood_limit + 2 * legit_packets_n],
            xfw_syn_drop_passed_packets=legit_packets_n,
            xfw_passed_downstream_ingress_packets=[legit_packets_n, legit_packets_n * 2],
        ),
    ):
        async with asyncio.TaskGroup() as tasks:
            flood_task = tasks.create_task(
                tcp_syn_drop_client.generate_traffic(
                    messages_pps=flood_pps,
                    duration=flood_duration,
                    function=send_single_spoofed_syn,
                )
            )
            await asyncio.sleep(0.1)

            for packet in legit_packets:
                await tcp_syn_drop_client.send_packet(packet)
            if xfw.xfw_mode == XfwMode.evaluate:
                await receive_legit_syns()
            else:
                assert await tcp_raw_server.receive_block()

            await asyncio.sleep(0.1)
            for packet in legit_packets:
                await tcp_syn_drop_client.send_packet(packet)
            await receive_legit_syns()
            assert not flood_task.done(), "Background traffic ended before SYN validation"

        for result in flood_task.result():
            if isinstance(result, BaseException):
                raise result
