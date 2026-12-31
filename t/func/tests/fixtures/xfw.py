# SPDX-FileCopyrightText: (c) 2026 Tempesta Technologies, Inc.
# SPDX-License-Identifier: GPL-2.0-or-later
from typing import AsyncGenerator

import pytest

from config import ConfigSettings
from framework.asyn import *
from framework.clickhouse import ClickhouseClient
from framework.fabrics import xfw_fabric
from framework.rpc.client import RpcClient
from framework.xfw import XFW, XfwMode, XFWRemote


@pytest.fixture(scope="function", autouse=True)
def xfw_mode(xfw_mode_param) -> str:
    """
    Autouse fixture that provides and activates the current XFW mode for a test.

    Since this fixture runs automatically for every test function, it forces
    `pytest_generate_tests` to trigger parameterization. It returns the active
    mode string for the current test iteration.
    """
    return xfw_mode_param


@pytest.fixture(scope="session")
async def xfw_global(
    config: ConfigSettings,
    logging_level: int,
    rpc_connection: Optional[RpcClient],
    clickhouse_global: ClickhouseClient,
) -> AsyncGenerator[XFW, None]:
    xfw = xfw_fabric(
        xfw_mode=XfwMode.normal,
        config=config,
        logging_level=logging_level,
        rpc_connection=rpc_connection,
        local_class=XFW,
        remote_class=XFWRemote,
        geo=True,
        clickhouse_client=clickhouse_global,
    )
    yield xfw
    await xfw.stop()


@pytest.fixture(scope="module")
async def xfw_scrubbing(xfw_global: XFW) -> AsyncGenerator[None, None]:
    original_mode = xfw_global.deployment_mode
    if original_mode == "scrubbing":
        yield
        return

    xfw_global.deployment_mode = "scrubbing"
    try:
        await xfw_global.restart()
        yield
    finally:
        # A rule reset in fast mode cannot change the loaded deployment mode.
        xfw_global.deployment_mode = original_mode
        await xfw_global.stop()


@pytest.fixture(scope="session")
def xfw_syncookie_config(xfw_global) -> str:
    return f"""{{
        "devices": "{xfw_global.network_interface}",
        "devices-mode": "skb",
        "deployment-mode": "host",
        "dns": false,
        "verbose": true,
        "mgr-args": "--listen {xfw_global.ipv4} --port {xfw_global.port}",
        "sysctl-tcp-max-syn-backlog": 1,
        "sysctl-tcp-syncookies": 2,
        "sysctl-tcp-timestamps": 2
        }}"""


@pytest.fixture
async def xfw(
    xfw_global: XFW,
    xfw_use_rule_reset: bool,
    xfw_mode: str,
) -> AsyncGenerator[XFW, None]:
    xfw_global.xfw_mode = xfw_mode
    if not xfw_global.is_running:
        await xfw_global.start()
    else:
        await xfw_global.start_xdpdump()

    if xfw_mode == XfwMode.evaluate:
        await xfw_global.rules_set("""xfw { evaluation_mode; }""")

    yield xfw_global

    await xfw_global.stop_or_reset(xfw_use_rule_reset)


@pytest.fixture
async def xfw_paused(xfw: XFW, config: ConfigSettings) -> XFW:
    """
    Some of the tests in a fast mode require a pause.
    For instance, some of the ratelimits requires
    some time to reset the traffic block
    """
    await asyncio.sleep(config.fast_mode_xfw_paused_timeout_sec)
    return xfw


@pytest.fixture
async def xfw_restarted(
    xfw_global: XFW, xfw_use_rule_reset: bool, config: ConfigSettings
) -> AsyncGenerator[XFW, None]:
    """
    Some of the tests in a fast mode require
    the xfw restart, for instance to drop
    the tcp connection
    """
    await xfw_global.restart()

    yield xfw_global

    await xfw_global.stop_or_reset(xfw_use_rule_reset)


@pytest.fixture
async def xfw_with_forced_syncookie(
    xfw_global, xfw_use_rule_reset, xfw_syncookie_config
) -> AsyncGenerator[XFW, None]:
    """
    While `sysctl-tcp-syncookies: 2` is not practical, it's required for the
    test to get a deterministic kernel behavior always requireing a syncookie
    generation.
    """
    if xfw_global.deployment_mode != "host":
        pytest.skip("SYN-cookie tests require host deployment mode")

    original_config = xfw_global.config
    xfw_global.config = xfw_syncookie_config
    original_mode = await xfw_global.syncookies_value_get()
    await xfw_global.restart()

    yield xfw_global

    await xfw_global.stop_or_reset(xfw_use_rule_reset)
    xfw_global.config = original_config
    await xfw_global.syncookies_value_set(original_mode)


@pytest.fixture
async def xfw_without_xdpdump(xfw_global, xfw_use_rule_reset):
    xfw_global.disable_xdpdump = True
    await xfw_global.restart()

    yield xfw_global

    xfw_global.disable_xdpdump = False
    await xfw_global.stop_or_reset(xfw_use_rule_reset)
