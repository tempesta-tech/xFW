# SPDX-FileCopyrightText: (c) 2026 Tempesta Technologies, Inc.
# SPDX-License-Identifier: GPL-2.0-or-later

import asyncio
import logging
import os
import tarfile
from io import BytesIO

import httpx
import pytest

from config import (
    ConfigSettings,
    GateVethConfigSettings,
    NetworkType,
    NicConfigSettings,
    VethConfigSettings,
)
from framework.logger import get_logger


@pytest.fixture
def event_loop(event_loop_policy: asyncio.AbstractEventLoopPolicy) -> asyncio.AbstractEventLoop:
    return event_loop_policy.get_event_loop()


@pytest.fixture(scope="session")
def config(request: pytest.FixtureRequest) -> ConfigSettings:
    settings = ConfigSettings.model_validate_json("{}")
    net_type = settings.network_type
    if request.session.get_closest_marker("standalone_gateway"):
        if "network_type" in settings.model_fields_set and net_type != NetworkType.veth_gate:
            pytest.skip("Gateway tests require network_type=1. Check .env and the environment.")
        net_type = NetworkType.veth_gate

    config_mapping = {
        NetworkType.veth: VethConfigSettings,
        NetworkType.veth_gate: GateVethConfigSettings,
        NetworkType.veth_nat: GateVethConfigSettings,
        NetworkType.nic: NicConfigSettings,
    }

    target_config_class = config_mapping.get(net_type)
    if not target_config_class:
        raise ValueError(f"Incorrect network_type: {net_type}")

    return target_config_class()


@pytest.fixture
def veth_cpu_affinity(config: ConfigSettings):
    """Pin the sending thread to one CPU for the duration of a veth test."""
    if config.network_type == NetworkType.nic:
        yield
        return

    # Veth can run XDP on the sender's CPU.
    affinity = os.sched_getaffinity(0)
    os.sched_setaffinity(0, {min(affinity)})
    try:
        yield
    finally:
        os.sched_setaffinity(0, affinity)


@pytest.fixture(scope="session")
def logging_level(config) -> int:
    root_logger = logging.getLogger()
    # Take config.log_level if set, otherwise root_logger.level
    config_level = config.log_level or root_logger.level
    # Return the minimum (more detailed) between config and root
    return min(config_level, root_logger.level)


@pytest.fixture(scope="session")
def conf_logger(logging_level) -> logging.Logger:
    logger = get_logger("root", level=logging_level)
    logger.propagate = False

    logger = get_logger("pytest-conf", level=logging_level)
    yield logger


@pytest.fixture(scope="session", autouse=True)
async def prepare_geolite2_country_db(config: ConfigSettings, conf_logger):
    if os.path.exists(config.xfw_geolite2_country_db_path):
        conf_logger.info("Skipped downloading GeoIP2-Country.mmdb. " "File already exists")
        return

    async with httpx.AsyncClient() as client:
        response = await client.get(config.xfw_geolite2_country_db_url)

    if response.status_code != 200:
        raise FileExistsError("Can not download GeoIP DB from Nexus")

    file = BytesIO(response.content)
    tar = tarfile.open(fileobj=file)
    mmdb_filename = [key for key in tar.getnames() if "mmdb" in key]

    if not len(mmdb_filename):
        raise FileNotFoundError("Can not find mmdb file in geolite2 db archive")

    mmdb_filename = mmdb_filename[0]
    mmdb = tar.extractfile(mmdb_filename)

    with open(config.xfw_geolite2_country_db_path, "wb") as f:
        f.write(mmdb.read())

    conf_logger.info("Downloaded GeoIP2-Country.mmdb")
