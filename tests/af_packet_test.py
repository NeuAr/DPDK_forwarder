#!/usr/bin/env python3
import argparse
import concurrent.futures
import configparser
import csv
import os
import shutil
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import NamedTuple

TESTS_PATH = Path(__file__).resolve().parent
BINARY_PATH_ARGUMENT_NAME = "--binary-path"
WORK_PATH_ARGUMENT_NAME = "--work-path"

CONFIG_NAME = "af_packet_test_config.ini"
CONFIG_ARGUMENT_NAME = "--config"

CONFIG_NETWORK_SECTION = "net"
CONFIG_STATISTICS_SECTION = "statistics"

CONFIG_DST_MAC_ITEM = "dst_mac"
CONFIG_RX_SOURCE_ITEM = "rx_source"
CONFIG_TX_DESTINATION_ITEM = "tx_destination"
CONFIG_DIR_ITEM = "dir"
CONFIG_TRACKING_INTERVAL_ITEM = "tracking_interval_ms"

MINIMUM_PYTHON_VERSION = (3, 12)
REQUIRED_COMMAND_NAMES = ("ip", "ethtool", "sysctl")
NAMESPACE_DIRECTORY_PATH = Path("/run/netns")

CLIENT_NAMESPACE_NAME = "virt_test_client"
SERVER_NAMESPACE_NAME = "virt_test_server"
CLIENT_FORWARD_INTERFACE_NAME = "virt_cli_fwd"
CLIENT_DIRECT_INTERFACE_NAME = "virt_cli_dir"
SERVER_FORWARD_INTERFACE_NAME = "virt_srv_fwd"
SERVER_DIRECT_INTERFACE_NAME = "virt_srv_dir"

RX_MAC = "02:00:00:00:00:01"
TX_MAC = "02:00:00:00:00:02"
CLIENT_FORWARD_MAC = "02:00:00:00:00:03"
CLIENT_DIRECT_MAC = "02:00:00:00:00:04"
SERVER_DIRECT_MAC = "02:00:00:00:00:05"

CLIENT_ADDRESS = "10.20.0.1"
SERVER_ADDRESS = "10.20.1.1"
CLIENT_PORT = 41000
SERVER_PORT = 5000

MESSAGE_COUNT = 50
MESSAGE_HEADER_FORMAT = "!I"
MESSAGE_HEADER_SIZE = struct.calcsize(MESSAGE_HEADER_FORMAT)
MESSAGE_SIZE_STEP = 37
MESSAGE_PATTERN_MODULO = 251
RECEIVE_CHUNK_SIZE = 4096

POLL_INTERVAL_S = 0.1
SOCKET_TIMEOUT_S = 30
STOP_TIMEOUT_S = 10
REMOVE_TIMEOUT_S = 10
STATISTICS_WAIT_INTERVAL_COUNT = 2

CSV_EXTENSION = ".csv"
CSV_DELIMITER = ";"
COUNTER_FILE_PREFIX = "counter_lcore_"
FLOW_FILE_PREFIX = "flow_lcore_"
LCORE_ID_COLUMN = "Lcore ID"
FLOW_KEY_COLUMNS = ("Src IP", "Src port", "Dst IP", "Dst port", "Proto")
FLOW_VALUE_COLUMNS = ("RX count", "RX size", "TX count", "TX size")
FLOW_PROTOCOL_NAME = "TCP"
ZERO_COUNTER_COLUMNS = (
    "Lost packets", "Dropped RX flows", "Dropped TX flows", "Flow storage overflows", "Missed trackings")


class TestConfig(NamedTuple):
    binary_path: Path
    work_path: Path
    rx_interface_name: str
    tx_interface_name: str
    dst_mac: str
    statistics_path: Path
    statistics_wait_s: float


def read_arguments():
    parser = argparse.ArgumentParser()
    parser.add_argument(BINARY_PATH_ARGUMENT_NAME, type=Path, required=True)
    parser.add_argument(WORK_PATH_ARGUMENT_NAME, type=Path, required=True)
    return parser.parse_args()


def read_config(binary_path, work_path):
    config_path = TESTS_PATH / CONFIG_NAME
    config = configparser.ConfigParser()
    if not config.read(config_path):
        raise RuntimeError(f"Error during reading the config file {config_path}")

    tracking_interval_ms = config.getint(CONFIG_STATISTICS_SECTION, CONFIG_TRACKING_INTERVAL_ITEM)
    return TestConfig(
        binary_path=binary_path,
        work_path=work_path,
        rx_interface_name=config[CONFIG_NETWORK_SECTION][CONFIG_RX_SOURCE_ITEM],
        tx_interface_name=config[CONFIG_NETWORK_SECTION][CONFIG_TX_DESTINATION_ITEM],
        dst_mac=config[CONFIG_NETWORK_SECTION][CONFIG_DST_MAC_ITEM],
        statistics_path=work_path / config[CONFIG_STATISTICS_SECTION][CONFIG_DIR_ITEM],
        statistics_wait_s=STATISTICS_WAIT_INTERVAL_COUNT * tracking_interval_ms / 1000)


def check_environment():
    if os.geteuid() != 0:
        raise RuntimeError("Test has been started without the root privileges")

    if sys.version_info < MINIMUM_PYTHON_VERSION:
        raise RuntimeError(
            f"Python {sys.version_info.major}.{sys.version_info.minor} doesn't have the function os.setns, "
            f"Python {MINIMUM_PYTHON_VERSION[0]}.{MINIMUM_PYTHON_VERSION[1]} or newer is required")

    for command_name in REQUIRED_COMMAND_NAMES:
        if shutil.which(command_name) is None:
            raise RuntimeError(f"Required command {command_name} hasn't been found")


def prepare_work_path(work_path):
    shutil.rmtree(work_path, ignore_errors=True)
    work_path.mkdir(parents=True)
    shutil.copy(TESTS_PATH / CONFIG_NAME, work_path / CONFIG_NAME)


def run_command(command, check=True):
    result = subprocess.run(command, capture_output=True, text=True)
    if check and result.returncode != 0:
        raise RuntimeError(
            f"Command has finished with the code {result.returncode} ({' '.join(command)}): {result.stderr.strip()}")


def run_ip_command(namespace_name, arguments):
    namespace_arguments = [] if namespace_name is None else ["-n", namespace_name]
    run_command(["ip"] + namespace_arguments + arguments)


def run_namespace_command(namespace_name, command):
    namespace_command = [] if namespace_name is None else ["ip", "netns", "exec", namespace_name]
    run_command(namespace_command + command)


def create_interface_pair(first_namespace_name, first_name, second_namespace_name, second_name):
    run_ip_command(
        first_namespace_name,
        ["link", "add", first_name, "type", "veth", "peer", "name", second_name, "netns", second_namespace_name])


def configure_interface(namespace_name, interface_name, mac_address):
    run_ip_command(namespace_name, ["link", "set", "dev", interface_name, "address", mac_address])
    run_namespace_command(namespace_name, ["sysctl", "-q", "-w", f"net.ipv6.conf.{interface_name}.disable_ipv6=1"])
    run_namespace_command(namespace_name, ["sysctl", "-q", "-w", f"net.ipv4.conf.{interface_name}.rp_filter=0"])
    run_ip_command(namespace_name, ["link", "set", "dev", interface_name, "up"])


def create_network(config):
    for namespace_name in (CLIENT_NAMESPACE_NAME, SERVER_NAMESPACE_NAME):
        run_command(["ip", "netns", "add", namespace_name])
        run_namespace_command(namespace_name, ["sysctl", "-q", "-w", "net.ipv4.conf.all.rp_filter=0"])

    create_interface_pair(None, config.rx_interface_name, CLIENT_NAMESPACE_NAME, CLIENT_FORWARD_INTERFACE_NAME)
    create_interface_pair(None, config.tx_interface_name, SERVER_NAMESPACE_NAME, SERVER_FORWARD_INTERFACE_NAME)
    create_interface_pair(
        CLIENT_NAMESPACE_NAME, CLIENT_DIRECT_INTERFACE_NAME, SERVER_NAMESPACE_NAME, SERVER_DIRECT_INTERFACE_NAME)
    configure_interface(None, config.rx_interface_name, RX_MAC)
    configure_interface(None, config.tx_interface_name, TX_MAC)
    configure_interface(CLIENT_NAMESPACE_NAME, CLIENT_FORWARD_INTERFACE_NAME, CLIENT_FORWARD_MAC)
    configure_interface(CLIENT_NAMESPACE_NAME, CLIENT_DIRECT_INTERFACE_NAME, CLIENT_DIRECT_MAC)
    configure_interface(SERVER_NAMESPACE_NAME, SERVER_FORWARD_INTERFACE_NAME, config.dst_mac)
    configure_interface(SERVER_NAMESPACE_NAME, SERVER_DIRECT_INTERFACE_NAME, SERVER_DIRECT_MAC)

    run_namespace_command(
        CLIENT_NAMESPACE_NAME,
        ["ethtool", "-K", CLIENT_FORWARD_INTERFACE_NAME, "tx", "off", "tso", "off", "gso", "off"])

    run_ip_command(
        CLIENT_NAMESPACE_NAME,
        ["address", "add", f"{CLIENT_ADDRESS}/32", "dev", CLIENT_FORWARD_INTERFACE_NAME])
    run_ip_command(
        CLIENT_NAMESPACE_NAME,
        ["route", "add", f"{SERVER_ADDRESS}/32", "dev", CLIENT_FORWARD_INTERFACE_NAME])
    run_ip_command(
        CLIENT_NAMESPACE_NAME,
        ["neigh", "add", SERVER_ADDRESS, "lladdr", RX_MAC, "dev", CLIENT_FORWARD_INTERFACE_NAME, "nud", "permanent"])
    run_ip_command(
        SERVER_NAMESPACE_NAME,
        ["address", "add", f"{SERVER_ADDRESS}/32", "dev", SERVER_FORWARD_INTERFACE_NAME])
    run_ip_command(
        SERVER_NAMESPACE_NAME,
        ["route", "add", f"{CLIENT_ADDRESS}/32", "dev", SERVER_DIRECT_INTERFACE_NAME])
    run_ip_command(
        SERVER_NAMESPACE_NAME,
        [
            "neigh",
            "add",
            CLIENT_ADDRESS,
            "lladdr",
            CLIENT_DIRECT_MAC,
            "dev",
            SERVER_DIRECT_INTERFACE_NAME,
            "nud",
            "permanent"
        ])


def remove_network(config):
    for namespace_name in (CLIENT_NAMESPACE_NAME, SERVER_NAMESPACE_NAME):
        run_command(["ip", "netns", "del", namespace_name], check=False)

    for interface_name in (config.rx_interface_name, config.tx_interface_name):
        run_command(["ip", "link", "del", interface_name], check=False)


def check_network_removed(config):
    start_time = time.monotonic()
    while True:
        remaining_interface_names = [
            interface_name for _, interface_name in socket.if_nameindex()
            if interface_name in (config.rx_interface_name, config.tx_interface_name)]
        remaining_namespace_names = [
            namespace_name for namespace_name in (CLIENT_NAMESPACE_NAME, SERVER_NAMESPACE_NAME)
            if (NAMESPACE_DIRECTORY_PATH / namespace_name).exists()]
        remaining_names = remaining_interface_names + remaining_namespace_names
        if not remaining_names:
            return

        if time.monotonic() - start_time >= REMOVE_TIMEOUT_S:
            raise RuntimeError(
                f"Network objects {remaining_names} haven't been removed within {REMOVE_TIMEOUT_S} seconds")

        time.sleep(POLL_INTERVAL_S)


def enter_namespace(namespace_name):
    namespace_descriptor = os.open(NAMESPACE_DIRECTORY_PATH / namespace_name, os.O_RDONLY)
    try:
        os.setns(namespace_descriptor, os.CLONE_NEWNET)
    finally:
        os.close(namespace_descriptor)


def build_messages():
    return [
        bytes((number + position) % MESSAGE_PATTERN_MODULO for position in range(1 + number * MESSAGE_SIZE_STEP))
        for number in range(MESSAGE_COUNT)]


def split_messages(received_data):
    messages = []
    read_position = 0
    while read_position < len(received_data):
        header_end = read_position + MESSAGE_HEADER_SIZE
        if header_end > len(received_data):
            raise RuntimeError(f"Received data has a truncated header of the message {len(messages)}")

        message_length = struct.unpack_from(MESSAGE_HEADER_FORMAT, received_data, read_position)[0]
        message_end = header_end + message_length
        if message_end > len(received_data):
            raise RuntimeError(f"Received data has a truncated message {len(messages)}")

        messages.append(received_data[header_end:message_end])
        read_position = message_end

    return messages


def receive_messages(server_ready_event):
    enter_namespace(SERVER_NAMESPACE_NAME)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listening_socket:
        listening_socket.settimeout(SOCKET_TIMEOUT_S)
        try:
            listening_socket.bind((SERVER_ADDRESS, SERVER_PORT))
            listening_socket.listen(1)
        finally:
            server_ready_event.set()

        connection, _ = listening_socket.accept()
        with connection:
            connection.settimeout(SOCKET_TIMEOUT_S)
            received_data = bytearray()
            while received_chunk := connection.recv(RECEIVE_CHUNK_SIZE):
                received_data += received_chunk

    return split_messages(bytes(received_data))


def send_messages(server_ready_event):
    enter_namespace(CLIENT_NAMESPACE_NAME)
    if not server_ready_event.wait(SOCKET_TIMEOUT_S):
        raise RuntimeError(f"Server hasn't started listening within {SOCKET_TIMEOUT_S} seconds")

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client_socket:
        client_socket.settimeout(SOCKET_TIMEOUT_S)
        client_socket.bind((CLIENT_ADDRESS, CLIENT_PORT))
        client_socket.connect((SERVER_ADDRESS, SERVER_PORT))
        for message in build_messages():
            client_socket.sendall(struct.pack(MESSAGE_HEADER_FORMAT, len(message)) + message)

        client_socket.shutdown(socket.SHUT_WR)


def wait_futures(forwarder_process, future_set):
    pending_future_set = set(future_set)
    while pending_future_set:
        done_future_set, pending_future_set = concurrent.futures.wait(
            pending_future_set, timeout=POLL_INTERVAL_S, return_when=concurrent.futures.FIRST_COMPLETED)
        for done_future in done_future_set:
            done_future.result()

        if forwarder_process.poll() is not None:
            raise RuntimeError(f"Program has terminated too early with code {forwarder_process.returncode}")


def exchange_messages(forwarder_process):
    server_ready_event = threading.Event()
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as executor:
        server_future = executor.submit(receive_messages, server_ready_event)
        client_future = executor.submit(send_messages, server_ready_event)
        wait_futures(forwarder_process, {server_future, client_future})
        return server_future.result()


def run(config):
    forwarder_process = subprocess.Popen([config.binary_path, CONFIG_ARGUMENT_NAME, CONFIG_NAME], cwd=config.work_path)
    try:
        received_messages = exchange_messages(forwarder_process)
        time.sleep(config.statistics_wait_s)
        forwarder_process.send_signal(signal.SIGINT)
        forwarder_process.wait(timeout=STOP_TIMEOUT_S)
    finally:
        if forwarder_process.poll() is None:
            forwarder_process.kill()
            forwarder_process.wait()

    if forwarder_process.returncode != 0:
        raise RuntimeError(f"Program has finished with code {forwarder_process.returncode}")

    return received_messages


def check_messages(received_messages):
    expected_messages = build_messages()
    if len(received_messages) != len(expected_messages):
        raise RuntimeError(
            f"Message count {len(received_messages)} isn't equal to the expected count {len(expected_messages)}")

    message_pairs = zip(received_messages, expected_messages)
    for number, (received_message, expected_message) in enumerate(message_pairs):
        if received_message != expected_message:
            raise RuntimeError(
                f"Message {number} with the length {len(received_message)} differs from "
                f"the expected message with the length {len(expected_message)}")


def read_final_rows(csv_path, key_columns, value_columns):
    final_rows = {}
    with open(csv_path, newline="") as csv_file:
        for row in csv.DictReader(csv_file, delimiter=CSV_DELIMITER):
            row_key = tuple(row[column] for column in key_columns)
            final_rows[row_key] = tuple(int(row[column]) for column in value_columns)

    return final_rows


def check_flow(config):
    flow_key = (CLIENT_ADDRESS, str(CLIENT_PORT), SERVER_ADDRESS, str(SERVER_PORT), FLOW_PROTOCOL_NAME)
    received_flows = {}
    flow_path_list = config.statistics_path.glob(f"{FLOW_FILE_PREFIX}*{CSV_EXTENSION}")
    for flow_path in flow_path_list:
        received_flows.update(read_final_rows(flow_path, FLOW_KEY_COLUMNS, FLOW_VALUE_COLUMNS))

    if flow_key not in received_flows:
        raise RuntimeError(f"Flow {flow_key} hasn't been found in the flow files")

    rx_count, rx_size, tx_count, tx_size = received_flows[flow_key]
    if rx_count == 0 or rx_count != tx_count or rx_size != tx_size:
        raise RuntimeError(
            f"Flow {flow_key} has the different or empty values (RX count {rx_count}, RX size {rx_size}, "
            f"TX count {tx_count}, TX size {tx_size})")

    stream_size = sum(MESSAGE_HEADER_SIZE + len(message) for message in build_messages())
    if rx_size < stream_size:
        raise RuntimeError(f"Flow {flow_key} size {rx_size} is less than the sent data size {stream_size}")


def check_counters(config):
    received_counters = {}
    counter_path_list = config.statistics_path.glob(f"{COUNTER_FILE_PREFIX}*{CSV_EXTENSION}")
    for counter_path in counter_path_list:
        received_counters.update(read_final_rows(counter_path, (LCORE_ID_COLUMN,), ZERO_COUNTER_COLUMNS))

    if not received_counters:
        raise RuntimeError(f"Counter files haven't been found in the statistics directory {config.statistics_path}")

    for (lcore_id,), received_values in received_counters.items():
        if any(received_values):
            raise RuntimeError(
                f"Counter values {received_values} of the counters {ZERO_COUNTER_COLUMNS} aren't equal to zero "
                f"for the lcore with ID {lcore_id}")


def main():
    arguments = read_arguments()
    check_environment()
    config = read_config(arguments.binary_path.resolve(), arguments.work_path.resolve())
    prepare_work_path(config.work_path)
    config.statistics_path.mkdir(parents=True, exist_ok=True)
    remove_network(config)
    try:
        create_network(config)
        received_messages = run(config)
    finally:
        remove_network(config)

    check_network_removed(config)
    print("Network removal check passed")
    check_messages(received_messages)
    print("Messages check passed")
    check_flow(config)
    print("Flow statistics check passed")
    check_counters(config)
    print("Counter statistics check passed")


if __name__ == "__main__":
    main()