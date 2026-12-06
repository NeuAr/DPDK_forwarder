#!/usr/bin/env python3
import argparse
import configparser
import csv
import ipaddress
import shutil
import signal
import socket
import struct
import subprocess
import time
from pathlib import Path
from typing import NamedTuple

TESTS_PATH = Path(__file__).resolve().parent
BINARY_PATH_ARGUMENT_NAME = "--binary-path"
WORK_PATH_ARGUMENT_NAME = "--work-path"

CONFIG_NAME = "base_test_config.ini"
CONFIG_ARGUMENT_NAME = "--config"

CONFIG_NETWORK_SECTION = "net"
CONFIG_LCORE_SECTION = "lcore"
CONFIG_STATISTICS_SECTION = "statistics"

CONFIG_DST_MAC_ITEM = "dst_mac"
CONFIG_RX_SOURCE_ITEM = "rx_source"
CONFIG_TX_DESTINATION_ITEM = "tx_destination"
CONFIG_FORWARD_ITEM = "forward"
CONFIG_DIR_ITEM = "dir"

PCAP_EXTENSION = ".pcap"
PCAP_HEADER_SIZE = 24
PCAP_RECORD_HEADER_SIZE = 16
PCAP_MAGIC_NUMBERS = (0xA1B2C3D4, 0xA1B23C4D)

ROUND_COUNT = 10

SRC_MAC = bytes.fromhex("020000000001")
DST_MAC = bytes.fromhex("020000000002")
TX_SRC_MAC = bytes.fromhex("027063617001")

ETHERNET_IPV4 = 0x0800
ETHERNET_ARP = 0x0806
ETHERNET_VLAN = 0x8100
ETHERNET_IPV6 = 0x86DD

ICMP_ID = socket.IPPROTO_ICMP
TCP_ID = socket.IPPROTO_TCP
UDP_ID = socket.IPPROTO_UDP
ICMPV6_ID = socket.IPPROTO_ICMPV6
OTHER_ID = 253

IPV4_MORE_FRAGMENTS_FLAG = 0x2000
IPV4_FRAGMENT_SIZE = 24
IPV4_ROUTER_ALERT_OPTION = bytes([0x94, 4, 0, 0])

POLL_INTERVAL_S = 0.1
TX_IDLE_TIMEOUT_S = 1
RUN_TIMEOUT_S = 60
STOP_TIMEOUT_S = 10

CSV_EXTENSION = ".csv"
CSV_DELIMITER = ";"
COUNTER_FILE_PREFIX = "counter_lcore_"
FLOW_FILE_PREFIX = "flow_lcore_"
LCORE_ID_COLUMN = "Lcore ID"
FLOW_KEY_COLUMNS = ("Src IP", "Src port", "Dst IP", "Dst port", "Proto")
FLOW_VALUE_COLUMNS = ("RX count", "RX size", "TX count", "TX size")
EXPECTED_COUNTERS = {
    "Invalid packets": 0,
    "Dropped packets": 2 * ROUND_COUNT,
    "Not tracked packets": 16 * ROUND_COUNT,
    "Lost packets": 0,
    "Dropped RX flows": 0,
    "Dropped TX flows": 0,
    "Flow storage overflows": 0,
    "Missed trackings": 0 }


class TestConfig(NamedTuple):
    binary_path: Path
    work_path: Path
    rx_path: Path
    tx_path: Path
    dst_mac: bytes
    queue_count: int
    statistics_path: Path


def read_config_pcap_path(config, item):
    value = config[CONFIG_NETWORK_SECTION][item]
    if Path(value).suffix != PCAP_EXTENSION:
        raise RuntimeError(
            f"Extension of the pcap path {value} in the config item {item} is different from {PCAP_EXTENSION}")

    return Path(value)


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

    dst_mac = config[CONFIG_NETWORK_SECTION][CONFIG_DST_MAC_ITEM]
    return TestConfig(
        binary_path=binary_path,
        work_path=work_path,
        rx_path=work_path / read_config_pcap_path(config, CONFIG_RX_SOURCE_ITEM),
        tx_path=work_path / read_config_pcap_path(config, CONFIG_TX_DESTINATION_ITEM),
        dst_mac=bytes.fromhex(dst_mac.replace(":", "")),
        queue_count=config.getint(CONFIG_LCORE_SECTION, CONFIG_FORWARD_ITEM),
        statistics_path=work_path / config[CONFIG_STATISTICS_SECTION][CONFIG_DIR_ITEM])


def prepare_work_path(work_path):
    shutil.rmtree(work_path, ignore_errors=True)
    work_path.mkdir(parents=True)
    shutil.copy(TESTS_PATH / CONFIG_NAME, work_path / CONFIG_NAME)


def calculate_checksum(data):
    if len(data) % 2:
        data += b"\0"

    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)

    return ~total & 0xFFFF


def set_checksum(data, checksum_offset, pseudo_header=b""):
    checksum = calculate_checksum(pseudo_header + data) or 0xFFFF
    return data[:checksum_offset] + struct.pack("!H", checksum) + data[checksum_offset + 2:]


def build_ethernet_frame(ethernet_type, payload):
    frame = DST_MAC + SRC_MAC + struct.pack("!H", ethernet_type) + payload
    return frame.ljust(60, b"\0")


def add_vlan(frame, vlan_id):
    return frame[:12] + struct.pack("!HH", ETHERNET_VLAN, vlan_id) + frame[12:]


def build_segment(protocol_id, source_port, pseudo_header):
    data = bytes(32)
    if protocol_id == UDP_ID:
        header = struct.pack("!HHHH", source_port, 80, 8 + len(data), 0)
        return set_checksum(header + data, 6, pseudo_header)

    if protocol_id == TCP_ID:
        header = struct.pack("!HHIIBBHHH", source_port, 80, 1, 0, 5 << 4, 0x10, 1024, 0, 0)
        return set_checksum(header + data, 16, pseudo_header)

    if protocol_id == ICMP_ID:
        header = struct.pack("!BBHHH", 8, 0, 0, source_port, 1)
        return set_checksum(header + data, 2)

    if protocol_id == ICMPV6_ID:
        header = struct.pack("!BBHHH", 128, 0, 0, source_port, 1)
        return set_checksum(header + data, 2, pseudo_header)

    return data


def build_ipv4_addresses(queue):
    return bytes([10, 0, queue, 1]) + bytes([10, 1, queue, 1])


def build_ipv4_segment(protocol_id, queue):
    length = len(build_segment(protocol_id, 0, b""))
    pseudo_header = build_ipv4_addresses(queue) + struct.pack("!BBH", 0, protocol_id, length)
    return build_segment(protocol_id, 1000 + queue, pseudo_header)


def build_ipv4_frame(protocol_id, queue, payload, identification=0, fragment=0, options=b""):
    header_length = 20 + len(options)
    header = struct.pack(
        "!BBHHHBBH", 0x40 | header_length // 4,
        0,
        header_length + len(payload),
        identification,
        fragment,
        64,
        protocol_id,
        0)

    header = set_checksum(header + build_ipv4_addresses(queue) + options, 10)
    return build_ethernet_frame(ETHERNET_IPV4, header + payload)


def build_ipv4_packet(protocol_id, queue, options=b""):
    return build_ipv4_frame(protocol_id, queue, build_ipv4_segment(protocol_id, queue), options=options)


def build_ipv4_fragments(protocol_id, queue):
    payload = build_ipv4_segment(protocol_id, queue)
    identification = 1000 + protocol_id
    first = build_ipv4_frame(protocol_id, queue, payload[:IPV4_FRAGMENT_SIZE], identification, IPV4_MORE_FRAGMENTS_FLAG)
    last = build_ipv4_frame(protocol_id, queue, payload[IPV4_FRAGMENT_SIZE:], identification, IPV4_FRAGMENT_SIZE // 8)
    return [first, last]


def build_ipv6_packet(protocol_id, queue):
    source = socket.inet_pton(socket.AF_INET6, f"fd00:{queue}::1")
    destination = socket.inet_pton(socket.AF_INET6, f"fd01:{queue}::1")
    length = len(build_segment(protocol_id, 0, b""))
    pseudo_header = source + destination + struct.pack("!I3xB", length, protocol_id)
    payload = build_segment(protocol_id, 1000 + queue, pseudo_header)
    header = struct.pack("!IHBB", 6 << 28, length, protocol_id, 64)
    return build_ethernet_frame(ETHERNET_IPV6, header + source + destination + payload)


def build_arp_packet(queue):
    body = struct.pack("!HHBBH", 1, ETHERNET_IPV4, 6, 4, 1)
    body += SRC_MAC + bytes([10, 0, queue, 1]) + bytes(6) + bytes([10, 1, queue, 1])
    return build_ethernet_frame(ETHERNET_ARP, body)


def build_queue_packets(queue):
    untagged_packets = [build_ipv4_packet(protocol_id, queue) for protocol_id in (TCP_ID, UDP_ID, ICMP_ID, OTHER_ID)]
    untagged_packets += [
        build_ipv4_packet(protocol_id, queue, IPV4_ROUTER_ALERT_OPTION) for protocol_id in (TCP_ID, UDP_ID)]

    for protocol_id in (TCP_ID, UDP_ID):
        untagged_packets += build_ipv4_fragments(protocol_id, queue)

    untagged_packets += [build_ipv6_packet(protocol_id, queue) for protocol_id in (TCP_ID, UDP_ID, ICMPV6_ID, OTHER_ID)]
    untagged_packets.append(build_arp_packet(queue))
    vlan_packets = [add_vlan(packet, 100 + queue) for packet in untagged_packets]
    return (untagged_packets + vlan_packets) * ROUND_COUNT


def write_pcap(pcap_path, packets):
    with open(pcap_path, "wb") as pcap_file:
        pcap_file.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for number, packet in enumerate(packets):
            pcap_file.write(struct.pack("<IIII", 0, number, len(packet), len(packet)) + packet)


def build_queue_pcap_path(base_pcap_path, queue):
    return base_pcap_path.with_name(f"{base_pcap_path.stem}_{queue}{base_pcap_path.suffix}")


def calculate_tx_pcap_total_size(config):
    tx_paths = [build_queue_pcap_path(config.tx_path, queue) for queue in range(config.queue_count)]
    return sum(tx_path.stat().st_size for tx_path in tx_paths if tx_path.exists())


def wait_tx_completion(forwarder_process, config):
    start_time = time.monotonic()
    last_change_time = start_time
    last_total_size = 0
    empty_total_size = config.queue_count * PCAP_HEADER_SIZE

    while forwarder_process.poll() is None:
        current_time = time.monotonic()
        current_total_size = calculate_tx_pcap_total_size(config)
        if current_total_size != last_total_size:
            last_total_size = current_total_size
            last_change_time = current_time
        elif current_total_size > empty_total_size and current_time - last_change_time >= TX_IDLE_TIMEOUT_S:
            return

        if current_time - start_time >= RUN_TIMEOUT_S:
            raise RuntimeError(f"Program is executing longer than the maximum execution time {RUN_TIMEOUT_S} seconds")

        time.sleep(POLL_INTERVAL_S)

    raise RuntimeError(f"Program has terminated too early with code {forwarder_process.returncode}")


def run(config):
    forwarder_process = subprocess.Popen([config.binary_path, CONFIG_ARGUMENT_NAME, CONFIG_NAME], cwd=config.work_path)
    try:
        wait_tx_completion(forwarder_process, config)
        forwarder_process.send_signal(signal.SIGINT)
        forwarder_process.wait(timeout=STOP_TIMEOUT_S)
    finally:
        if forwarder_process.poll() is None:
            forwarder_process.kill()
            forwarder_process.wait()

    if forwarder_process.returncode != 0:
        raise RuntimeError(f"Program has finished with code {forwarder_process.returncode}")


def match_arp_type(frame):
    ethernet_type_offset = 16 if frame[12:14] == struct.pack("!H", ETHERNET_VLAN) else 12
    return frame[ethernet_type_offset:ethernet_type_offset + 2] == struct.pack("!H", ETHERNET_ARP)


def read_pcap(pcap_path):
    pcap_data = pcap_path.read_bytes()
    magic_number = struct.unpack_from("<I", pcap_data)[0]
    if magic_number not in PCAP_MAGIC_NUMBERS:
        raise RuntimeError(f"Unknown pcap magic number {magic_number:#x} in the pcap file {pcap_path.name}")

    packets = []
    read_position = PCAP_HEADER_SIZE
    while read_position < len(pcap_data):
        captured_length = struct.unpack_from("<I", pcap_data, read_position + 8)[0]
        read_position += PCAP_RECORD_HEADER_SIZE
        packet = pcap_data[read_position:read_position + captured_length]
        if len(packet) != captured_length:
            raise RuntimeError(f"Pcap file {pcap_path.name} has a truncated packet {len(packets)}")

        packets.append(packet)
        read_position += captured_length

    return packets


def check_tx_packets(config):
    tx_mac_addresses = config.dst_mac + TX_SRC_MAC
    for queue in range(config.queue_count):
        expected_packets = [
            tx_mac_addresses + packet[12:] for packet in build_queue_packets(queue) if not match_arp_type(packet)]
        tx_path = build_queue_pcap_path(config.tx_path, queue)
        received_packets = read_pcap(tx_path)
        if len(received_packets) != len(expected_packets):
            raise RuntimeError(
                f"Packet count {len(received_packets)} isn't equal to the expected count {len(expected_packets)} "
                f"in the pcap file {tx_path.name}")

        packet_pairs = zip(received_packets, expected_packets)
        for number, (received_packet, expected_packet) in enumerate(packet_pairs):
            if received_packet != expected_packet:
                raise RuntimeError(
                    f"Packet {number} differs from the expected one in the pcap file {tx_path.name} "
                    f"(expected {expected_packet.hex()}, received {received_packet.hex()})")


def read_final_rows(csv_path, key_columns, value_columns):
    final_rows = {}
    with open(csv_path, newline="") as csv_file:
        for row in csv.DictReader(csv_file, delimiter=CSV_DELIMITER):
            row_key = tuple(row[column] for column in key_columns)
            final_rows[row_key] = tuple(int(row[column]) for column in value_columns)

    return final_rows


def build_expected_flows(queue_count):
    expected_flows = {}
    for queue in range(queue_count):
        ipv4_pair = (f"10.0.{queue}.1", f"10.1.{queue}.1")
        ipv6_pair = tuple(str(ipaddress.ip_address(f"{prefix}:{queue}::1")) for prefix in ("fd00", "fd01"))
        source_port = str(1000 + queue)
        flow_descriptions = (
            (ipv4_pair, source_port, "80", "TCP", build_ipv4_packet(TCP_ID, queue)),
            (ipv4_pair, source_port, "80", "UDP", build_ipv4_packet(UDP_ID, queue)),
            (ipv4_pair, "0", "0", "ICMP", build_ipv4_packet(ICMP_ID, queue)),
            (ipv6_pair, source_port, "80", "TCP", build_ipv6_packet(TCP_ID, queue)),
            (ipv6_pair, source_port, "80", "UDP", build_ipv6_packet(UDP_ID, queue)),
            (ipv6_pair, "0", "0", "ICMP6", build_ipv6_packet(ICMPV6_ID, queue)))

        for address_pair, flow_source_port, flow_destination_port, protocol_name, packet in flow_descriptions:
            source_address, destination_address = address_pair
            flow_key = (source_address, flow_source_port, destination_address, flow_destination_port, protocol_name)
            packet_count = 2 * ROUND_COUNT
            byte_count = ROUND_COUNT * (len(packet) + len(add_vlan(packet, 100 + queue)))
            expected_flows[flow_key] = (packet_count, byte_count, packet_count, byte_count)

    return expected_flows


def check_flows(config):
    received_flows = {}
    flow_lcore_id_set = set()
    flow_path_list = config.statistics_path.glob(f"{FLOW_FILE_PREFIX}*{CSV_EXTENSION}")
    for flow_path in flow_path_list:
        file_flows = read_final_rows(flow_path, FLOW_KEY_COLUMNS, FLOW_VALUE_COLUMNS)
        repeated_flow_keys = received_flows.keys() & file_flows.keys()
        if repeated_flow_keys:
            raise RuntimeError(f"Flows {repeated_flow_keys} are repeated in the flow file {flow_path.name}")

        received_flows.update(file_flows)
        flow_lcore_id_set.add(flow_path.stem.removeprefix(FLOW_FILE_PREFIX))

    expected_flows = build_expected_flows(config.queue_count)
    if received_flows.keys() != expected_flows.keys():
        missing_flow_keys = expected_flows.keys() - received_flows.keys()
        unexpected_flow_keys = received_flows.keys() - expected_flows.keys()
        raise RuntimeError(
            f"Flow set differs from the expected one in the flow files "
            f"(missing {missing_flow_keys}, unexpected {unexpected_flow_keys})")

    for flow_key, expected_values in expected_flows.items():
        received_values = received_flows[flow_key]
        if received_values != expected_values:
            raise RuntimeError(
                f"Values {received_values} differ from the expected values {expected_values} for the flow {flow_key}")

    return flow_lcore_id_set


def check_counters(config):
    counter_columns = tuple(EXPECTED_COUNTERS)
    received_counters = {}
    counter_path_list = config.statistics_path.glob(f"{COUNTER_FILE_PREFIX}*{CSV_EXTENSION}")
    for counter_path in counter_path_list:
        received_counters.update(read_final_rows(counter_path, (LCORE_ID_COLUMN,), counter_columns))

    if len(received_counters) != config.queue_count:
        raise RuntimeError(
            f"Lcore count {len(received_counters)} isn't equal to the expected count {config.queue_count} "
            f"in the counter files")

    expected_values = tuple(EXPECTED_COUNTERS.values())
    for (lcore_id,), received_values in received_counters.items():
        if received_values != expected_values:
            raise RuntimeError(
                f"Counter values {received_values} differ from the expected values {expected_values} "
                f"for the lcore with ID {lcore_id}")

    return {lcore_id for (lcore_id,) in received_counters}


def check_statistics(config):
    flow_lcore_id_set = check_flows(config)
    counter_lcore_id_set = check_counters(config)
    if flow_lcore_id_set != counter_lcore_id_set:
        raise RuntimeError(
            f"Lcore ID set {flow_lcore_id_set} of the flow files differs from "
            f"lcore ID set {counter_lcore_id_set} of the counter files")


def main():
    arguments = read_arguments()
    config = read_config(arguments.binary_path.resolve(), arguments.work_path.resolve())
    prepare_work_path(config.work_path)
    config.rx_path.parent.mkdir(parents=True, exist_ok=True)
    config.tx_path.parent.mkdir(parents=True, exist_ok=True)
    config.statistics_path.mkdir(parents=True, exist_ok=True)
    for queue in range(config.queue_count):
        write_pcap(build_queue_pcap_path(config.rx_path, queue), build_queue_packets(queue))

    run(config)
    check_tx_packets(config)
    print("TX pcap files check passed")
    check_statistics(config)
    print("Statistics files check passed")


if __name__ == "__main__":
    main()