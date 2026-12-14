# DPDK_forwarder

A DPDK application that receives packets from one network interface, rewrites their MAC addresses and transmits them to another interface.
At the same time it keeps per-flow statistics and periodically writes them to CSV files.

Forwarding is one-directional: from `rx_source` to `tx_destination`.

## 1. Program description

### 1.1. Architecture

The work is split between three kinds of lcores:

| Lcore | Task |
|---|---|
| forward | Receives packets from its port queue, parses the headers, rewrites the MAC addresses and transmits the packets to its queue of the destination port. For every packet it creates a statistics update record. |
| track | Receives the update records from the forward lcores and applies them to the flow table. Every `tracking_interval_ms` it fixes a version of the table for writing. |
| IO | Writes the flows changed since the previous version and the counter values to the CSV files. |

Every forward lcore works with its own pair of RX/TX queues and owns its flow table. Therefore all packets of one flow are processed by one lcore: queues are chosen by a hash (RSS, if the driver supports it).
Every forward lcore is assigned to one track lcore and one IO lcore.

Packets are processed in batches with double buffering: while one batch is parsed, the next one is received from the queue.
Unsent packets stay in the lcore buffer and are sent again. Small batches are accumulated for no longer than about 100 µs and then sent forcibly.

### 1.2. What happens to a packet

| Category | Condition | Action | Counter |
|---|---|---|---|
| Non-IP | Ethernet type is neither IPv4 nor IPv6 (ARP, LLDP, etc.), including after VLAN tags | Dropped | `Dropped packets` |
| Invalid | The frame is shorter than the Ethernet header or a VLAN tag is truncated. IPv4: wrong version, header length below 20 bytes, `total_length` below the header length, the frame is shorter than the declared length, wrong header checksum. IPv6: wrong version, the frame is shorter than `40 + payload_len` | Dropped | `Invalid packets` |
| Forwarded without statistics | IPv4 with options, an IPv4 fragment (Including the first one), protocol is not TCP/UDP/ICMP (IPv4) or TCP/UDP/ICMPv6 (IPv6), including IPv6 with extension headers, the L4 part is shorter than the minimum (TCP 20, UDP 8, ICMP 8, ICMPv6 4 bytes) | Forwarded | `Not tracked packets` |
| Forwarded and tracked | A valid IPv4 or IPv6 packet with TCP, UDP, ICMP or ICMPv6 | Forwarded and added to the statistics | — |

Details:

- One VLAN tag (802.1Q) or two (QinQ 0x88A8 followed by 802.1Q) are supported. The tags stay in the packet. Three or more tags: the packet is considered non-IP and dropped.
- The IPv4 header checksum is verified: the RX checksum offload is enabled if the port supports it, otherwise (or if the driver has not verified the checksum) it is verified in software. If the driver reports that there is no checksum, it is recalculated and the packet is accepted. This behavior is controlled by the macros `FWD_CHECK_IPV4_HEADER_CHECKSUM` and `FWD_RECALCULATE_IPV4_HEADER_NONE_CHECKSUM` in `fwd_configuration.h` (Enabled by default). To disable one of them, comment out its line and rebuild the program.
- In every forwarded packet (Including packets not added to the statistics) the source MAC is replaced with the MAC of the destination port and the destination MAC with `dst_mac` from the config. The rest of the packet is not changed.
- If the destination port does not accept packets, they stay in the lcore buffer and are sent again. Packets that do not fit into the buffer, and packets left at the forced send, are dropped and counted in `Lost packets`.

### 1.3. What is counted in the statistics

A flow is defined by the 5-tuple: source IP address, source port, destination IP address, destination port, protocol (`TCP`, `UDP`, `ICMP`, `ICMP6`). For ICMP and ICMPv6 the ports are 0.

Four values are stored for every flow:

- `RX count`, `RX size` - the number and the total size of the received packets.
- `TX count`, `TX size` - the number and the total size of the transmitted packets.

The packet size is the length of the whole frame: Ethernet header, VLAN tags, IP and everything after them. The Ethernet frame check sequence (FCS) is not included.
The TX counter grows only after the destination port has accepted the packet. While a packet waits for a repeated send, it is counted in RX only.

The flow table has a limited size (`ipv4_capacity`, `ipv6_capacity`, separately for every forward lcore). When there is no room for a new flow, the flows that received no packets for `idle_timeout_s` or longer are removed first.
If there is still no room, `eviction_mode` applies: with `reject_new` the new flow is rejected (Its packets are still forwarded), with `remove_oldest` the flow that has not received packets for the longest time is evicted.

If a flow receives a packet after `idle_timeout_s` or more without packets, it is treated as a new flow: its counters start from zero.

### 1.4. Statistics files

The files are created in the directory `dir` (A relative path is counted from the launch directory). The delimiter is `;`, the time is UTC, the format is `dd.mm.yyyy hh:mm:ss.mmm`.
New rows are appended every `tracking_interval_ms` milliseconds. When the program stops, the final version is written, so for every key the last row in a file is the final one. If a flow was idle for `idle_timeout_s` or longer, the later rows contain only the values counted after the idle period.

**`flow_lcore_<id>.csv`** - one file per forward lcore (`<id>` is the number of this lcore). Every version contains only the flows changed since the previous version.

| Column | Meaning |
|---|---|
| `Time` | Time of the last update of the flow |
| `Src IP`, `Src port`, `Dst IP`, `Dst port` | Addresses and ports of the flow |
| `Proto` | `TCP`, `UDP`, `ICMP`, `ICMP6` |
| `RX count`, `RX size` | Received packets and their size in bytes |
| `TX count`, `TX size` | Transmitted packets and their size in bytes |

```
Time;Src IP;Src port;Dst IP;Dst port;Proto;RX count;RX size;TX count;TX size
06.12.2026 15:08:03.725;10.0.0.1;1000;10.1.0.1;80;TCP;20;1760;20;1760
06.12.2026 15:08:03.725;10.0.0.1;0;10.1.0.1;0;ICMP;20;1520;20;1520
```

**`counter_lcore_<id>.csv`** - counters, written by the IO lcore, one row per forward lcore for every version (`<id>` is the number of the IO lcore that writes this file).

| Column | Meaning |
|---|---|
| `Time` | Time of the statistics version |
| `Lcore ID` | Number of the forward lcore the counters belong to |
| `Invalid packets` | Packets with invalid headers (Dropped) |
| `Dropped packets` | Non-IP packets (Dropped) |
| `Not tracked packets` | IP packets that were forwarded but not added to the statistics (See 1.2) |
| `Lost packets` | Packets that the transmit queue did not accept and that did not fit into the lcore buffer (Dropped) |
| `Dropped RX flows` | Packets forwarded without being added to the statistics because the forward lcore ran out of free update records (The track lcore cannot keep up) |
| `Dropped TX flows` | Packets whose transmission is not counted: it includes the packets from `Dropped RX flows` (No update record is created for them) and the packets for which the transmit record could not be created |
| `Flow storage overflows` | With `reject_new` - the number of rejected updates of new flows. With `remove_oldest` - the number of evictions |
| `Missed trackings` | The number of skipped tracking intervals: the IO lcore has not finished reading the previous version, so the new version was not created in time (Counted once per delay) |

The counters are cumulative. In normal operation `Lost packets`, `Dropped RX flows`, `Dropped TX flows`, `Flow storage overflows` and `Missed trackings` are zero.
`Invalid packets`, `Dropped packets` and `Not tracked packets` describe the input traffic and are not necessarily zero.

### 1.5. Shutdown

The program stops on `SIGINT` (Ctrl+C). The forward lcores send everything left in their buffers, then the track and IO lcores write the final version of the statistics. The exit code on a normal stop is 0.

## 2. System requirements and dependencies

- Linux, x86_64 architecture (Tested on Ubuntu 24.04).
- GCC 13 or newer (The C23 standard is used).
- CMake 3.21 or newer, `pkg-config`.
- DPDK 23.11 or newer with the development files (`libdpdk-dev` in Ubuntu, it also installs `libpcap-dev`, which the `pcap` mode needs).
- Configured hugepages and permission to use them.
- For the `pci` mode: `dpdk-devbind.py` (package `dpdk` in Ubuntu) and an enabled IOMMU for `vfio-pci`.
- For the tests: Python 3.12 or newer.
- For the test that requires root: `ip` (iproute2), `ethtool`, `sysctl` (procps) and `sudo` rights.

Installation on Ubuntu 24.04:

```bash
sudo apt install build-essential cmake pkg-config libdpdk-dev python3 iproute2 ethtool procps
```

## 3. Build and run

### 3.1. Build without tests

```bash
cmake -S . -B build/release -DCMAKE_BUILD_TYPE=Release
cmake --build build/release -j
```

The binary: `build/release/src/dpdk_forwarder`. For a debug build use `-DCMAKE_BUILD_TYPE=Debug` and the directory `build/debug` (`assert` is enabled in it).
If the build type is not set, `Release` is used.

The `FWD_MARCH` parameter (`native` by default) sets `-march`: the binary is built for the processor of the build machine. For a portable binary specify, for example, `-DFWD_MARCH=x86-64-v3`.

### 3.2. Build with tests

```bash
cmake -S . -B build/release -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTS=ON
cmake --build build/release -j
ctest --test-dir build/release --output-on-failure
```

### 3.3. Logs

The log level is selected at build time with the `FWD_LOG_LEVEL` parameter (`FWD_INFO` by default):

| Value | What is printed |
|---|---|
| `FWD_NONE` | Nothing |
| `FWD_ERROR` | Errors |
| `FWD_WARNING` | Errors and warnings |
| `FWD_INFO` | Plus informational messages (Default) |
| `FWD_DEBUG` | Plus debug messages: start and completion of the lcores, assignment of the forward lcores to the track and IO lcores |

Example of a build with debug logs:

```bash
cmake -S . -B build/debug -DCMAKE_BUILD_TYPE=Debug -DFWD_LOG_LEVEL=FWD_DEBUG
cmake --build build/debug -j
```

The messages are printed through the DPDK logging (`rte_log`) with the log type `FWD`. An unknown level value disables the logs and produces a warning during the build.

### 3.4. Tests that require sudo

The test `af_packet_test` creates network namespaces and interfaces, so it requires root. By default it is not registered. To enable it:

```bash
cmake -S . -B build/release -DBUILD_TESTS=ON -DEXECUTE_SUDO_TESTS=ON
cmake --build build/release -j
ctest --test-dir build/release -LE sudo --output-on-failure       # Regular tests, without sudo
sudo ctest --test-dir build/release -L sudo --output-on-failure   # Tests that require root
```

To disable it: `-DEXECUTE_SUDO_TESTS=OFF` (The value is stored in the CMake cache, so it must be turned off explicitly).
Files created under `sudo` belong to root. If the test directory has to be removed manually: `sudo rm -rf build/release/tests/af_packet_test`.

### 3.5. Running the program

Before the first run reserve the hugepages (The example reserves 512 pages of 2 MiB on NUMA node 0. The node must match `numa_node_id` from the config, and the reservation is reset after a reboot):

```bash
echo 512 | sudo tee /sys/devices/system/node/node0/hugepages/hugepages-2048kB/nr_hugepages
```

Run:

```bash
sudo build/release/src/dpdk_forwarder --config config.ini
```

The `interface`, `pci` and `af_packet` modes require root. In the `pcap` mode the test `base_test` is started without root (Provided that the user has access to hugepages).

## 4. Configuration file

INI format, an example is `config_example.ini`.

**`[net]`**

| Parameter | Meaning |
|---|---|
| `dst_mac` | Destination MAC address written to all forwarded packets |
| `mode` | `interface` - a network card by its interface name, `pci` - a network card by its PCI address, `pcap` - pcap files, `af_packet` - Linux kernel interfaces (veth, tap) through AF_PACKET |
| `rx_source` | Where to receive from: an interface name (`interface`, `af_packet`), a PCI address (`pci`) or a pcap file name (`pcap`) |
| `tx_destination` | Where to send to: an interface name, a PCI address or a pcap file name |

`interface` mode: the card stays bound to its kernel driver, so the mode works only with NICs whose DPDK driver supports this (bifurcated drivers, for example `mlx5`).

`pci` mode: the address is written as `0000:03:00.0` or `03:00.0`, `rx_source` and `tx_destination` must be different devices. The card must be bound to a DPDK compatible driver before the start (not needed for bifurcated drivers):

```bash
sudo modprobe vfio-pci
sudo dpdk-devbind.py --bind=vfio-pci 0000:03:00.0 0000:03:00.1
```

After binding, the kernel interfaces of these cards disappear, so do not bind the card used for remote access.

In the `interface` and `pci` modes, cards that expose several ports under one PCI address are not supported.

`pcap` mode: the names must end with `.pcap`. A separate file `<name>_<queue number>.pcap` is used for every queue (For example, `rx_file_0.pcap`, `tx_file_0.pcap`). The program does not stop by itself when the end of the input file is reached, it waits for `SIGINT`.

`af_packet` mode: the interfaces must exist and be up, the name must be at most 15 characters long and must not contain a comma, `rx_source` and `tx_destination` must be different interfaces. The number of forward lcores is at most 16.

**`[lcore]`**

| Parameter | Meaning |
|---|---|
| `forward` | Number of forward lcores (And RX/TX queue pairs) |
| `track` | Number of track lcores |
| `io` | Number of IO lcores |
| `numa_node_id` | NUMA node used to select the lcores and the memory |
| `physical_cores_only` | `true` - use physical cores only (No SMT siblings) |

**`[flow]`**

| Parameter | Meaning |
|---|---|
| `ipv4_capacity` | Capacity of the IPv4 flow table |
| `ipv6_capacity` | Capacity of the IPv6 flow table |
| `idle_timeout_s` | After how many seconds without packets a flow is considered expired |
| `eviction_mode` | When the table is full: `reject_new` - do not add the new flow, `remove_oldest` - evict the oldest flow |

**`[statistics]`**

| Parameter | Meaning |
|---|---|
| `tracking_interval_ms` | Statistics writing period, ms |
| `dir` | Directory of the CSV statistics files |

**`[memory]`**

| Parameter | Meaning |
|---|---|
| `private_hugepages` | Hugepages usage mode of the process: `true` - private, `false` - the standard EAL mode |

## 5. Tests

Both tests are written in Python and started in the same way:

```bash
python3 tests/<test_name>.py --binary-path <binary> --work-path <work directory>
```

Before the start a test cleans the work directory, copies its config there, creates the statistics directory and starts the program.
After the program stops, the test checks the result and prints the line `... check passed` after every successful check.

### 5.1. `base_test.py` (Part of ctest)

A test of the `pcap` mode. For every queue a pcap file is created: 10 rounds of a set of packets that contains:

- IPv4 with TCP, UDP, ICMP and with an unknown protocol.
- IPv4 with options (TCP, UDP).
- Fragmented IPv4 packets (TCP, UDP).
- IPv6 with TCP, UDP, ICMPv6 and with an unknown protocol.
- ARP.

Every packet is repeated with a VLAN tag as well. The test starts the program, waits until the output pcap files stop growing (At most 60 seconds), sends `SIGINT` and checks:

1. Every output file contains all packets except ARP, in the same order, with the replaced MAC addresses and without any other changes.
2. Flow statistics: exactly six flows per queue (IPv4 and IPv6 with TCP, UDP, ICMP/ICMPv6) with the expected numbers of packets and bytes, `RX` equals `TX`, the flows are not repeated in different files.
3. The counters of every forward lcore equal the expected values: `Invalid packets` = 0, `Dropped packets` = 20, `Not tracked packets` = 160, all others = 0.
4. The number of lcores in the counter files equals `forward`, and the set of lcore numbers matches the set of numbers of the flow files.

Manual start:

```bash
python3 tests/base_test.py --binary-path build/debug/src/dpdk_forwarder --work-path build/debug/tests/base_test
python3 tests/base_test.py --binary-path build/release/src/dpdk_forwarder --work-path build/release/tests/base_test
```

### 5.2. `af_packet_test.py` (Only with `-DEXECUTE_SUDO_TESTS=ON`, run as root)

A test of the `af_packet` mode on a real Linux kernel network with real TCP. The test:

1. Creates two network namespaces (Client and server) and three veth pairs:
   - `virt_eth_rx` ↔ client and `virt_eth_tx` ↔ server - the forward path through the program.
   - Client ↔ server - the return path directly, bypassing the program.

   The names `virt_eth_rx` and `virt_eth_tx` are taken from `af_packet_test_config.ini`. IPv6 is disabled, `rp_filter` is off (The route is asymmetric), neighbors are static, the MAC address of the server equals `dst_mac`.
2. Starts the program on `virt_eth_rx` and `virt_eth_tx`.
3. Starts a TCP server and a TCP client in their namespaces and sends 50 messages of different lengths.
4. Checks that all messages are received unchanged and in the same order.
5. Checks the client → server flow in the statistics: `RX` equals `TX`, the size is not less than the size of the sent data.
6. Checks that the counters `Lost packets`, `Dropped RX flows`, `Dropped TX flows`, `Flow storage overflows` and `Missed trackings` are zero.
7. Sends `SIGINT` to the program, waits for it to stop, removes the namespaces and interfaces and checks that nothing is left in the system.

Manual start:

```bash
sudo python3 tests/af_packet_test.py --binary-path build/debug/src/dpdk_forwarder --work-path build/debug/tests/af_packet_test
sudo python3 tests/af_packet_test.py --binary-path build/release/src/dpdk_forwarder --work-path build/release/tests/af_packet_test
```

Requirements: root, Python 3.12 or newer, `ip`, `ethtool`, `sysctl`.
To check that the system has been left in its previous state, compare the output of `ip -br link` and `ip netns list` before and after the run.
