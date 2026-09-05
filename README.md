# xdp-socket

xdp-socket is a performant socket interface that uses XDP and XSK for UDP packets

## Setup

- Setup dependencies for XDP: https://github.com/xdp-project/xdp-tutorial/blob/main/setup_dependencies.org

- Clone https://github.com/xdp-project/xdp-tools and run:
  ```sh
  sudo make install
  ```

## Build
Build and install the xdp and userspace programs in the root directory of this repository with:
```sh
make
sudo make install
```

## Examples

The directories `server` and `client` provide a minimal request-reply example using `xdp_sockets`

### Server

Run:
```sh
make
```
inside the directory `server` to build the server

Usage:
```sh
sudo ./server -a <interface_ip> -p <port> [-q queue (default: 0)]
```

Example:
```sh
sudo ./server -a 192.168.100.6 -p 8888
```

### Client

Run:
```sh
make
```
inside the directory `client` to build the client

Usage:
```sh
sudo ./client -a <interface_ip> -d <dest_ip> -p <port> [-q queue (default: 0)]
```

Example:
```sh
sudo ./client -a 192.168.100.5 -d 192.168.100.6 -p 8888
```

## Notes

The client **MUST** call `xdp_bind` to receive replies, a port will not be assigned and binded to if a packet is sent before `xdp_bind` is called

## Neper

See https://github.com/guoalex1/neper/tree/xdp-socket for an example of xdp-socket integration

In the xdp-socket branch, run
```sh
make xdp
```
to build with xdp-sockets (this will require xdp-sockets to be installed to the system via make install)

All tests can be run with the usual commands, udp_rr and udp_stream will use xdp-sockets

Note that the ip address of the interface must be supplied in the command line for xdp-socket creation: for the server this is done with the -H (or --host) flag, and for the client with the -L (--local-hosts) flag

## Aeron

See https://github.com/guoalex1/aeron/tree/xdp-sockets for an Aeron media driver that uses xdp-socket as its UDP transport. Install xdp-socket on both hosts first (see Build above).

### Build

Build the driver and samples on both hosts, and grant the driver the capabilities it needs:
```sh
cd ~/aeron
cppbuild/cppbuild --build-aeron-driver --no-tests --skip-archive-api -DAERON_ENABLE_XDP=ON
sudo setcap cap_net_admin,cap_net_raw,cap_bpf+ep cppbuild/Release/binaries/aeronmd_s
```

### Ping-pong test (cping/cpong)

Start the media driver on both hosts:
```sh
AERON_UDP_CHANNEL_TRANSPORT_BINDINGS_MEDIA=xdp \
AERON_SENDER_IDLE_STRATEGY=spin AERON_RECEIVER_IDLE_STRATEGY=spin \
AERON_CONDUCTOR_IDLE_STRATEGY=spin \
~/aeron/cppbuild/Release/binaries/aeronmd_s
```

The `xdp-queue` URI parameter (default: 0) selects the NIC queue, e.g. `aeron:udp?endpoint=<ip>:<port>|xdp-queue=1`. The NIC must steer the channel's traffic to that queue (`sudo ethtool -N <iface> flow-type udp4 dst-ip <ip> dst-port <port> action <queue>`)

Run the server on one host:
```sh
~/aeron/cppbuild/Release/binaries/cpong \
  -c 'aeron:udp?endpoint=<PONG_HOST_IP>:20123' -C 'aeron:udp?endpoint=<PING_HOST_IP>:20124'
```

Then the client on the other:
```sh
~/aeron/cppbuild/Release/binaries/cping \
  -c 'aeron:udp?endpoint=<PONG_HOST_IP>:20123' -C 'aeron:udp?endpoint=<PING_HOST_IP>:20124' \
  -m 100000 -w 10000 -L 32
```

### Benchmarks

https://github.com/guoalex1/benchmarks/tree/xdp-sockets extends [aeron-io/benchmarks](https://github.com/aeron-io/benchmarks) harness with a `c-xdp` driver entry. It requires a JDK (17+) and `numactl` on both hosts, and passwordless SSH to both hosts from the orchestrator.

Build the package and unpack it on both hosts:
```sh
cd ~/aeron-benchmarks && ./gradlew deployTar
mkdir -p ~/benchmarks-run && tar xf build/distributions/benchmarks.tar -C ~/benchmarks-run
```

Link the driver into the harness on both hosts:
```sh
ln -sfn ~/aeron/cppbuild/Release/binaries/aeronmd_s ~/benchmarks-run/scripts/aeron/aeronmd
```

Raise the socket buffer limits on both hosts for the UDP baseline:
```sh
sudo sysctl -w net.core.rmem_max=16777216 net.core.wmem_max=16777216
```

Modify the configuration in `remote-testing.sh` (SSH addresses, `JAVA_HOME`, paths, CPU cores, channel URIs), then run:
```sh
./remote-testing.sh [context-name]
```

Results are downloaded as `scripts/aeron-echo-<timestamp>-{client,server}.tar.gz`. Extract the client archive and aggregate the latency histograms:
```sh
tar xzf scripts/aeron-echo-<timestamp>-client.tar.gz -C <dir>
scripts/aggregate-results <dir>
```
