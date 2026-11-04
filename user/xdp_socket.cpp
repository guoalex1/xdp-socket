#include <ifaddrs.h>         // getifaddrs, freeifaddrs
#include <linux/if_link.h>   // XDP_FLAGS_SKB_MODE
#include <linux/if_packet.h> // struct sockaddr_ll
#include <net/if.h>          // IF_NAMESIZE
#include <netinet/if_ether.h>// struct ethhdr
#include <netinet/ip.h>      // struct iphdr
#include <netinet/udp.h>     // struct udphdr
#include <poll.h>            // poll
#include <sys/uio.h>         // struct iovec
#include <assert.h>
#include <unistd.h>
#include <xdp/xsk.h>
#include <bpf/bpf.h>
#include <fcntl.h>
#include <arpa/inet.h>

#include "xdp_socket.h"
#include "arp.h"
#include "uint_map.h"
#include "xdp_loader.h"
#include "shared_umem.h"
#include "../common/xdp_filter_abi.h"

#define TESTING_ENABLE_ASSERTIONS 1
#include "syscall_macro.h"

#define MIN(a, b) \
({ __typeof__ (a) _a = (a); \
    __typeof__ (b) _b = (b); \
  _a <= _b ? _a : _b; })

struct xsk_queue {
    struct xsk_ring_prod tx;
    struct xsk_ring_cons rx;
    struct xsk_socket* socket;
    struct xsk_shared_umem* su;
    void* buffer;
    int fd;
    uint32_t slot;
    bool bound;
    uint32_t queue;
    uint32_t ifindex;
    interface_xdp_state* xdp_state;
    char smac[ETH_ALEN];
    uint32_t saddr;
    uint16_t sport;
    uint32_t daddr;
    uint16_t dport;
    uint32_t bind_ip;
    int status_flags;
};

struct filter_bind_addr {
    uint32_t ip;
    uint16_t port;
    uint16_t queue;
};

static uint_map<xsk_queue*> fd_to_xsk = {};

static xsk_queue* find_xsk(int fd)
{
    xsk_queue** entry = map_find(&fd_to_xsk, fd);
    return (entry == NULL) ? NULL : *entry;
}

static uint32_t checksum_nofold(void* data, size_t len, uint32_t sum)
{
	uint16_t* words = (uint16_t*)data;

	for (size_t i = 0; i < len / 2; i++) {
		sum += words[i];
    }

	if (len & 1) {
		sum += ((unsigned char*)data)[len - 1];
    }

	return sum;
}

static uint16_t checksum_fold(void* data, size_t len, uint32_t sum)
{
	sum = checksum_nofold(data, len, sum);

	while (sum > 0xFFFF) {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }

	return ~sum;
}

static void release_tx(struct xsk_shared_umem* su)
{
    uint32_t idx = 0;
    int completed = xsk_ring_cons__peek(&su->comp, su->queue_length, &idx);
    for (int i = 0; i < completed; ++i) {
        su->tx_free[su->tx_free_top] = *xsk_ring_cons__comp_addr(&su->comp, idx + i);
        ++su->tx_free_top;
    }
    if (completed > 0) {
        xsk_ring_cons__release(&su->comp, completed);
    }
}

// Returns size
static uint32_t setup_ipv4_pkt(void* data, const struct iovec* iov, size_t iovcnt, size_t len, uint32_t daddr, uint16_t dport, const char* smac, const char* dmac, uint32_t saddr, uint16_t sport)
{
    struct ethhdr* eth = (struct ethhdr*)data;
    struct iphdr* iph = (struct iphdr*)(eth + 1);
    struct udphdr* udph = (struct udphdr*)(iph + 1);
    char* payload = (char*)(udph + 1);

    size_t offset = 0;
    for (size_t i = 0; i < iovcnt; i++) {
        memcpy(payload + offset, iov[i].iov_base, iov[i].iov_len);
        offset += iov[i].iov_len;
    }

    memcpy(eth->h_source, smac, ETH_ALEN);
    memcpy(eth->h_dest, dmac, ETH_ALEN);
    eth->h_proto = htons(ETH_P_IP);

    udph->source = (sport == 0) ? dport : sport;
    udph->dest = dport;
    udph->len = htons(sizeof(struct udphdr) + len);
    udph->check = 0;

    iph->version = 4;
    iph->ihl = 5;
    iph->protocol = IPPROTO_UDP;
    iph->tot_len = htons(sizeof(*iph) + sizeof(*udph) + len);
    iph->ttl = 64;
    iph->daddr = daddr;
    iph->saddr = saddr;
    iph->check = 0;
    iph->check = checksum_fold(iph, sizeof(*iph), 0);

    uint32_t sum = (iph->saddr >> 16) & 0xFFFF;
    sum += (iph->saddr) & 0xFFFF;
    sum += (iph->daddr >> 16) & 0xFFFF;
    sum += (iph->daddr) & 0xFFFF;
    sum = checksum_nofold(udph, sizeof(*udph) + len, sum);
    sum += htons(IPPROTO_UDP);
    sum += udph->len;
    udph->check = checksum_fold(NULL, 0, sum);

    return sizeof(*eth) + sizeof(*iph) + sizeof(*udph) + len;
}

void xdp_init_config(struct xdp_socket_config* config)
{
    if (config != nullptr) {
        config->queue = 0;
        config->queue_length = 16;
        config->xdp_flags = 0;
    }
}

int xdp_socket(int socket_family, int socket_type, int protocol, const struct xdp_socket_config* config)
{
    if (socket_type != SOCK_DGRAM || config == nullptr) {
        return socket(socket_family, socket_type, protocol);
    }

    if (config->iface_ip == nullptr) {
        fprintf(stderr, "Interface ip is required for xdp_socket creation\n");
        return -1;
    }

    uint32_t saddr = 0;
    if (inet_pton(AF_INET, config->iface_ip, &saddr) != 1) {
        fprintf(stderr, "Invalid IP address format: %s\n", config->iface_ip);
        return -1;
    }

    if (config->queue >= XDP_FILTER_MAX_QUEUE_IDS || config->queue_length == 0 || (config->queue_length & (config->queue_length - 1)) != 0) {
        fprintf(stderr, "Queue must be below %u and queue_length a power of two\n", XDP_FILTER_MAX_QUEUE_IDS);
        errno = EINVAL;
        return -1;
    }

    struct ifaddrs* ifaddr;
    SYSCALL(getifaddrs(&ifaddr));

    char ifname[IF_NAMESIZE];
    bool ifname_found = false;
    // Get ifname from ip
    for (struct ifaddrs* ifa = ifaddr; ifa; ifa = ifa->ifa_next) {
        if (ifa->ifa_addr != NULL && ifa->ifa_addr->sa_family == AF_INET && saddr == ((struct sockaddr_in*)ifa->ifa_addr)->sin_addr.s_addr) {
            strncpy(ifname, ifa->ifa_name, IF_NAMESIZE);
            ifname_found = true;
            break;
        }
    }

    if (!ifname_found) {
        fprintf(stderr, "Interface name could not be found from ip: %s\n", config->iface_ip);
        freeifaddrs(ifaddr);
        return -1;
    }

    // Use ifname to find mac address
    char smac[ETH_ALEN] = {0};
    uint32_t ifindex = 0;
    for (struct ifaddrs* ifa = ifaddr; ifa; ifa = ifa->ifa_next) {
        if (!strcmp(ifa->ifa_name, ifname) && ifa->ifa_addr != NULL && ifa->ifa_addr->sa_family == AF_PACKET) {
            struct sockaddr_ll* lladdr = (struct sockaddr_ll*)ifa->ifa_addr;
            assert(lladdr->sll_halen == ETH_ALEN);
            memcpy(smac, lladdr->sll_addr, ETH_ALEN);
            ifindex = lladdr->sll_ifindex;
            break;
        }
    }

    freeifaddrs(ifaddr);

    struct xsk_shared_umem* su = shared_umem_find_or_create(ifindex, config->queue, config->queue_length);
    if (su == NULL) {
        return -1;
    }

    int slot = shared_umem_alloc_slot(su);
    if (slot < 0) {
        fprintf(stderr, "Queue %u already has %u sockets\n", config->queue, XDP_FILTER_MAX_SOCKS_PER_QUEUE);
        return -1;
    }

    struct xsk_queue* xsk = (struct xsk_queue*)calloc(1, sizeof(*xsk));
    assert(xsk != NULL);

    xsk->su = su;
    xsk->buffer = su->buffer;
    xsk->slot = slot;
    xsk->queue = config->queue;
    xsk->ifindex = ifindex;
    xsk->saddr = saddr;
    memcpy(xsk->smac, smac, ETH_ALEN);

    const struct xsk_socket_config scfg = { .rx_size = config->queue_length,
                                            .tx_size = config->queue_length,
                                            .libbpf_flags = XSK_LIBXDP_FLAGS__INHIBIT_PROG_LOAD, // don't load default xdp program
                                            .xdp_flags = config->xdp_flags,
                                            .bind_flags = XDP_USE_NEED_WAKEUP | XDP_ZEROCOPY };
    if (xsk_socket__create_shared(&xsk->socket, ifname, config->queue, su->umem, &xsk->rx, &xsk->tx, &su->fill, &su->comp, &scfg) != 0) {
        fprintf(stderr, "Failed to create xsk socket on %s queue %u\n", ifname, config->queue);
        free(xsk);
        shared_umem_free_slot(su, ifindex, config->queue, slot);
        return -1;
    }
    xsk->fd = xsk_socket__fd(xsk->socket);

    xsk->xdp_state = load_xdp_filter(ifindex);
    if (xsk->xdp_state == NULL) {
        fprintf(stderr, "Failed to load XDP filter for %s\n", ifname);
        xsk_socket__delete(xsk->socket);
        free(xsk);
        shared_umem_free_slot(su, ifindex, config->queue, slot);
        return -1;
    }

    map_insert_or_assign(&fd_to_xsk, xsk->fd, &xsk);
    return xsk->fd;
}

int xdp_bind(int sockfd, const struct sockaddr* addr, socklen_t addrlen)
{
    xsk_queue* xsk = find_xsk(sockfd);

    if (xsk == NULL) {
        return bind(sockfd, addr, addrlen);
    }

    if (xsk->bound) {
        errno = EINVAL;
        return -1;
    }

    struct filter_bind_addr bind_addr = {0};

    if (addr->sa_family == AF_INET && addrlen >= sizeof(struct sockaddr_in)) {
        struct sockaddr_in* sin = (struct sockaddr_in*)addr;
        bind_addr.ip = sin->sin_addr.s_addr;
        bind_addr.port = sin->sin_port;
        bind_addr.queue = xsk->queue;
    } else {
        return -1;
    }

    uint32_t map_index = xsk->queue * XDP_FILTER_MAX_SOCKS_PER_QUEUE + xsk->slot;
    if (bpf_map_update_elem(xsk->xdp_state->xsk_map_fd, &map_index, &xsk->fd, BPF_ANY) < 0) {
        fprintf(stderr, "Failed to update xsk map\n");
        return -1;
    }

    uint32_t slot = xsk->slot;
    if (bpf_map_update_elem(xsk->xdp_state->bind_map_fd, &bind_addr, &slot, BPF_NOEXIST) < 0) {
        if (errno == EEXIST) {
            errno = EADDRINUSE;
        }
        return -1;
    }

    xsk->bound = true;
    xsk->bind_ip = bind_addr.ip;
    xsk->sport = bind_addr.port;

    return 0;
}

int xdp_connect(int sockfd, const struct sockaddr* addr, socklen_t addrlen)
{
    xsk_queue* xsk = find_xsk(sockfd);

    if (xsk == NULL) {
        return connect(sockfd, addr, addrlen);
    }

    xsk->daddr = ((sockaddr_in*)addr)->sin_addr.s_addr;
    xsk->dport = ((sockaddr_in*)addr)->sin_port;

    return 0;
}

static int prepare_send_msg(const xsk_queue* xsk, const struct msghdr* msg, size_t* size, uint32_t* daddr, uint16_t* dport, char* dmac)
{
    *size = 0;
    for (size_t i = 0; i < msg->msg_iovlen; ++i) {
        *size += msg->msg_iov[i].iov_len;
    }

    if (sizeof(struct ethhdr) + sizeof(struct iphdr) + sizeof(struct udphdr) + *size > XSK_UMEM__DEFAULT_FRAME_SIZE) {
        errno = EMSGSIZE;
        return -1;
    }

    struct sockaddr_in* dest_addr = (msg->msg_name != nullptr && msg->msg_namelen >= sizeof(struct sockaddr_in))
                                    ? (struct sockaddr_in*)msg->msg_name
                                    : nullptr;
    *daddr = (dest_addr == nullptr) ? xsk->daddr : dest_addr->sin_addr.s_addr;
    *dport = (dest_addr == nullptr) ? xsk->dport : dest_addr->sin_port;

    return get_mac(xsk->ifindex, xsk->saddr, xsk->smac, *daddr, dmac);
}

ssize_t xdp_sendmsg(int sockfd, const struct msghdr* msg, int flags)
{
    if (find_xsk(sockfd) == NULL) {
        return sendmsg(sockfd, msg, flags);
    }

    if (msg == nullptr) {
        errno = EFAULT;
        return -1;
    }

    struct mmsghdr m = {};
    m.msg_hdr = *msg;
    if (xdp_sendmmsg(sockfd, &m, 1, flags) != 1) {
        return -1;
    }

    return m.msg_len;
}

int xdp_sendmmsg(int sockfd, struct mmsghdr* msgvec, unsigned int vlen, int flags)
{
    xsk_queue* xsk = find_xsk(sockfd);
    if (xsk == NULL) {
        return sendmmsg(sockfd, msgvec, vlen, flags);
    }

    if (msgvec == nullptr) {
        errno = EFAULT;
        return -1;
    }

    if (vlen == 0) {
        return 0;
    }

    size_t size;
    uint32_t daddr;
    uint16_t dport;
    char dmac[ETH_ALEN] = {0};
    if (prepare_send_msg(xsk, &msgvec[0].msg_hdr, &size, &daddr, &dport, dmac) != 0) {
        return -1;
    }

    uint32_t batch = MIN(xsk_prod_nb_free(&xsk->tx, vlen), vlen);

    struct xsk_shared_umem* su = xsk->su;

    su_lock(su);
    if (su->tx_free_top < batch) {
        release_tx(su);
    }
    uint32_t frames = MIN(su->tx_free_top, batch);
    uint32_t idx = 0;
    xsk_ring_prod__reserve(&xsk->tx, frames, &idx);
    for (uint32_t i = 0; i < frames; ++i) {
        --su->tx_free_top;
        xsk_ring_prod__tx_desc(&xsk->tx, idx + i)->addr = su->tx_free[su->tx_free_top];
    }
    su_unlock(su);

    if (frames == 0) {
        errno = EAGAIN;
        return -1;
    }

    uint32_t sent = 0;
    for (; sent < frames; ++sent) {
        struct msghdr* msg = &msgvec[sent].msg_hdr;
        if (sent > 0 && prepare_send_msg(xsk, msg, &size, &daddr, &dport, dmac) != 0) {
            break;
        }

        struct xdp_desc* tx_desc = xsk_ring_prod__tx_desc(&xsk->tx, idx + sent);
        void* data = xsk_umem__get_data(xsk->buffer, tx_desc->addr);

        // TODO: msg_control
        tx_desc->len = setup_ipv4_pkt(data, msg->msg_iov, msg->msg_iovlen, size, daddr, dport, xsk->smac, dmac, xsk->saddr, xsk->sport);
        msgvec[sent].msg_len = size;
    }

    if (sent < frames) {
        su_lock(su);
        for (uint32_t i = sent; i < frames; ++i) {
            su->tx_free[su->tx_free_top] = xsk_ring_prod__tx_desc(&xsk->tx, idx + i)->addr;
            ++su->tx_free_top;
        }
        su_unlock(su);

        // TODO: replace with xsk_ring_prod__cancel when available
        xsk->tx.cached_prod -= frames - sent; // cancel unused reserved slots
    }

    xsk_ring_prod__submit(&xsk->tx, sent);
    if (xsk_ring_prod__needs_wakeup(&xsk->tx)) {
        sendto(xsk->fd, nullptr, 0, MSG_DONTWAIT, nullptr, 0);
    }

    return sent;
}

ssize_t xdp_sendto(int sockfd, const void* buf, size_t size, int flags, const struct sockaddr* dest_addr, socklen_t addrlen)
{
    struct iovec iov = { (void*)buf, size };
    struct msghdr msg = {};
    msg.msg_name = (void*)dest_addr;
    msg.msg_namelen = addrlen;
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    return xdp_sendmsg(sockfd, &msg, flags);
}

ssize_t xdp_send(int sockfd, const void* buf, size_t size, int flags)
{
    return xdp_sendto(sockfd, buf, size, flags, nullptr, 0);
}

static size_t copy_rx_frame(void* data, struct msghdr* msg)
{
    // XDP filter guarantees IPv4 UDP packets
    struct ethhdr* eth = (struct ethhdr*)data;
    struct iphdr* iph = (struct iphdr*)(eth + 1);
    struct udphdr* udph = (struct udphdr*)(iph + 1);
    char* payload = (char*)(udph + 1);
    size_t payload_size = ntohs(udph->len) - sizeof(struct udphdr);

    size_t copied = 0;
    for (size_t i = 0; i < msg->msg_iovlen && copied < payload_size; ++i) {
        size_t remaining = payload_size - copied;
        size_t size = MIN(msg->msg_iov[i].iov_len, remaining);
        memcpy(msg->msg_iov[i].iov_base, payload + copied, size);
        copied += size;
    }

    msg->msg_flags = 0;
    if (copied < payload_size) {
        msg->msg_flags |= MSG_TRUNC;
    }

    if (msg->msg_name != nullptr && msg->msg_namelen > 0) {
        struct sockaddr_in sin = {};
        sin.sin_family = AF_INET;
        sin.sin_addr.s_addr = iph->saddr;
        sin.sin_port = udph->source;

        size_t copy_len = MIN(msg->msg_namelen, sizeof(struct sockaddr_in));
        memcpy(msg->msg_name, &sin, copy_len);
        msg->msg_namelen = sizeof(struct sockaddr_in);
    }

    // TODO: msg_control
    msg->msg_controllen = 0;

    return copied;
}

ssize_t xdp_recvmsg(int sockfd, struct msghdr* msg, int flags)
{
    if (find_xsk(sockfd) == NULL) {
        return recvmsg(sockfd, msg, flags);
    }

    if (msg == nullptr) {
        errno = EFAULT;
        return -1;
    }

    struct mmsghdr m = {};
    m.msg_hdr = *msg;
    if (xdp_recvmmsg(sockfd, &m, 1, flags, nullptr) != 1) {
        return -1;
    }

    *msg = m.msg_hdr;
    return m.msg_len;
}

int xdp_recvmmsg(int sockfd, struct mmsghdr* msgvec, unsigned int vlen, int flags, struct timespec* timeout)
{
    xsk_queue* xsk = find_xsk(sockfd);

    if (xsk == NULL) {
        return recvmmsg(sockfd, msgvec, vlen, flags, timeout);
    }

    if (msgvec == nullptr) {
        errno = EFAULT;
        return -1;
    }

    // TODO: timeout
    struct xsk_shared_umem* su = xsk->su;

    uint32_t received = 0;
    while (received < vlen) {
        uint32_t rx_idx;
        uint32_t n = xsk_ring_cons__peek(&xsk->rx, vlen - received, &rx_idx);

        if (n == 0) {
            if ((flags & MSG_DONTWAIT) || (xsk->status_flags & O_NONBLOCK)) {
                break;
            }

            struct pollfd fds = { xsk->fd, POLLIN };
            poll(&fds, 1, -1);

            n = xsk_ring_cons__peek(&xsk->rx, vlen - received, &rx_idx);
            if (n == 0) {
                break;
            }
        }

        for (uint32_t i = 0; i < n; ++i) {
            const struct xdp_desc* desc = xsk_ring_cons__rx_desc(&xsk->rx, rx_idx + i);
            void* data = xsk_umem__get_data(xsk->buffer, xsk_umem__add_offset_to_addr(desc->addr));
            msgvec[received + i].msg_len = copy_rx_frame(data, &msgvec[received + i].msg_hdr);
        }

        su_lock(su);
        uint32_t refill = MIN(xsk_prod_nb_free(&su->fill, n), n);
        uint32_t fill_idx = 0;
        xsk_ring_prod__reserve(&su->fill, refill, &fill_idx);
        for (uint32_t i = 0; i < refill; ++i) {
            const struct xdp_desc* desc = xsk_ring_cons__rx_desc(&xsk->rx, rx_idx + i);
            *xsk_ring_prod__fill_addr(&su->fill, fill_idx + i) = xsk_umem__extract_addr(desc->addr);
        }
        xsk_ring_prod__submit(&su->fill, refill);
        su_unlock(su);

        xsk_ring_cons__release(&xsk->rx, n);

        received += n;

        if (flags & MSG_WAITFORONE) {
            flags |= MSG_DONTWAIT;
        }
    }

    if (received == 0 && vlen > 0) {
        errno = EAGAIN;
        return -1;
    }

    return received;
}

ssize_t xdp_recvfrom(int sockfd, void* buf, size_t size, int flags, struct sockaddr* src_addr, socklen_t* addrlen)
{
    struct iovec iov = { buf, size };
    struct msghdr msg = {};
    msg.msg_name = src_addr;
    msg.msg_namelen = (addrlen != nullptr) ? *addrlen : 0;
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;

    ssize_t ret = xdp_recvmsg(sockfd, &msg, flags);

    if (ret >= 0 && src_addr != nullptr && addrlen != nullptr) {
        *addrlen = msg.msg_namelen;
    }

    return ret;
}

ssize_t xdp_recv(int sockfd, void* buf, size_t size, int flags)
{
    return xdp_recvfrom(sockfd, buf, size, flags, nullptr, nullptr);
}

int xdp_close(int fd)
{
    xsk_queue* xsk = find_xsk(fd);

    if (xsk == NULL) {
        return close(fd);
    }

    if (xsk->bound) {
        struct filter_bind_addr key = {0};
        key.ip = xsk->bind_ip;
        key.port = xsk->sport;
        key.queue = xsk->queue;
        bpf_map_delete_elem(xsk->xdp_state->bind_map_fd, &key);

        uint32_t map_index = xsk->queue * XDP_FILTER_MAX_SOCKS_PER_QUEUE + xsk->slot;
        bpf_map_delete_elem(xsk->xdp_state->xsk_map_fd, &map_index);
    }

    if (xsk->socket != NULL) {
        xsk_socket__delete(xsk->socket);
    }

    shared_umem_free_slot(xsk->su, xsk->ifindex, xsk->queue, xsk->slot);

    release_xdp_filter(xsk->ifindex);

    map_erase(&fd_to_xsk, fd);
    free(xsk);

    return 0;
}

int xdp_fcntl(int fd, int cmd, ...)
{
    int result;
    va_list args;
    va_start(args, cmd);

    xsk_queue* xsk = find_xsk(fd);

    if (xsk == NULL) {
        switch (cmd) {
            case F_GETFL:
            case F_GETFD: {
                result = fcntl(fd, cmd);
                break;
            }
            case F_SETFL: {
                int flags = va_arg(args, int);
                result = fcntl(fd, cmd, flags);
                break;
            }
            case F_DUPFD: {
                int min_fd = va_arg(args, int);
                result = fcntl(fd, cmd, min_fd);
                break;
            }
            case F_SETLK:
            case F_SETLKW:
            case F_GETLK: {
                struct flock* fl = va_arg(args, struct flock*);
                result = fcntl(fd, cmd, fl);
                break;
            }
            default: {
                void* arg = va_arg(args, void*);
                result = fcntl(fd, cmd, arg);
                break;
            }
        }
    } else {
        switch (cmd) {
            case F_GETFL: {
                result = xsk->status_flags;
                break;
            }
            case F_SETFL: {
                int flags = va_arg(args, int);
                xsk->status_flags |= flags;
                result = 0;
                return flags;
            }
            default: {
                errno = EINVAL;
                result = -1;
                break;
            }
        }
    }

    va_end(args);
    return result;
}

int xdp_getsockopt(int sockfd, int level, int optname, void* optval, socklen_t* optlen)
{
    if (find_xsk(sockfd) == NULL) {
        return getsockopt(sockfd, level, optname, optval, optlen);
    }

    return -1;
}

int xdp_setsockopt(int sockfd, int level, int optname, const void* optval, socklen_t optlen)
{
    if (find_xsk(sockfd) == NULL) {
        return setsockopt(sockfd, level, optname, optval, optlen);
    }

    return -1;
}
