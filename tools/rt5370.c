/*
 * rt5370 — Native ARM64 CLI controller for Ralink RT5370 (rt2800usb) on Android Termux & Linux Chroot
 * Pure C11: Linux finit_module/delete_module syscalls + ioctl + raw nl80211 Generic Netlink (zero iw dependency)
 * Target: Infinix HOT 30i (X669C) & aarch64 Linux environments
 */

#define _GNU_SOURCE
#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/genetlink.h>
#include <linux/netlink.h>
#include <linux/nl80211.h>
#include <net/if.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef SYS_finit_module
#define SYS_finit_module 273
#endif
#ifndef SYS_delete_module
#define SYS_delete_module 106
#endif

#define NLA_ALIGN_LEN(x) (((x) + 3U) & ~3U)
#define NLA_HDRLEN_VAL ((int)NLA_ALIGN_LEN(sizeof(struct nlattr)))

static const char *MOD_ORDER[] = {
    "eeprom_93cx6",
    "rc80211_minstrel",
    "rt2x00lib",
    "rt2x00usb",
    "rt2800lib",
    "rt2800usb",
};
#define NUM_MODS ((int)(sizeof(MOD_ORDER) / sizeof(MOD_ORDER[0])))

static const char *MOD_SEARCH_DIRS[] = {
    "/data/adb/modules/innovatex_ralink_rt5370/modules",
    "/opt/rt5370/modules",
    "/data/local/tmp/rt5370_test",
};

static const char *FW_SEARCH_DIRS[] = {
    "/data/adb/modules/innovatex_ralink_rt5370/system/vendor/firmware",
    "/opt/rt5370/firmware",
    "/data/local/tmp/rt5370_test",
};

/* ---------- Utility helpers ---------- */

static bool file_exists(const char *path) {
    struct stat st;
    return stat(path, &st) == 0;
}

static bool read_line_file(const char *path, char *buf, size_t sz) {
    FILE *f = fopen(path, "r");
    if (!f) return false;
    if (!fgets(buf, (int)sz, f)) {
        fclose(f);
        return false;
    }
    fclose(f);
    size_t n = strlen(buf);
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r'))
        buf[--n] = '\0';
    return true;
}

static bool write_str_file(const char *path, const char *val) {
    int fd = open(path, O_WRONLY);
    if (fd < 0) return false;
    ssize_t r = write(fd, val, strlen(val));
    close(fd);
    return r >= 0;
}

static bool module_is_loaded(const char *name) {
    FILE *f = fopen("/proc/modules", "r");
    if (!f) return false;
    char line[256];
    size_t nlen = strlen(name);
    bool found = false;
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, name, nlen) == 0 && line[nlen] == ' ') {
            found = true;
            break;
        }
    }
    fclose(f);
    return found;
}

static int ensure_root_or_reexec(int argc, char **argv) {
    if (geteuid() == 0) return 0;

    char self[512];
    ssize_t n = readlink("/proc/self/exe", self, sizeof(self) - 1);
    if (n <= 0) {
        fprintf(stderr, "[-] Root required (run with su or sudo)\n");
        return -1;
    }
    self[n] = '\0';

    const char *su_paths[] = {"/system/bin/su", "/sbin/su", "/data/adb/ap/bin/su", "/usr/bin/su", "/bin/su"};
    const char *su = NULL;
    for (size_t i = 0; i < sizeof(su_paths) / sizeof(su_paths[0]); i++) {
        if (access(su_paths[i], X_OK) == 0) {
            su = su_paths[i];
            break;
        }
    }
    if (!su) {
        fprintf(stderr, "[-] Root required and 'su' binary not found\n");
        return -1;
    }

    char cmd[2048];
    size_t pos = 0;
    pos += (size_t)snprintf(cmd + pos, sizeof(cmd) - pos, "'%s'", self);
    for (int i = 1; i < argc && pos + 8 < sizeof(cmd); i++) {
        pos += (size_t)snprintf(cmd + pos, sizeof(cmd) - pos, " '");
        for (const char *p = argv[i]; *p && pos + 8 < sizeof(cmd); p++) {
            if (*p == '\'') {
                pos += (size_t)snprintf(cmd + pos, sizeof(cmd) - pos, "'\\''");
            } else {
                cmd[pos++] = *p;
            }
        }
        cmd[pos++] = '\'';
        cmd[pos] = '\0';
    }

    execl(su, "su", "-c", cmd, (char *)NULL);
    perror("execl(su)");
    return -1;
}

static bool iface_set_flags(const char *ifname, bool up);

static bool rename_iface(char *ifname, size_t sz, const char *newname) {
    if (geteuid() != 0) return false;
    if (strcmp(ifname, newname) == 0) return true;

    iface_set_flags(ifname, false);
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return false;
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    snprintf(ifr.ifr_name, IFNAMSIZ, "%s", ifname);
    snprintf(ifr.ifr_newname, IFNAMSIZ, "%s", newname);
    bool ok = (ioctl(fd, SIOCSIFNAME, &ifr) == 0);
    close(fd);
    if (ok) {
        snprintf(ifname, sz, "%s", newname);
    }
    return ok;
}

static void ensure_safe_ifname(char *ifname, size_t sz) {
    if (geteuid() != 0) return;
    if (strncmp(ifname, "wlan", 4) != 0 && strncmp(ifname, "p2p", 3) != 0 && strncmp(ifname, "ap", 2) != 0)
        return;

    /*
     * Stock MediaTek wlan_drv_gen4m.ko registers an inetaddr_notifier (netdev_event)
     * that blindly casts netdev_priv() on ANY interface starting with "wlan" or "p2p",
     * causing a kernel panic (LIST_POISON1) when an external USB dongle with an IPv4
     * address is unplugged. Renaming wlan1 -> ra0 bypasses wlan_drv_gen4m completely.
     */
    char oldname[IFNAMSIZ];
    snprintf(oldname, sizeof(oldname), "%s", ifname);
    if (rename_iface(ifname, sz, "ra0")) {
        fprintf(stderr, "[i] Renamed %s -> ra0 (anti-MTK wlan_drv_gen4m panic guard)\n", oldname);
    }
}

/* Auto-detect rt2800usb network interface (and safely rename wlan* -> ra0) */
static bool find_rt_iface(char *out, size_t out_sz) {
    DIR *d = opendir("/sys/class/net");
    if (!d) return false;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        char drv_link[512], target[512];
        snprintf(drv_link, sizeof(drv_link), "/sys/class/net/%s/device/driver", de->d_name);
        ssize_t n = readlink(drv_link, target, sizeof(target) - 1);
        if (n > 0) {
            target[n] = '\0';
            const char *base = strrchr(target, '/');
            base = base ? base + 1 : target;
            if (strcmp(base, "rt2800usb") == 0) {
                snprintf(out, out_sz, "%.*s", (int)(out_sz - 1), de->d_name);
                closedir(d);
                ensure_safe_ifname(out, out_sz);
                return true;
            }
        }
    }
    closedir(d);
    return false;
}

static bool iface_set_flags(const char *ifname, bool up) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return false;
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    snprintf(ifr.ifr_name, IFNAMSIZ, "%s", ifname);
    if (ioctl(fd, SIOCGIFFLAGS, &ifr) < 0) {
        close(fd);
        return false;
    }
    if (up)
        ifr.ifr_flags |= (IFF_UP | IFF_RUNNING);
    else
        ifr.ifr_flags &= ~IFF_UP;
    bool ok = (ioctl(fd, SIOCSIFFLAGS, &ifr) == 0);
    close(fd);
    return ok;
}

static bool iface_is_up(const char *ifname) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return false;
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    snprintf(ifr.ifr_name, IFNAMSIZ, "%s", ifname);
    bool up = false;
    if (ioctl(fd, SIOCGIFFLAGS, &ifr) == 0)
        up = (ifr.ifr_flags & IFF_UP) != 0;
    close(fd);
    return up;
}

static bool iface_get_ipv4(const char *ifname, char *ip_out, size_t sz) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return false;
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    snprintf(ifr.ifr_name, IFNAMSIZ, "%s", ifname);
    bool ok = false;
    if (ioctl(fd, SIOCGIFADDR, &ifr) == 0) {
        struct sockaddr_in *sin = (struct sockaddr_in *)&ifr.ifr_addr;
        if (inet_ntop(AF_INET, &sin->sin_addr, ip_out, (socklen_t)sz))
            ok = true;
    }
    close(fd);
    return ok;
}

static int freq_to_chan(int freq) {
    if (freq == 2484) return 14;
    if (freq >= 2412 && freq <= 2472) return (freq - 2407) / 5;
    if (freq >= 5180 && freq <= 5825) return (freq - 5000) / 5;
    return 0;
}

static int chan_to_freq(int ch) {
    if (ch == 14) return 2484;
    if (ch >= 1 && ch <= 13) return 2407 + ch * 5;
    return 0;
}

static const char *iftype_str(uint32_t t) {
    switch (t) {
        case NL80211_IFTYPE_STATION: return "managed";
        case NL80211_IFTYPE_MONITOR: return "monitor";
        case NL80211_IFTYPE_AP: return "AP";
        case NL80211_IFTYPE_ADHOC: return "IBSS";
        case NL80211_IFTYPE_P2P_CLIENT: return "P2P-client";
        case NL80211_IFTYPE_P2P_GO: return "P2P-GO";
        default: return "unknown";
    }
}

/* ---------- Minimal Generic Netlink / nl80211 engine ---------- */

typedef struct {
    uint8_t buf[4096];
    struct nlmsghdr *nlh;
    struct genlmsghdr *genl;
} genl_req_t;

static void genl_init(genl_req_t *r, uint16_t type, uint16_t flags, uint8_t cmd, uint32_t seq) {
    memset(r, 0, sizeof(*r));
    r->nlh = (struct nlmsghdr *)r->buf;
    r->nlh->nlmsg_type = type;
    r->nlh->nlmsg_flags = flags;
    r->nlh->nlmsg_seq = seq;
    r->nlh->nlmsg_pid = (uint32_t)getpid();
    r->nlh->nlmsg_len = NLMSG_LENGTH(GENL_HDRLEN);
    r->genl = (struct genlmsghdr *)NLMSG_DATA(r->nlh);
    r->genl->cmd = cmd;
    r->genl->version = 1;
}

static void genl_put_attr(genl_req_t *r, uint16_t type, const void *data, uint16_t len) {
    uint32_t off = NLMSG_ALIGN(r->nlh->nlmsg_len);
    struct nlattr *na = (struct nlattr *)(r->buf + off);
    na->nla_type = type;
    na->nla_len = (uint16_t)(NLA_HDRLEN_VAL + len);
    if (len > 0 && data)
        memcpy((uint8_t *)na + NLA_HDRLEN_VAL, data, len);
    r->nlh->nlmsg_len = off + NLA_ALIGN_LEN(na->nla_len);
}

static void genl_put_u32(genl_req_t *r, uint16_t type, uint32_t val) {
    genl_put_attr(r, type, &val, sizeof(val));
}

static void genl_put_str(genl_req_t *r, uint16_t type, const char *s) {
    genl_put_attr(r, type, s, (uint16_t)(strlen(s) + 1));
}

static int genl_open_sock(void) {
    int fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_GENERIC);
    if (fd < 0) return -1;
    struct sockaddr_nl sa;
    memset(&sa, 0, sizeof(sa));
    sa.nl_family = AF_NETLINK;
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        close(fd);
        return -1;
    }
    struct timeval tv = { .tv_sec = 4, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    return fd;
}

static int genl_send_ack(int fd, genl_req_t *req) {
    struct sockaddr_nl sa;
    memset(&sa, 0, sizeof(sa));
    sa.nl_family = AF_NETLINK;
    if (sendto(fd, req->buf, req->nlh->nlmsg_len, 0, (struct sockaddr *)&sa, sizeof(sa)) < 0)
        return -errno;

    uint8_t rx[8192];
    ssize_t n = recv(fd, rx, sizeof(rx), 0);
    if (n < 0) return -errno;
    for (struct nlmsghdr *h = (struct nlmsghdr *)rx; NLMSG_OK(h, (unsigned)n); h = NLMSG_NEXT(h, n)) {
        if (h->nlmsg_type == NLMSG_ERROR) {
            struct nlmsgerr *err = (struct nlmsgerr *)NLMSG_DATA(h);
            return err->error; /* 0 = ACK OK, negative = -errno */
        }
    }
    return 0;
}

static int nl80211_get_family_id(int fd) {
    genl_req_t req;
    genl_init(&req, GENL_ID_CTRL, NLM_F_REQUEST, CTRL_CMD_GETFAMILY, 1);
    genl_put_str(&req, CTRL_ATTR_FAMILY_NAME, "nl80211");

    struct sockaddr_nl sa;
    memset(&sa, 0, sizeof(sa));
    sa.nl_family = AF_NETLINK;
    if (sendto(fd, req.buf, req.nlh->nlmsg_len, 0, (struct sockaddr *)&sa, sizeof(sa)) < 0)
        return -1;

    uint8_t rx[8192];
    ssize_t n = recv(fd, rx, sizeof(rx), 0);
    if (n < 0) return -1;

    for (struct nlmsghdr *h = (struct nlmsghdr *)rx; NLMSG_OK(h, (unsigned)n); h = NLMSG_NEXT(h, n)) {
        if (h->nlmsg_type == NLMSG_ERROR) return -1;
        uint8_t *p = (uint8_t *)NLMSG_DATA(h) + GENL_HDRLEN;
        int rem = (int)h->nlmsg_len - (int)NLMSG_LENGTH(GENL_HDRLEN);
        while (rem >= NLA_HDRLEN_VAL) {
            struct nlattr *na = (struct nlattr *)p;
            if (na->nla_len < NLA_HDRLEN_VAL || na->nla_len > rem) break;
            if (na->nla_type == CTRL_ATTR_FAMILY_ID && na->nla_len >= NLA_HDRLEN_VAL + 2) {
                uint16_t fid;
                memcpy(&fid, p + NLA_HDRLEN_VAL, 2);
                return (int)fid;
            }
            int step = (int)NLA_ALIGN_LEN(na->nla_len);
            p += step;
            rem -= step;
        }
    }
    return -1;
}

#define RT_ROUTE_TABLE "200"
#define RT_RULE_PRIO   "100"
#define RT_WLAN0_PRIO  "90"

typedef struct {
    uint32_t iftype;
    uint32_t freq;
    uint32_t txpower_mbm;
    char ssid[64];
    bool ok;
} iface_nl_info_t;

static iface_nl_info_t nl80211_get_iface_info(unsigned int ifindex) {
    iface_nl_info_t info;
    memset(&info, 0, sizeof(info));
    int fd = genl_open_sock();
    if (fd < 0) return info;
    int fid = nl80211_get_family_id(fd);
    if (fid < 0) { close(fd); return info; }

    genl_req_t req;
    genl_init(&req, (uint16_t)fid, NLM_F_REQUEST, NL80211_CMD_GET_INTERFACE, 2);
    genl_put_u32(&req, NL80211_ATTR_IFINDEX, ifindex);

    struct sockaddr_nl sa;
    memset(&sa, 0, sizeof(sa));
    sa.nl_family = AF_NETLINK;
    if (sendto(fd, req.buf, req.nlh->nlmsg_len, 0, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        close(fd);
        return info;
    }

    uint8_t rx[8192];
    ssize_t n = recv(fd, rx, sizeof(rx), 0);
    close(fd);
    if (n < 0) return info;

    for (struct nlmsghdr *h = (struct nlmsghdr *)rx; NLMSG_OK(h, (unsigned)n); h = NLMSG_NEXT(h, n)) {
        if (h->nlmsg_type == NLMSG_ERROR) return info;
        uint8_t *p = (uint8_t *)NLMSG_DATA(h) + GENL_HDRLEN;
        int rem = (int)h->nlmsg_len - (int)NLMSG_LENGTH(GENL_HDRLEN);
        info.ok = true;
        while (rem >= NLA_HDRLEN_VAL) {
            struct nlattr *na = (struct nlattr *)p;
            if (na->nla_len < NLA_HDRLEN_VAL || na->nla_len > rem) break;
            int atype = na->nla_type & NLA_TYPE_MASK;
            int alen = (int)na->nla_len - NLA_HDRLEN_VAL;
            uint8_t *aval = p + NLA_HDRLEN_VAL;
            if (atype == NL80211_ATTR_IFTYPE && alen >= 4)
                memcpy(&info.iftype, aval, 4);
            else if (atype == NL80211_ATTR_WIPHY_FREQ && alen >= 4)
                memcpy(&info.freq, aval, 4);
            else if (atype == NL80211_ATTR_WIPHY_TX_POWER_LEVEL && alen >= 4)
                memcpy(&info.txpower_mbm, aval, 4);
            else if (atype == NL80211_ATTR_SSID && alen > 0) {
                size_t cpy = (size_t)alen < sizeof(info.ssid) - 1 ? (size_t)alen : sizeof(info.ssid) - 1;
                for (size_t k = 0; k < cpy; k++)
                    info.ssid[k] = (aval[k] >= 32 && aval[k] < 127) ? (char)aval[k] : '.';
                info.ssid[cpy] = '\0';
            }
            int step = (int)NLA_ALIGN_LEN(na->nla_len);
            p += step;
            rem -= step;
        }
    }
    return info;
}

static int nl80211_set_iftype(unsigned int ifindex, uint32_t iftype) {
    int fd = genl_open_sock();
    if (fd < 0) return -errno;
    int fid = nl80211_get_family_id(fd);
    if (fid < 0) { close(fd); return -ENOENT; }

    genl_req_t req;
    genl_init(&req, (uint16_t)fid, NLM_F_REQUEST | NLM_F_ACK, NL80211_CMD_SET_INTERFACE, 3);
    genl_put_u32(&req, NL80211_ATTR_IFINDEX, ifindex);
    genl_put_u32(&req, NL80211_ATTR_IFTYPE, iftype);
    int rc = genl_send_ack(fd, &req);
    close(fd);
    return rc;
}

static int nl80211_set_channel(unsigned int ifindex, int ch) {
    int freq = chan_to_freq(ch);
    if (freq == 0) return -EINVAL;

    int fd = genl_open_sock();
    if (fd < 0) return -errno;
    int fid = nl80211_get_family_id(fd);
    if (fid < 0) { close(fd); return -ENOENT; }

    genl_req_t req;
    genl_init(&req, (uint16_t)fid, NLM_F_REQUEST | NLM_F_ACK, NL80211_CMD_SET_WIPHY, 4);
    genl_put_u32(&req, NL80211_ATTR_IFINDEX, ifindex);
    genl_put_u32(&req, NL80211_ATTR_WIPHY_FREQ, (uint32_t)freq);
    genl_put_u32(&req, NL80211_ATTR_CHANNEL_WIDTH, NL80211_CHAN_WIDTH_20_NOHT);
    int rc = genl_send_ack(fd, &req);
    close(fd);
    return rc;
}

/* ---------- Scan dump via raw nl80211 ---------- */

typedef struct {
    uint8_t bssid[6];
    char ssid[64];
    int freq;
    int32_t signal_mbm;
    uint16_t cap;
    uint32_t bss_status;
    bool has_status;
    bool has_rsn;
    bool has_wpa;
} bss_entry_t;

static void parse_ies(const uint8_t *ie, int len, bss_entry_t *e);

/* Query cached BSS list via NL80211_CMD_GET_SCAN to find currently associated AP */
static bool nl80211_get_associated_bss(unsigned int ifindex, bss_entry_t *out) {
    memset(out, 0, sizeof(*out));
    int fd = genl_open_sock();
    if (fd < 0) return false;
    int fid = nl80211_get_family_id(fd);
    if (fid < 0) { close(fd); return false; }

    genl_req_t req;
    genl_init(&req, (uint16_t)fid, NLM_F_REQUEST | NLM_F_DUMP, NL80211_CMD_GET_SCAN, 12);
    genl_put_u32(&req, NL80211_ATTR_IFINDEX, ifindex);

    struct sockaddr_nl sa;
    memset(&sa, 0, sizeof(sa));
    sa.nl_family = AF_NETLINK;
    if (sendto(fd, req.buf, req.nlh->nlmsg_len, 0, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        close(fd);
        return false;
    }

    static uint8_t rx[65536];
    bool done = false;
    bool found = false;

    while (!done) {
        ssize_t n = recv(fd, rx, sizeof(rx), 0);
        if (n <= 0) break;
        for (struct nlmsghdr *h = (struct nlmsghdr *)rx; NLMSG_OK(h, (unsigned)n); h = NLMSG_NEXT(h, n)) {
            if (h->nlmsg_type == NLMSG_DONE || h->nlmsg_type == NLMSG_ERROR) {
                done = true;
                break;
            }
            uint8_t *p = (uint8_t *)NLMSG_DATA(h) + GENL_HDRLEN;
            int rem = (int)h->nlmsg_len - (int)NLMSG_LENGTH(GENL_HDRLEN);
            while (rem >= NLA_HDRLEN_VAL) {
                struct nlattr *na = (struct nlattr *)p;
                if (na->nla_len < NLA_HDRLEN_VAL || na->nla_len > rem) break;
                if ((na->nla_type & NLA_TYPE_MASK) == NL80211_ATTR_BSS) {
                    bss_entry_t e;
                    memset(&e, 0, sizeof(e));
                    uint8_t *bp = p + NLA_HDRLEN_VAL;
                    int brem = (int)na->nla_len - NLA_HDRLEN_VAL;
                    while (brem >= NLA_HDRLEN_VAL) {
                        struct nlattr *ba = (struct nlattr *)bp;
                        if (ba->nla_len < NLA_HDRLEN_VAL || ba->nla_len > brem) break;
                        int bt = ba->nla_type & NLA_TYPE_MASK;
                        uint8_t *bv = bp + NLA_HDRLEN_VAL;
                        int bl = (int)ba->nla_len - NLA_HDRLEN_VAL;
                        if (bt == NL80211_BSS_BSSID && bl >= 6) {
                            memcpy(e.bssid, bv, 6);
                        } else if (bt == NL80211_BSS_FREQUENCY && bl >= 4) {
                            uint32_t f;
                            memcpy(&f, bv, 4);
                            e.freq = (int)f;
                        } else if (bt == NL80211_BSS_SIGNAL_MBM && bl >= 4) {
                            memcpy(&e.signal_mbm, bv, 4);
                        } else if (bt == NL80211_BSS_STATUS && bl >= 4) {
                            memcpy(&e.bss_status, bv, 4);
                            e.has_status = true;
                        } else if (bt == NL80211_BSS_INFORMATION_ELEMENTS && bl > 0) {
                            parse_ies(bv, bl, &e);
                        }
                        int bstep = (int)NLA_ALIGN_LEN(ba->nla_len);
                        bp += bstep;
                        brem -= bstep;
                    }
                    if (e.has_status && (e.bss_status == NL80211_BSS_STATUS_ASSOCIATED ||
                                         e.bss_status == NL80211_BSS_STATUS_IBSS_JOINED)) {
                        *out = e;
                        found = true;
                    }
                }
                int step = (int)NLA_ALIGN_LEN(na->nla_len);
                p += step;
                rem -= step;
            }
        }
    }
    close(fd);
    return found;
}

static int cmp_bss_signal(const void *a, const void *b) {
    const bss_entry_t *ba = (const bss_entry_t *)a;
    const bss_entry_t *bb = (const bss_entry_t *)b;
    if (bb->signal_mbm > ba->signal_mbm) return 1;
    if (bb->signal_mbm < ba->signal_mbm) return -1;
    return 0;
}

static void parse_ies(const uint8_t *ie, int len, bss_entry_t *e) {
    int i = 0;
    while (i + 2 <= len) {
        uint8_t id = ie[i];
        uint8_t ilen = ie[i + 1];
        if (i + 2 + ilen > len) break;
        const uint8_t *val = ie + i + 2;
        if (id == 0 && ilen > 0) {
            size_t cpy = ilen < sizeof(e->ssid) - 1 ? ilen : sizeof(e->ssid) - 1;
            for (size_t k = 0; k < cpy; k++)
                e->ssid[k] = (val[k] >= 32 && val[k] < 127) ? (char)val[k] : '.';
            e->ssid[cpy] = '\0';
        } else if (id == 48) {
            e->has_rsn = true;
        } else if (id == 221 && ilen >= 4 && val[0] == 0x00 && val[1] == 0x50 && val[2] == 0xf2 && val[3] == 0x01) {
            e->has_wpa = true;
        }
        i += 2 + ilen;
    }
}

static int cmd_scan(void) {
    char ifname[IFNAMSIZ];
    if (!find_rt_iface(ifname, sizeof(ifname))) {
        fprintf(stderr, "[-] No rt2800usb interface found. Run 'rt5370 load' and plug OTG dongle.\n");
        return 1;
    }
    unsigned int ifidx = if_nametoindex(ifname);
    iface_nl_info_t info = nl80211_get_iface_info(ifidx);
    if (info.ok && info.iftype == NL80211_IFTYPE_MONITOR) {
        fprintf(stderr, "[!] %s is currently in monitor mode. Run 'rt5370 managed' first to scan.\n", ifname);
        return 1;
    }
    if (!iface_is_up(ifname)) {
        if (!iface_set_flags(ifname, true)) {
            perror("[-] Failed to bring interface up");
            return 1;
        }
        usleep(300000);
    }

    int fd = genl_open_sock();
    if (fd < 0) { perror("socket"); return 1; }
    int fid = nl80211_get_family_id(fd);
    if (fid < 0) { fprintf(stderr, "[-] nl80211 family not available\n"); close(fd); return 1; }

    genl_req_t req;
    genl_init(&req, (uint16_t)fid, NLM_F_REQUEST | NLM_F_ACK, NL80211_CMD_TRIGGER_SCAN, 10);
    genl_put_u32(&req, NL80211_ATTR_IFINDEX, ifidx);
    int rc = genl_send_ack(fd, &req);
    if (rc < 0 && rc != -EBUSY) {
        fprintf(stderr, "[-] Trigger scan failed: %s\n", strerror(-rc));
        close(fd);
        return 1;
    }
    printf("[+] Scanning on %s (2.4 GHz)...\n", ifname);
    sleep(3);

    genl_init(&req, (uint16_t)fid, NLM_F_REQUEST | NLM_F_DUMP, NL80211_CMD_GET_SCAN, 11);
    genl_put_u32(&req, NL80211_ATTR_IFINDEX, ifidx);
    struct sockaddr_nl sa;
    memset(&sa, 0, sizeof(sa));
    sa.nl_family = AF_NETLINK;
    if (sendto(fd, req.buf, req.nlh->nlmsg_len, 0, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        perror("sendto");
        close(fd);
        return 1;
    }

    bss_entry_t list[128];
    int count = 0;
    static uint8_t rx[65536];
    bool done = false;

    while (!done) {
        ssize_t n = recv(fd, rx, sizeof(rx), 0);
        if (n <= 0) break;
        for (struct nlmsghdr *h = (struct nlmsghdr *)rx; NLMSG_OK(h, (unsigned)n); h = NLMSG_NEXT(h, n)) {
            if (h->nlmsg_type == NLMSG_DONE || h->nlmsg_type == NLMSG_ERROR) {
                done = true;
                break;
            }
            if (count >= 128) continue;
            uint8_t *p = (uint8_t *)NLMSG_DATA(h) + GENL_HDRLEN;
            int rem = (int)h->nlmsg_len - (int)NLMSG_LENGTH(GENL_HDRLEN);
            while (rem >= NLA_HDRLEN_VAL) {
                struct nlattr *na = (struct nlattr *)p;
                if (na->nla_len < NLA_HDRLEN_VAL || na->nla_len > rem) break;
                if ((na->nla_type & NLA_TYPE_MASK) == NL80211_ATTR_BSS) {
                    bss_entry_t e;
                    memset(&e, 0, sizeof(e));
                    strcpy(e.ssid, "<hidden>");
                    uint8_t *bp = p + NLA_HDRLEN_VAL;
                    int brem = (int)na->nla_len - NLA_HDRLEN_VAL;
                    bool has_bssid = false;
                    while (brem >= NLA_HDRLEN_VAL) {
                        struct nlattr *ba = (struct nlattr *)bp;
                        if (ba->nla_len < NLA_HDRLEN_VAL || ba->nla_len > brem) break;
                        int bt = ba->nla_type & NLA_TYPE_MASK;
                        uint8_t *bv = bp + NLA_HDRLEN_VAL;
                        int bl = (int)ba->nla_len - NLA_HDRLEN_VAL;
                        if (bt == NL80211_BSS_BSSID && bl >= 6) {
                            memcpy(e.bssid, bv, 6);
                            has_bssid = true;
                        } else if (bt == NL80211_BSS_FREQUENCY && bl >= 4) {
                            uint32_t f;
                            memcpy(&f, bv, 4);
                            e.freq = (int)f;
                        } else if (bt == NL80211_BSS_SIGNAL_MBM && bl >= 4) {
                            memcpy(&e.signal_mbm, bv, 4);
                        } else if (bt == NL80211_BSS_CAPABILITY && bl >= 2) {
                            memcpy(&e.cap, bv, 2);
                        } else if (bt == NL80211_BSS_INFORMATION_ELEMENTS && bl > 0) {
                            parse_ies(bv, bl, &e);
                        }
                        int bstep = (int)NLA_ALIGN_LEN(ba->nla_len);
                        bp += bstep;
                        brem -= bstep;
                    }
                    if (has_bssid) list[count++] = e;
                }
                int step = (int)NLA_ALIGN_LEN(na->nla_len);
                p += step;
                rem -= step;
            }
        }
    }
    close(fd);

    qsort(list, (size_t)count, sizeof(list[0]), cmp_bss_signal);
    printf("%-19s  %-3s  %-9s  %-9s  %s\n", "BSSID", "CH", "SIGNAL", "SEC", "SSID");
    printf("--------------------------------------------------------------------\n");
    for (int i = 0; i < count; i++) {
        const char *sec = list[i].has_rsn ? "WPA2" : (list[i].has_wpa ? "WPA" : ((list[i].cap & 0x0010) ? "WEP" : "OPEN"));
        printf("%02x:%02x:%02x:%02x:%02x:%02x  %-3d  %4d dBm   %-9s  %s\n",
               list[i].bssid[0], list[i].bssid[1], list[i].bssid[2],
               list[i].bssid[3], list[i].bssid[4], list[i].bssid[5],
               freq_to_chan(list[i].freq),
               list[i].signal_mbm / 100,
               sec,
               list[i].ssid);
    }
    printf("Found %d network(s).\n", count);
    return 0;
}

/* ---------- Load / Unload / Status / Connect ---------- */

static int cmd_load(void) {
    /* Ensure firmware rt2870.bin is reachable */
    if (!file_exists("/vendor/firmware/rt2870.bin")) {
        for (size_t i = 0; i < sizeof(FW_SEARCH_DIRS) / sizeof(FW_SEARCH_DIRS[0]); i++) {
            char fwp[512];
            snprintf(fwp, sizeof(fwp), "%s/rt2870.bin", FW_SEARCH_DIRS[i]);
            if (file_exists(fwp)) {
                if (write_str_file("/sys/module/firmware_class/parameters/path", FW_SEARCH_DIRS[i]))
                    printf("[i] Firmware fallback path -> %s\n", FW_SEARCH_DIRS[i]);
                break;
            }
        }
    }

    const char *mod_dir = NULL;
    for (size_t i = 0; i < sizeof(MOD_SEARCH_DIRS) / sizeof(MOD_SEARCH_DIRS[0]); i++) {
        char probe[512];
        snprintf(probe, sizeof(probe), "%s/rt2800usb.ko", MOD_SEARCH_DIRS[i]);
        if (file_exists(probe)) {
            mod_dir = MOD_SEARCH_DIRS[i];
            break;
        }
    }
    if (!mod_dir) {
        fprintf(stderr, "[-] Could not find rt2800usb.ko in APatch/chroot/tmp module dirs.\n");
        return 1;
    }

    printf("[+] Loading Ralink RT5370 stack from %s\n", mod_dir);
    for (int i = 0; i < NUM_MODS; i++) {
        if (module_is_loaded(MOD_ORDER[i])) {
            printf("  [=] %-18s already loaded\n", MOD_ORDER[i]);
            continue;
        }
        char path[512];
        snprintf(path, sizeof(path), "%s/%s.ko", mod_dir, MOD_ORDER[i]);
        int fd = open(path, O_RDONLY | O_CLOEXEC);
        if (fd < 0) {
            fprintf(stderr, "  [-] open(%s): %s\n", path, strerror(errno));
            return 1;
        }
        long rc = syscall(SYS_finit_module, fd, "", 0);
        int err = errno;
        close(fd);
        if (rc != 0 && err != EEXIST) {
            fprintf(stderr, "  [-] finit_module(%s): %s\n", MOD_ORDER[i], strerror(err));
            return 1;
        }
        printf("  [+] %-18s loaded\n", MOD_ORDER[i]);
    }

    usleep(300000);
    char ifname[IFNAMSIZ];
    if (find_rt_iface(ifname, sizeof(ifname)))
        printf("[+] Dongle ready: %s\n", ifname);
    else
        printf("[i] Modules loaded. Plug RT5370 OTG dongle to spawn ra0.\n");
    return 0;
}

static const char *get_ip_bin(void) {
    if (access("/system/bin/ip", X_OK) == 0) return "/system/bin/ip";
    if (access("/usr/bin/ip", X_OK) == 0) return "/usr/bin/ip";
    if (access("/sbin/ip", X_OK) == 0) return "/sbin/ip";
    return "ip";
}

static void run_ip_cmd(const char *args) {
    char cmd[256];
    snprintf(cmd, sizeof(cmd), "%s %s >/dev/null 2>&1", get_ip_bin(), args);
    int r = system(cmd);
    (void)r;
}

static bool get_android_eth_route(const char *ifname, char *gw_out, size_t gw_sz) {
    gw_out[0] = '\0';
    const char *ipbin = get_ip_bin();
    char cmd[256], line[256];
    snprintf(cmd, sizeof(cmd), "%s -4 route show table %s 2>/dev/null", ipbin, ifname);
    FILE *fp = popen(cmd, "r");
    bool has_default = false;
    if (fp) {
        while (fgets(line, sizeof(line), fp)) {
            if (strncmp(line, "default ", 8) == 0) {
                char *via = strstr(line, "via ");
                if (via) {
                    via += 4;
                    char *sp = via;
                    while (*sp && !isspace((unsigned char)*sp)) sp++;
                    size_t len = (size_t)(sp - via);
                    if (len > 0 && len < gw_sz) {
                        memcpy(gw_out, via, len);
                        gw_out[len] = '\0';
                    }
                }
                has_default = true;
                break;
            }
        }
        pclose(fp);
    }
    return has_default;
}

static bool get_route_table_info(const char *ifname, char *gw_out, size_t gw_sz, bool *rule_active, bool *is_android_eth) {
    gw_out[0] = '\0';
    *rule_active = false;
    *is_android_eth = false;

    /* Check Android native EthernetTracker table first (e.g. table eth0) */
    if (strncmp(ifname, "eth", 3) == 0 && get_android_eth_route(ifname, gw_out, gw_sz)) {
        *rule_active = true;
        *is_android_eth = true;
        return true;
    }

    const char *ipbin = get_ip_bin();
    char cmd[256], line[256];

    snprintf(cmd, sizeof(cmd), "%s rule show 2>/dev/null", ipbin);
    FILE *fp = popen(cmd, "r");
    if (fp) {
        while (fgets(line, sizeof(line), fp)) {
            if (strstr(line, RT_RULE_PRIO ":") && strstr(line, "lookup " RT_ROUTE_TABLE)) {
                *rule_active = true;
                break;
            }
        }
        pclose(fp);
    }

    snprintf(cmd, sizeof(cmd), "%s -4 route show table " RT_ROUTE_TABLE " 2>/dev/null", ipbin);
    fp = popen(cmd, "r");
    bool has_default = false;
    if (fp) {
        while (fgets(line, sizeof(line), fp)) {
            if (strncmp(line, "default ", 8) == 0 && strstr(line, ifname)) {
                char *via = strstr(line, "via ");
                if (via) {
                    via += 4;
                    char *sp = via;
                    while (*sp && !isspace((unsigned char)*sp)) sp++;
                    size_t len = (size_t)(sp - via);
                    if (len > 0 && len < gw_sz) {
                        memcpy(gw_out, via, len);
                        gw_out[len] = '\0';
                    }
                }
                has_default = true;
                break;
            }
        }
        pclose(fp);
    }
    return has_default;
}

static void stop_client_daemons(void) {
    const char *pids[] = {"/tmp/rt5370_wpa.pid", "/data/local/tmp/rt5370_wpa.pid",
                          "/tmp/rt5370_dhcp.pid", "/data/local/tmp/rt5370_dhcp.pid"};
    for (size_t i = 0; i < sizeof(pids) / sizeof(pids[0]); i++) {
        char buf[32];
        if (read_line_file(pids[i], buf, sizeof(buf))) {
            pid_t p = (pid_t)atoi(buf);
            if (p > 1) kill(p, SIGTERM);
            unlink(pids[i]);
        }
    }
    run_ip_cmd("rule del prio " RT_WLAN0_PRIO);
    run_ip_cmd("rule del prio " RT_RULE_PRIO);
    run_ip_cmd("route flush table " RT_ROUTE_TABLE);
    run_ip_cmd("route flush table 99");
}

static int cmd_unload(void) {
    stop_client_daemons();
    char ifname[IFNAMSIZ];
    if (find_rt_iface(ifname, sizeof(ifname)))
        iface_set_flags(ifname, false);

    for (int i = NUM_MODS - 1; i >= 0; i--) {
        if (!module_is_loaded(MOD_ORDER[i])) continue;
        long rc = syscall(SYS_delete_module, MOD_ORDER[i], O_NONBLOCK);
        if (rc != 0)
            fprintf(stderr, "  [!] rmmod %s: %s\n", MOD_ORDER[i], strerror(errno));
        else
            printf("  [-] %-18s unloaded\n", MOD_ORDER[i]);
    }
    return 0;
}

static int cmd_status(void) {
    int loaded = 0;
    printf("=== InnovaTex Ralink RT5370 Status ===\n");
    for (int i = 0; i < NUM_MODS; i++) {
        if (module_is_loaded(MOD_ORDER[i])) loaded++;
    }
    printf("Modules  : %d/%d loaded (", loaded, NUM_MODS);
    for (int i = 0; i < NUM_MODS; i++) {
        bool on = module_is_loaded(MOD_ORDER[i]);
        printf("%s:%s%s", MOD_ORDER[i], on ? "OK" : "-", i == NUM_MODS - 1 ? ")\n" : " ");
    }

    /* Check USB 148f:* */
    bool usb_found = false;
    DIR *d = opendir("/sys/bus/usb/devices");
    if (d) {
        struct dirent *de;
        while ((de = readdir(d)) != NULL) {
            if (de->d_name[0] == '.') continue;
            char vp[512], pp[512], prp[512], v[16], p[16], pr[128] = "Ralink USB";
            snprintf(vp, sizeof(vp), "/sys/bus/usb/devices/%s/idVendor", de->d_name);
            snprintf(pp, sizeof(pp), "/sys/bus/usb/devices/%s/idProduct", de->d_name);
            snprintf(prp, sizeof(prp), "/sys/bus/usb/devices/%s/product", de->d_name);
            if (read_line_file(vp, v, sizeof(v)) && read_line_file(pp, p, sizeof(p))) {
                if (strcasecmp(v, "148f") == 0) {
                    read_line_file(prp, pr, sizeof(pr));
                    printf("USB      : %s:%s (%s) [bus %s]\n", v, p, pr, de->d_name);
                    usb_found = true;
                }
            }
        }
        closedir(d);
    }
    if (!usb_found) printf("USB      : Not detected (plug OTG + enable OTG toggle)\n");

    char ifname[IFNAMSIZ];
    if (find_rt_iface(ifname, sizeof(ifname))) {
        char mac[64] = "?", ip[64] = "none", car[8] = "0";
        char mp[256], cp[256];
        snprintf(mp, sizeof(mp), "/sys/class/net/%s/address", ifname);
        snprintf(cp, sizeof(cp), "/sys/class/net/%s/carrier", ifname);
        read_line_file(mp, mac, sizeof(mac));
        read_line_file(cp, car, sizeof(car));
        bool up = iface_is_up(ifname);
        iface_get_ipv4(ifname, ip, sizeof(ip));
        unsigned int ifidx = if_nametoindex(ifname);
        iface_nl_info_t nl = nl80211_get_iface_info(ifidx);

        bss_entry_t assoc;
        bool has_assoc = (nl.ok && nl.iftype == NL80211_IFTYPE_STATION)
                         ? nl80211_get_associated_bss(ifidx, &assoc)
                         : false;

        int freq = (int)nl.freq;
        if (freq == 0 && has_assoc && assoc.freq > 0)
            freq = assoc.freq;
        int ch = freq_to_chan(freq);

        printf("Iface    : %s (%s) | MAC: %s\n", ifname, up ? "UP" : "DOWN", mac);
        if (nl.ok) {
            if (ch > 0)
                printf("Mode     : %s | Channel: %d (%d MHz) | TX Power: %.2f dBm\n",
                       iftype_str(nl.iftype), ch, freq, nl.txpower_mbm / 100.0);
            else
                printf("Mode     : %s | Channel: - | TX Power: %.2f dBm\n",
                       iftype_str(nl.iftype), nl.txpower_mbm / 100.0);
        } else {
            printf("Mode     : unknown (need root for nl80211)\n");
        }

        if (nl.ok && nl.iftype == NL80211_IFTYPE_MONITOR) {
            printf("Wi-Fi    : Monitor mode (capture / packet injection ready)\n");
        } else if (has_assoc || car[0] == '1') {
            const char *ssid_name = nl.ssid[0] ? nl.ssid : (assoc.ssid[0] ? assoc.ssid : "<hidden>");
            if (has_assoc) {
                printf("Wi-Fi    : Connected -> \"%s\" (%02x:%02x:%02x:%02x:%02x:%02x) | Signal: %d dBm\n",
                       ssid_name,
                       assoc.bssid[0], assoc.bssid[1], assoc.bssid[2],
                       assoc.bssid[3], assoc.bssid[4], assoc.bssid[5],
                       assoc.signal_mbm / 100);
            } else {
                printf("Wi-Fi    : Connected -> \"%s\"\n", ssid_name);
            }
        } else {
            printf("Wi-Fi    : Disconnected\n");
        }

        char gw[64] = "";
        bool rule_active = false;
        bool is_android_eth = false;
        bool route_ok = get_route_table_info(ifname, gw, sizeof(gw), &rule_active, &is_android_eth);
        const char *route_desc = "inactive";
        if (is_android_eth)
            route_desc = "Android Ethernet NATIVE (full Apps + DNS)";
        else if (route_ok && rule_active)
            route_desc = "table " RT_ROUTE_TABLE " ACTIVE (prio " RT_RULE_PRIO ")";
        else if (route_ok)
            route_desc = "table " RT_ROUTE_TABLE " (no rule)";
        printf("Network  : IP: %s | GW: %s | Route: %s\n",
               ip,
               gw[0] ? gw : "none",
               route_desc);
    } else {
        printf("Iface    : none (%d/%d modules loaded)\n", loaded, NUM_MODS);
    }
    return 0;
}

static int cmd_mode(uint32_t target_type, int ch) {
    char ifname[IFNAMSIZ];
    if (!find_rt_iface(ifname, sizeof(ifname))) {
        fprintf(stderr, "[-] No rt2800usb interface found. Run 'rt5370 load' and plug OTG.\n");
        return 1;
    }
    unsigned int ifidx = if_nametoindex(ifname);
    if (target_type == NL80211_IFTYPE_MONITOR) {
        stop_client_daemons();
        /* Rename eth0 -> ra0 so Android EthernetTracker never interferes with Monitor Mode */
        if (strncmp(ifname, "eth", 3) == 0 && rename_iface(ifname, sizeof(ifname), "ra0")) {
            printf("[i] Renamed eth0 -> ra0 for clean Monitor Mode\n");
            ifidx = if_nametoindex(ifname);
        }
    }

    iface_set_flags(ifname, false);
    int rc = nl80211_set_iftype(ifidx, target_type);
    if (rc < 0) {
        fprintf(stderr, "[-] Failed to set %s mode: %s\n", iftype_str(target_type), strerror(-rc));
        return 1;
    }
    if (!iface_set_flags(ifname, true)) {
        perror("[-] Failed to bring interface UP");
        return 1;
    }
    if (ch > 0) {
        rc = nl80211_set_channel(ifidx, ch);
        if (rc < 0)
            fprintf(stderr, "[!] Set channel %d failed: %s\n", ch, strerror(-rc));
    }
    iface_nl_info_t nl = nl80211_get_iface_info(ifidx);
    printf("[+] %s -> mode=%s ch=%d (%u MHz) UP\n",
           ifname, iftype_str(nl.iftype), freq_to_chan((int)nl.freq), nl.freq);
    return 0;
}

static int cmd_ch(int ch) {
    char ifname[IFNAMSIZ];
    if (!find_rt_iface(ifname, sizeof(ifname))) {
        fprintf(stderr, "[-] No rt2800usb interface found.\n");
        return 1;
    }
    if (ch < 1 || ch > 14) {
        fprintf(stderr, "[-] Channel must be 1..14\n");
        return 1;
    }
    unsigned int ifidx = if_nametoindex(ifname);
    int rc = nl80211_set_channel(ifidx, ch);
    if (rc < 0) {
        fprintf(stderr, "[-] Set channel %d failed: %s (ensure monitor mode is active)\n", ch, strerror(-rc));
        return 1;
    }
    printf("[+] %s channel -> %d (%d MHz)\n", ifname, ch, chan_to_freq(ch));
    return 0;
}

static int cmd_connect(const char *ssid, const char *psk) {
    char ifname[IFNAMSIZ];
    if (!find_rt_iface(ifname, sizeof(ifname))) {
        fprintf(stderr, "[-] No rt2800usb interface found. Run 'rt5370 load' and plug OTG.\n");
        return 1;
    }
    stop_client_daemons();
    unsigned int ifidx = if_nametoindex(ifname);
    iface_nl_info_t nl = nl80211_get_iface_info(ifidx);
    if (nl.ok && nl.iftype != NL80211_IFTYPE_STATION) {
        iface_set_flags(ifname, false);
        nl80211_set_iftype(ifidx, NL80211_IFTYPE_STATION);
    }

    /*
     * On Android, renaming ra0 -> eth0 causes Android's built-in EthernetTracker (filter: eth\d)
     * to adopt the Ralink dongle as a FIRST-CLASS Android Ethernet network (native IpClient DHCP,
     * ConnectivityService VALIDATED, dnsresolver/dnsproxyd) -> Chrome, YouTube, WA, and ALL Android
     * apps get full internet even in Airplane Mode, while still bypassing MTK wlan_drv_gen4m.ko!
     */
    bool android_env = file_exists("/system/bin/ip") && file_exists("/system/bin/ndc");
    if (android_env && strcmp(ifname, "eth0") != 0 && !file_exists("/sys/class/net/eth0")) {
        if (rename_iface(ifname, sizeof(ifname), "eth0")) {
            printf("[i] Renamed interface -> eth0 (Android native EthernetTracker mode)\n");
            usleep(400000);
        }
    }
    iface_set_flags(ifname, true);

    const char *wpa_bin = NULL;
    bool is_termux_wpa = false;
    if (access("/usr/bin/wpa_supplicant", X_OK) == 0) {
        wpa_bin = "/usr/bin/wpa_supplicant";
    } else if (access("/usr/sbin/wpa_supplicant", X_OK) == 0) {
        wpa_bin = "/usr/sbin/wpa_supplicant";
    } else if (access("/data/data/com.termux/files/usr/bin/wpa_supplicant", X_OK) == 0) {
        wpa_bin = "/data/data/com.termux/files/usr/bin/wpa_supplicant";
        is_termux_wpa = true;
    }
    if (!wpa_bin) {
        fprintf(stderr, "[-] wpa_supplicant not found. Install it (Arch: pacman -S wpa_supplicant | Termux: pkg install wpa-supplicant)\n");
        return 1;
    }

    const char *tmp_dir = file_exists("/data/local/tmp") ? "/data/local/tmp" : "/tmp";
    char conf[256], pidf[256], ctrl[256];
    snprintf(conf, sizeof(conf), "%s/rt5370_wpa.conf", tmp_dir);
    snprintf(pidf, sizeof(pidf), "%s/rt5370_wpa.pid", tmp_dir);
    snprintf(ctrl, sizeof(ctrl), "%s/rt5370_wpa_ctrl", tmp_dir);

    int cfd = open(conf, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (cfd < 0) { perror("open wpa.conf"); return 1; }
    FILE *cf = fdopen(cfd, "w");
    fprintf(cf, "ctrl_interface=%s\nupdate_config=0\nnetwork={\n\tssid=\"%s\"\n", ctrl, ssid);
    if (psk && psk[0] != '\0')
        fprintf(cf, "\tpsk=\"%s\"\n", psk);
    else
        fprintf(cf, "\tkey_mgmt=NONE\n");
    fprintf(cf, "}\n");
    fclose(cf);

    printf("[+] Connecting %s to \"%s\" via %s...\n", ifname, ssid, wpa_bin);
    pid_t wp = fork();
    if (wp == 0) {
        if (is_termux_wpa)
            setenv("LD_LIBRARY_PATH", "/data/data/com.termux/files/usr/lib", 1);
        execl(wpa_bin, "wpa_supplicant", "-B", "-Dnl80211", "-i", ifname, "-c", conf, "-P", pidf, (char *)NULL);
        _exit(127);
    }
    int st = 0;
    waitpid(wp, &st, 0);
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
        fprintf(stderr, "[-] wpa_supplicant failed to start (exit=%d)\n", WEXITSTATUS(st));
        return 1;
    }

    char car_path[256], car[8];
    snprintf(car_path, sizeof(car_path), "/sys/class/net/%s/carrier", ifname);
    bool linked = false;
    for (int i = 0; i < 24; i++) {
        usleep(500000);
        if (read_line_file(car_path, car, sizeof(car)) && car[0] == '1') {
            linked = true;
            break;
        }
    }
    if (!linked) {
        fprintf(stderr, "[-] Timed out waiting for L2 Wi-Fi association (check password/signal).\n");
        return 1;
    }
    printf("[+] Associated with \"%s\"! Waiting for IP via DHCP...\n", ssid);

    /* If Android EthernetTracker adopted eth0, let Android's native IpClient handle DHCP + DNS + Apps! */
    bool android_eth_ready = false;
    if (android_env && strcmp(ifname, "eth0") == 0) {
        printf("[i] Waiting for Android EthernetTracker (native DHCP + DNS)...\n");
        for (int i = 0; i < 16; i++) {
            usleep(500000);
            char tmp_ip[64] = "";
            char tmp_gw[64] = "";
            if (iface_get_ipv4(ifname, tmp_ip, sizeof(tmp_ip)) && get_android_eth_route(ifname, tmp_gw, sizeof(tmp_gw))) {
                android_eth_ready = true;
                break;
            }
        }
        if (android_eth_ready) {
            /* Sync resolv.conf for Termux & chrootarch CLI tools too */
            int sr = system(
                "for rc in /data/data/com.termux/files/usr/etc/resolv.conf /data/local/tmp/chrootarch/etc/resolv.conf; do "
                "  if [ -d \"$(dirname \"$rc\")\" ]; then "
                "    printf 'nameserver 1.1.1.1\\nnameserver 8.8.8.8\\n' > \"$rc\"; "
                "    chmod 0644 \"$rc\" 2>/dev/null || true; "
                "  fi; "
                "done");
            (void)sr;
        } else {
            printf("[i] Android EthernetTracker did not assign IP in 8s, falling back to manual DHCP + table 200...\n");
        }
    }

    /* Fallback DHCP + Android Policy Routing (table 200 prio 100) + DNS */
    if (!android_eth_ready && (access("/usr/bin/dhcpcd", X_OK) == 0 || access("/sbin/dhcpcd", X_OK) == 0)) {
        const char *dh = access("/usr/bin/dhcpcd", X_OK) == 0 ? "/usr/bin/dhcpcd" : "/sbin/dhcpcd";
        pid_t dp = fork();
        if (dp == 0) {
            execl(dh, "dhcpcd", "-1", "-4", ifname, (char *)NULL);
            _exit(127);
        }
        waitpid(dp, &st, 0);
        /* Mirror routes into dedicated table 200 (prio 100) so Android netd never flushes it */
        char sync_cmd[2048];
        snprintf(sync_cmd, sizeof(sync_cmd),
                 "IPBIN=%s; "
                 "GW=$($IPBIN -4 route show dev %s | awk '/default/{print $3; exit}'); "
                 "NET=$($IPBIN -4 route show dev %s proto kernel | awk '{print $1; exit}'); "
                 "SRC=$($IPBIN -4 addr show dev %s | awk '/inet /{split($2,a,\"/\"); print a[1]; exit}'); "
                 "W0IP=$($IPBIN -4 addr show dev wlan0 2>/dev/null | awk '/inet /{split($2,a,\"/\"); print a[1]; exit}'); "
                 "$IPBIN rule del prio " RT_WLAN0_PRIO " 2>/dev/null || true; "
                 "$IPBIN rule del prio " RT_RULE_PRIO " 2>/dev/null || true; "
                 "$IPBIN route flush table " RT_ROUTE_TABLE " 2>/dev/null || true; "
                 "[ -n \"$W0IP\" ] && $IPBIN rule add from \"$W0IP\" lookup wlan0 prio " RT_WLAN0_PRIO " 2>/dev/null || true; "
                 "[ -n \"$NET\" ] && [ -n \"$SRC\" ] && $IPBIN route replace \"$NET\" dev %s scope link src \"$SRC\" table " RT_ROUTE_TABLE "; "
                 "if [ -n \"$GW\" ]; then "
                 "  $IPBIN route replace \"$GW/32\" dev %s scope link table " RT_ROUTE_TABLE " 2>/dev/null || true; "
                 "  $IPBIN route replace default via \"$GW\" dev %s onlink table " RT_ROUTE_TABLE "; "
                 "  $IPBIN rule add from all lookup " RT_ROUTE_TABLE " prio " RT_RULE_PRIO "; "
                 "fi; "
                 "printf 'nameserver 1.1.1.1\\nnameserver 8.8.8.8\\n' > /etc/resolv.conf",
                 get_ip_bin(), ifname, ifname, ifname, ifname, ifname, ifname);
        int sr = system(sync_cmd);
        (void)sr;
    } else if (!android_eth_ready && access("/data/adb/ap/bin/busybox", X_OK) == 0) {
        char hook[256];
        snprintf(hook, sizeof(hook), "%s/rt5370_udhcpc.sh", tmp_dir);
        int hfd = open(hook, O_WRONLY | O_CREAT | O_TRUNC, 0755);
        if (hfd >= 0) {
            FILE *hf = fdopen(hfd, "w");
            fprintf(hf,
                    "#!/system/bin/sh\n"
                    "case \"$1\" in\n"
                    "  bound|renew)\n"
                    "    /system/bin/ip addr flush dev \"$interface\"\n"
                    "    /system/bin/ip addr add \"$ip/$mask\" dev \"$interface\"\n"
                    "    /system/bin/ip rule del prio " RT_WLAN0_PRIO " 2>/dev/null || true\n"
                    "    /system/bin/ip rule del prio " RT_RULE_PRIO " 2>/dev/null || true\n"
                    "    /system/bin/ip route flush table " RT_ROUTE_TABLE " 2>/dev/null || true\n"
                    "    W0IP=$(/system/bin/ip -4 addr show dev wlan0 2>/dev/null | sed -n 's/.*inet \\([0-9.]*\\)\\/.*/\\1/p' | head -n 1)\n"
                    "    [ -n \"$W0IP\" ] && /system/bin/ip rule add from \"$W0IP\" lookup wlan0 prio " RT_WLAN0_PRIO " 2>/dev/null || true\n"
                    "    NET=$(/system/bin/ip -4 route show dev \"$interface\" proto kernel 2>/dev/null | head -n 1 | cut -d' ' -f1)\n"
                    "    [ -n \"$NET\" ] && /system/bin/ip route replace \"$NET\" dev \"$interface\" scope link src \"$ip\" table " RT_ROUTE_TABLE " 2>/dev/null || true\n"
                    "    GW=$(echo \"$router\" | cut -d' ' -f1)\n"
                    "    if [ -n \"$GW\" ]; then\n"
                    "      /system/bin/ip route replace \"$GW/32\" dev \"$interface\" scope link src \"$ip\" table " RT_ROUTE_TABLE " 2>/dev/null || true\n"
                    "      /system/bin/ip route replace default via \"$GW\" dev \"$interface\" onlink table " RT_ROUTE_TABLE "\n"
                    "      /system/bin/ip route replace default via \"$GW\" dev \"$interface\" onlink table main 2>/dev/null || true\n"
                    "      /system/bin/ip rule add from all lookup " RT_ROUTE_TABLE " prio " RT_RULE_PRIO "\n"
                    "    fi\n"
                    "    for rc in /data/data/com.termux/files/usr/etc/resolv.conf /data/local/tmp/chrootarch/etc/resolv.conf; do\n"
                    "      if [ -d \"$(dirname \"$rc\")\" ]; then\n"
                    "        {\n"
                    "          for d in $dns; do echo \"nameserver $d\"; done\n"
                    "          echo \"nameserver 1.1.1.1\"\n"
                    "          echo \"nameserver 8.8.8.8\"\n"
                    "        } > \"$rc\"\n"
                    "        chmod 0644 \"$rc\" 2>/dev/null || true\n"
                    "      fi\n"
                    "    done\n"
                    "    ;;\n"
                    "esac\n");
            fclose(hf);
        }
        pid_t dp = fork();
        if (dp == 0) {
            execl("/data/adb/ap/bin/busybox", "busybox", "udhcpc", "-n", "-q", "-t", "5", "-i", ifname, "-s", hook, (char *)NULL);
            _exit(127);
        }
        waitpid(dp, &st, 0);
    } else if (!android_eth_ready) {
        fprintf(stderr, "[!] Associated, but no dhcpcd/busybox udhcpc found for automatic IP.\n");
    }

    char ip[64] = "none", gw[64] = "";
    bool rule_active = false;
    bool is_android_eth = false;
    iface_get_ipv4(ifname, ip, sizeof(ip));
    bool route_ok = get_route_table_info(ifname, gw, sizeof(gw), &rule_active, &is_android_eth);
    printf("[+] Connected: %s | IP=%s | GW=%s | Route=%s\n",
           ifname, ip, gw[0] ? gw : "none",
           is_android_eth ? "Android Ethernet NATIVE (full Apps + DNS)"
                          : ((route_ok && rule_active) ? "table " RT_ROUTE_TABLE " ACTIVE" : "FAILED"));
    return 0;
}

static void usage(void) {
    printf(
        "InnovaTex Ralink RT5370 Controller (rt5370) — Pure C / nl80211\n"
        "Usage:\n"
        "  rt5370 status                  Show modules, USB, mode, SSID, signal, IP & route\n"
        "  rt5370 load                    Load 6 kernel modules + firmware fallback\n"
        "  rt5370 unload                  Stop daemons & unload all 6 modules cleanly\n"
        "  rt5370 up | down               Bring ra0 interface UP / DOWN\n"
        "  rt5370 scan                    Scan 2.4 GHz Wi-Fi SSIDs (pure nl80211)\n"
        "  rt5370 monitor [ch]            Switch ra0 to Monitor Mode (optional ch 1-14)\n"
        "  rt5370 managed                 Switch ra0 back to Managed (Station) mode\n"
        "  rt5370 ch <1-14>               Set channel in Monitor Mode\n"
        "  rt5370 connect <SSID> [PASS]   Connect ra0 to Wi-Fi AP + DHCP + table 200 route\n"
        "  rt5370 disconnect              Disconnect ra0 & clean routing table 200\n"
    );
}

int main(int argc, char **argv) {
    if (argc < 2 || strcmp(argv[1], "-h") == 0 || strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "help") == 0) {
        usage();
        return 0;
    }

    const char *cmd = argv[1];
    if (strcmp(cmd, "status") == 0) {
        if (geteuid() != 0)
            (void)ensure_root_or_reexec(argc, argv); /* Re-exec as root if su exists for nl80211/routes */
        return cmd_status();
    }

    if (ensure_root_or_reexec(argc, argv) != 0)
        return 1;

    if (strcmp(cmd, "load") == 0) return cmd_load();
    if (strcmp(cmd, "unload") == 0) return cmd_unload();
    if (strcmp(cmd, "scan") == 0) return cmd_scan();
    if (strcmp(cmd, "up") == 0 || strcmp(cmd, "down") == 0) {
        char ifname[IFNAMSIZ];
        if (!find_rt_iface(ifname, sizeof(ifname))) {
            fprintf(stderr, "[-] No rt2800usb interface found.\n");
            return 1;
        }
        bool up = (strcmp(cmd, "up") == 0);
        if (!iface_set_flags(ifname, up)) { perror("ioctl"); return 1; }
        printf("[+] %s -> %s\n", ifname, up ? "UP" : "DOWN");
        return 0;
    }
    if (strcmp(cmd, "monitor") == 0) {
        int ch = (argc >= 3) ? atoi(argv[2]) : 0;
        return cmd_mode(NL80211_IFTYPE_MONITOR, ch);
    }
    if (strcmp(cmd, "managed") == 0)
        return cmd_mode(NL80211_IFTYPE_STATION, 0);
    if (strcmp(cmd, "ch") == 0) {
        if (argc < 3) { fprintf(stderr, "Usage: rt5370 ch <1-14>\n"); return 1; }
        return cmd_ch(atoi(argv[2]));
    }
    if (strcmp(cmd, "connect") == 0) {
        if (argc < 3) { fprintf(stderr, "Usage: rt5370 connect <SSID> [PASSWORD]\n"); return 1; }
        return cmd_connect(argv[2], argc >= 4 ? argv[3] : NULL);
    }
    if (strcmp(cmd, "disconnect") == 0) {
        stop_client_daemons();
        char ifname[IFNAMSIZ];
        if (find_rt_iface(ifname, sizeof(ifname))) {
            char fl[64];
            snprintf(fl, sizeof(fl), "addr flush dev %s", ifname);
            run_ip_cmd(fl);
            iface_set_flags(ifname, false);
            if (strncmp(ifname, "eth", 3) == 0 && rename_iface(ifname, sizeof(ifname), "ra0")) {
                printf("[i] Restored interface eth0 -> ra0 (Android Ethernet torn down)\n");
            }
        }
        printf("[+] Disconnected (routing rule prio " RT_RULE_PRIO " & table " RT_ROUTE_TABLE " cleaned).\n");
        return 0;
    }

    fprintf(stderr, "[-] Unknown command: %s\n", cmd);
    usage();
    return 1;
}
