//! Linux only: the error queue and the timestamping of the kernel, which `std.c` does not have.
//! (`sys.ext` is this file on Linux and an empty struct elsewhere.)

pub const SO_TIMESTAMPING: c_int = 37;
pub const SCM_TIMESTAMPING: c_int = SO_TIMESTAMPING;
pub const IP_RECVERR: c_int = 11;
pub const IPV6_RECVERR: c_int = 25;

pub const SOF_TIMESTAMPING_TX_HARDWARE: u32 = 1 << 0;
pub const SOF_TIMESTAMPING_TX_SOFTWARE: u32 = 1 << 1;
pub const SOF_TIMESTAMPING_RX_HARDWARE: u32 = 1 << 2;
pub const SOF_TIMESTAMPING_RX_SOFTWARE: u32 = 1 << 3;
pub const SOF_TIMESTAMPING_SOFTWARE: u32 = 1 << 4;
pub const SOF_TIMESTAMPING_RAW_HARDWARE: u32 = 1 << 6;
pub const SOF_TIMESTAMPING_OPT_ID: u32 = 1 << 7;
pub const SOF_TIMESTAMPING_OPT_TSONLY: u32 = 1 << 11;

pub const SCM_TSTAMP_SND: u32 = 0;
pub const SO_EE_ORIGIN_TIMESTAMPING: u8 = 4;

/// struct sock_extended_err of <linux/errqueue.h>
pub const sock_extended_err = extern struct {
    ee_errno: u32,
    ee_origin: u8,
    ee_type: u8,
    ee_code: u8,
    ee_pad: u8,
    ee_info: u32,
    ee_data: u32,
};

pub const HWTSTAMP_TX_OFF: c_int = 0;
pub const HWTSTAMP_TX_ON: c_int = 1;
pub const HWTSTAMP_FILTER_NONE: c_int = 0;
pub const HWTSTAMP_FILTER_ALL: c_int = 1;

/// struct hwtstamp_config of <linux/net_tstamp.h>
pub const hwtstamp_config = extern struct {
    flags: c_int,
    tx_type: c_int,
    rx_filter: c_int,
};

pub const SIOCSHWTSTAMP: c_ulong = 0x89b0;
pub const IFNAMSIZ = 16;

/// struct ifreq of <net/if.h>; the union is at least as large as the one of the kernel on 32 and 64 bit.
pub const ifreq = extern struct {
    name: [IFNAMSIZ]u8,
    ifru: extern union {
        data: ?*anyopaque,
        pad: [24]u8,
    },
};
