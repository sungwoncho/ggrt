// Copyright 2026 ggrt Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! BPF programs that filter the messages of a netlink socket.

use std::os::fd::AsRawFd;

use libc::{
    c_int, sock_filter, sock_fprog, BPF_ABS, BPF_B, BPF_H, BPF_JEQ, BPF_JMP, BPF_K, BPF_LD,
    BPF_RET, BPF_W, RTM_DELADDR, RTM_DELLINK, RTM_DELROUTE, RTM_NEWADDR, RTM_NEWLINK,
    RT_TABLE_LOCAL, RT_TABLE_MAIN,
};

use super::kernel::KernelError;
use super::linux_netlink::{set_option, PortId, NLMSG_HDRLEN};
use super::linux_nh::RTM_DELNEXTHOP;

/// Missing from libc, the same on every architecture we build for.
const SO_ATTACH_FILTER: c_int = 26;
/// Offset of `nlmsg_type` in `struct nlmsghdr`.
const NLMSG_TYPE_OFFSET: u32 = 4;
/// Offset of `nlmsg_pid` in `struct nlmsghdr`.
const NLMSG_PID_OFFSET: u32 = 12;
/// Offset of `rtm_table` in a route message: a `struct nlmsghdr`, then a
/// `struct rtmsg`.
const RTM_TABLE_OFFSET: u32 = NLMSG_HDRLEN as u32 + 4;

/// Replaces the socket's filter.
pub(super) fn set_filter(
    socket: &impl AsRawFd,
    program: &mut [sock_filter],
) -> Result<(), KernelError> {
    let filter = sock_fprog {
        len: program.len() as u16,
        filter: program.as_mut_ptr(),
    };
    set_option(socket, SO_ATTACH_FILTER, &filter)
}

/// A socket filter that drops messages whose `nlmsg_pid` is `port_id`.
pub(super) fn port_filter(port_id: PortId) -> Vec<sock_filter> {
    // Absolute loads read big-endian; netlink headers are in host order.
    let port_id = u32::from_be_bytes(port_id.0.to_ne_bytes());
    vec![
        filter_stmt(BPF_LD | BPF_W | BPF_ABS, NLMSG_PID_OFFSET),
        // Equal: next, drop. Else: skip to keep.
        filter_jump_eq(port_id, 0, 1),
        filter_stmt(BPF_RET | BPF_K, 0),
        filter_stmt(BPF_RET | BPF_K, u32::MAX),
    ]
}

/// A socket filter that receives only changes that can lose routes: to
/// interfaces, and deletes of next hops and of routes in the main table or the
/// local one, which share a list in the kernel.
pub(super) fn route_loss_filter() -> Vec<sock_filter> {
    vec![
        filter_stmt(BPF_LD | BPF_H | BPF_ABS, NLMSG_TYPE_OFFSET),
        // Equal: skip to keep. Else: next.
        filter_jump_eq(loaded_msg_type(RTM_NEWLINK), 8, 0),
        filter_jump_eq(loaded_msg_type(RTM_DELLINK), 7, 0),
        filter_jump_eq(loaded_msg_type(RTM_NEWADDR), 6, 0),
        filter_jump_eq(loaded_msg_type(RTM_DELADDR), 5, 0),
        filter_jump_eq(loaded_msg_type(RTM_DELNEXTHOP), 4, 0),
        // Equal: next. Else: skip to drop.
        filter_jump_eq(loaded_msg_type(RTM_DELROUTE), 0, 4),
        filter_stmt(BPF_LD | BPF_B | BPF_ABS, RTM_TABLE_OFFSET),
        filter_jump_eq(RT_TABLE_MAIN.into(), 1, 0),
        filter_jump_eq(RT_TABLE_LOCAL.into(), 0, 1),
        filter_stmt(BPF_RET | BPF_K, u32::MAX),
        filter_stmt(BPF_RET | BPF_K, 0),
    ]
}

/// A socket filter that receives only changes to interfaces and their addresses.
pub(super) fn iface_change_filter() -> Vec<sock_filter> {
    vec![
        filter_stmt(BPF_LD | BPF_H | BPF_ABS, NLMSG_TYPE_OFFSET),
        // Equal: skip to keep. Else: next.
        filter_jump_eq(loaded_msg_type(RTM_NEWLINK), 4, 0),
        filter_jump_eq(loaded_msg_type(RTM_DELLINK), 3, 0),
        filter_jump_eq(loaded_msg_type(RTM_NEWADDR), 2, 0),
        filter_jump_eq(loaded_msg_type(RTM_DELADDR), 1, 0),
        filter_stmt(BPF_RET | BPF_K, 0),
        filter_stmt(BPF_RET | BPF_K, u32::MAX),
    ]
}

/// `nlmsg_type` as a filter loads it: big-endian, though netlink headers are in host
/// order.
fn loaded_msg_type(msg_type: u16) -> u32 {
    u16::from_be_bytes(msg_type.to_ne_bytes()).into()
}

fn filter_stmt(code: u32, k: u32) -> sock_filter {
    sock_filter {
        code: code as u16,
        jt: 0,
        jf: 0,
        k,
    }
}

/// Skips `jt` instructions if the loaded value is `k`, else `jf`.
fn filter_jump_eq(k: u32, jt: u8, jf: u8) -> sock_filter {
    sock_filter {
        code: (BPF_JMP | BPF_JEQ | BPF_K) as u16,
        jt,
        jf,
        k,
    }
}

#[cfg(test)]
mod tests {
    use std::io::ErrorKind;
    use std::os::unix::net::UnixDatagram;

    use libc::RTM_NEWROUTE;

    use super::*;
    use crate::krib::linux_netlink::write_header;

    /// Whether a message passes the filter. A Unix socket runs the same filters,
    /// and lets us send any message.
    fn passes(program: &mut [sock_filter], msg_type: u16, table: u8, port_id: u32) -> bool {
        let (sender, receiver) = UnixDatagram::pair().unwrap();
        receiver.set_nonblocking(true).unwrap();
        set_filter(&receiver, program).unwrap();

        // A header and a `struct rtmsg`.
        let mut msg = [0u8; NLMSG_HDRLEN + 12];
        write_header(&mut msg, msg_type, 0);
        msg[12..16].copy_from_slice(&port_id.to_ne_bytes());
        msg[NLMSG_HDRLEN + 4] = table;
        sender.send(&msg).unwrap();
        match receiver.recv(&mut [0u8; 64]) {
            Ok(len) => {
                assert_eq!(len, msg.len());
                true
            }
            Err(err) => {
                assert_eq!(err.kind(), ErrorKind::WouldBlock);
                false
            }
        }
    }

    #[test]
    fn test_port_filter() {
        const OWN: u32 = 0x01020304;
        let cases = [
            ("ours", OWN, false),
            ("another program's", 7, true),
            ("the kernel's", 0, true),
            ("bytes reversed", OWN.swap_bytes(), true),
        ];
        for (name, port_id, expected) in cases {
            let passed = passes(
                &mut port_filter(PortId(OWN)),
                RTM_NEWROUTE,
                RT_TABLE_MAIN,
                port_id,
            );
            assert_eq!(passed, expected, "{}", name);
        }
    }

    #[test]
    fn test_route_loss_filter() {
        let cases = [
            ("delete in main", RTM_DELROUTE, RT_TABLE_MAIN, true),
            ("delete in local", RTM_DELROUTE, RT_TABLE_LOCAL, true),
            ("delete in table 100", RTM_DELROUTE, 100, false),
            ("add in main", RTM_NEWROUTE, RT_TABLE_MAIN, false),
            ("link change", RTM_NEWLINK, 0, true),
            ("link delete", RTM_DELLINK, 0, true),
            ("new address", RTM_NEWADDR, 0, true),
            ("address delete", RTM_DELADDR, 0, true),
            ("next hop delete", RTM_DELNEXTHOP, 0, true),
        ];
        for (name, msg_type, table, expected) in cases {
            let passed = passes(&mut route_loss_filter(), msg_type, table, 0);
            assert_eq!(passed, expected, "{}", name);
        }
    }

    #[test]
    fn test_iface_change_filter() {
        let cases = [
            ("link change", RTM_NEWLINK, true),
            ("link delete", RTM_DELLINK, true),
            ("new address", RTM_NEWADDR, true),
            ("address delete", RTM_DELADDR, true),
            ("route delete", RTM_DELROUTE, false),
            ("next hop delete", RTM_DELNEXTHOP, false),
        ];
        for (name, msg_type, expected) in cases {
            let passed = passes(&mut iface_change_filter(), msg_type, 0, 0);
            assert_eq!(passed, expected, "{}", name);
        }
    }
}
