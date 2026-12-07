//! VPN client journal: packets copied by the firewall (NFLOG) are read over
//! netlink and turned into events. Cursus only reads copies: the packets
//! themselves go on untouched.
//!
//! Three firewall rules feed it (see `system::log_rules`):
//! - `new`: first packet of each connection a client opens (who → where),
//! - `dns`: DNS queries in clear (UDP port 53) crossing the server,
//! - `tls`: first data packets of HTTPS connections (TLS ClientHello),
//!   which carry the name of the site in clear (SNI).

// Only the Linux build reads packets; elsewhere the parsing is still built and tested.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::collections::HashMap;
use std::net::IpAddr;

/// Netlink group the firewall rules copy packets to.
pub const NFLOG_GROUP: u16 = 4718;

// --- Packets ------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet<'a> {
    pub src: IpAddr,
    pub dst: IpAddr,
    /// 6 = TCP, 17 = UDP, 1/58 = ICMP.
    pub proto: u8,
    pub sport: u16,
    pub dport: u16,
    /// Transport payload (what follows the TCP/UDP header).
    pub data: &'a [u8],
}

/// Parse an IPv4 or IPv6 packet (no IPv6 extension headers).
pub fn parse_ip(p: &[u8]) -> Option<Packet<'_>> {
    let (src, dst, proto, rest): (IpAddr, IpAddr, u8, &[u8]) = match p.first()? >> 4 {
        4 => {
            let ihl = (p[0] & 0x0f) as usize * 4;
            if p.len() < 20 || ihl < 20 || p.len() < ihl {
                return None;
            }
            let total = (u16::from_be_bytes([p[2], p[3]]) as usize).clamp(ihl, p.len());
            let src: [u8; 4] = p[12..16].try_into().ok()?;
            let dst: [u8; 4] = p[16..20].try_into().ok()?;
            (src.into(), dst.into(), p[9], &p[ihl..total])
        }
        6 => {
            if p.len() < 40 {
                return None;
            }
            let src: [u8; 16] = p[8..24].try_into().ok()?;
            let dst: [u8; 16] = p[24..40].try_into().ok()?;
            (src.into(), dst.into(), p[6], &p[40..])
        }
        _ => return None,
    };
    let (sport, dport, data) = match proto {
        6 if rest.len() >= 20 => {
            let off = ((rest[12] >> 4) as usize * 4).clamp(20, rest.len());
            (port(rest, 0), port(rest, 2), &rest[off..])
        }
        17 if rest.len() >= 8 => (port(rest, 0), port(rest, 2), &rest[8..]),
        6 | 17 => return None,
        _ => (0, 0, rest),
    };
    Some(Packet {
        src,
        dst,
        proto,
        sport,
        dport,
        data,
    })
}

fn port(b: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([b[at], b[at + 1]])
}

pub fn proto_name(proto: u8) -> &'static str {
    match proto {
        6 => "tcp",
        17 => "udp",
        1 | 58 => "icmp",
        47 => "gre",
        50 => "esp",
        _ => "other",
    }
}

// --- DNS ------------------------------------------------------------------------------

/// Name and type of the question of a DNS query.
pub fn dns_question(msg: &[u8]) -> Option<(String, &'static str)> {
    if msg.len() < 12 || msg[2] & 0x80 != 0 {
        return None; // too short, or a response
    }
    let (name, qtype, _) = question(msg)?;
    Some((name, qtype_name(qtype)))
}

/// Name asked and addresses given by a DNS answer (A and AAAA records,
/// following CNAMEs: every address belongs to the name asked).
pub fn dns_answer(msg: &[u8]) -> Option<(String, Vec<IpAddr>)> {
    if msg.len() < 12 || msg[2] & 0x80 == 0 || msg[3] & 0x0f != 0 {
        return None; // too short, a query, or an error
    }
    let (name, _, mut i) = question(msg)?;
    i += 4; // type, class
    let answers = u16::from_be_bytes([msg[6], msg[7]]).min(64);
    let mut ips = Vec::new();
    for _ in 0..answers {
        // A truncated copy keeps the records read so far.
        let Some(at) = skip_name(msg, i) else { break };
        let Some(head) = msg.get(at..at + 10) else {
            break;
        };
        let typ = u16::from_be_bytes([head[0], head[1]]);
        let len = u16::from_be_bytes([head[8], head[9]]) as usize;
        let Some(data) = msg.get(at + 10..at + 10 + len) else {
            break;
        };
        match (typ, data.len()) {
            (1, 4) => ips.push(IpAddr::from(<[u8; 4]>::try_from(data).ok()?)),
            (28, 16) => ips.push(IpAddr::from(<[u8; 16]>::try_from(data).ok()?)),
            _ => {}
        }
        i = at + 10 + len;
    }
    (!ips.is_empty()).then_some((name, ips))
}

/// Position after a (possibly compressed) name.
fn skip_name(msg: &[u8], mut i: usize) -> Option<usize> {
    for _ in 0..128 {
        let len = *msg.get(i)?;
        if len == 0 {
            return Some(i + 1);
        }
        if len & 0xc0 == 0xc0 {
            return Some(i + 2);
        }
        if len > 63 {
            return None;
        }
        i += 1 + len as usize;
    }
    None
}

/// The question of a DNS message: name, type, and where it ends.
fn question(msg: &[u8]) -> Option<(String, u16, usize)> {
    if u16::from_be_bytes([msg[4], msg[5]]) == 0 {
        return None;
    }
    let mut i = 12;
    let mut labels: Vec<String> = Vec::new();
    loop {
        let len = *msg.get(i)? as usize;
        i += 1;
        if len == 0 {
            break;
        }
        if len > 63 || labels.len() > 127 {
            return None; // compression pointers never appear in a question name
        }
        let label = msg.get(i..i + len)?;
        labels.push(clean_name(label)?);
        i += len;
    }
    let qtype = u16::from_be_bytes([*msg.get(i)?, *msg.get(i + 1)?]);
    let name = if labels.is_empty() {
        ".".to_string()
    } else {
        labels.join(".")
    };
    Some((name, qtype, i))
}

fn qtype_name(t: u16) -> &'static str {
    match t {
        1 => "A",
        2 => "NS",
        5 => "CNAME",
        6 => "SOA",
        12 => "PTR",
        15 => "MX",
        16 => "TXT",
        28 => "AAAA",
        33 => "SRV",
        64 => "SVCB",
        65 => "HTTPS",
        255 => "ANY",
        _ => "other",
    }
}

/// Host names are letters, digits, '-', '_' and '.'; anything else is
/// refused so that a crafted packet cannot put junk in the journal.
fn clean_name(b: &[u8]) -> Option<String> {
    if b.is_empty()
        || !b
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'*'))
    {
        return None;
    }
    Some(String::from_utf8_lossy(b).to_ascii_lowercase())
}

// --- TLS ------------------------------------------------------------------------------

#[derive(Debug, PartialEq, Eq)]
pub enum Sni {
    Found(String),
    /// A ClientHello without a name (or encrypted with ECH).
    None,
    /// Not enough bytes yet: the ClientHello continues in the next packet.
    Incomplete,
}

/// Server name of a TLS ClientHello (the start of a TCP stream).
pub fn tls_sni(b: &[u8]) -> Option<Sni> {
    // Record: type 22 (handshake), version 3.x, length.
    if b.len() < 5 || b[0] != 22 || b[1] != 3 {
        return None;
    }
    let mut r = Reader { b, i: 5 };
    if r.u8()? != 1 {
        return None; // not a ClientHello
    }
    Some(match client_hello(&mut r) {
        Ok(s) => s,
        Err(Short) => Sni::Incomplete,
    })
}

struct Short;

fn client_hello(r: &mut Reader) -> Result<Sni, Short> {
    r.skip(3 + 2 + 32)?; // length, version, random
    let sid = r.u8().ok_or(Short)? as usize;
    r.skip(sid)?;
    let suites = r.u16().ok_or(Short)? as usize;
    r.skip(suites)?;
    let comp = r.u8().ok_or(Short)? as usize;
    r.skip(comp)?;
    let ext_len = r.u16().ok_or(Short)? as usize;
    let end = r.i + ext_len;
    while r.i + 4 <= end {
        let typ = r.u16().ok_or(Short)?;
        let len = r.u16().ok_or(Short)? as usize;
        if typ == 0 {
            // server_name: list length, then entries (type 0 = host name).
            let body = r.take(len).ok_or(Short)?;
            let mut s = Reader { b: body, i: 2 };
            while s.i + 3 <= body.len() {
                let kind = s.u8().ok_or(Short)?;
                let n = s.u16().ok_or(Short)? as usize;
                let name = s.take(n).ok_or(Short)?;
                if kind == 0 {
                    let ok = !name.is_empty()
                        && name.len() <= 253
                        && name
                            .iter()
                            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'.' | b'_'));
                    return Ok(if ok {
                        Sni::Found(String::from_utf8_lossy(name).to_ascii_lowercase())
                    } else {
                        Sni::None
                    });
                }
            }
            return Ok(Sni::None);
        }
        r.skip(len)?;
    }
    if r.i < end {
        return Err(Short);
    }
    Ok(Sni::None)
}

struct Reader<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> Reader<'a> {
    fn u8(&mut self) -> Option<u8> {
        let v = *self.b.get(self.i)?;
        self.i += 1;
        Some(v)
    }
    fn u16(&mut self) -> Option<u16> {
        let v = self.b.get(self.i..self.i + 2)?;
        self.i += 2;
        Some(u16::from_be_bytes([v[0], v[1]]))
    }
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let v = self.b.get(self.i..self.i + n)?;
        self.i += n;
        Some(v)
    }
    fn skip(&mut self, n: usize) -> Result<(), Short> {
        self.take(n).map(|_| ()).ok_or(Short)
    }
}

/// Source address and port, destination address and port of a TCP connection.
type FlowId = (IpAddr, u16, IpAddr, u16);

/// ClientHellos split over several TCP segments (post-quantum key shares
/// make them larger than one packet), joined per connection.
#[derive(Default)]
pub struct TlsJoiner {
    pending: HashMap<FlowId, (u64, Vec<u8>)>,
}

impl TlsJoiner {
    /// Feed a TCP payload; returns the name once known.
    pub fn feed(&mut self, p: &Packet, now: u64) -> Option<String> {
        self.pending.retain(|_, (t, _)| now.saturating_sub(*t) < 10);
        let key = (p.src, p.sport, p.dst, p.dport);
        let mut buf = match self.pending.remove(&key) {
            Some((_, mut b)) => {
                b.extend_from_slice(p.data);
                b
            }
            None => p.data.to_vec(),
        };
        match tls_sni(&buf)? {
            Sni::Found(name) => Some(name),
            Sni::None => None,
            Sni::Incomplete if buf.len() < 16_384 && self.pending.len() < 4096 => {
                buf.shrink_to_fit();
                self.pending.insert(key, (now, buf));
                None
            }
            Sni::Incomplete => None,
        }
    }
}

// --- NFLOG over netlink -----------------------------------------------------------------

const NFNL_SUBSYS_ULOG: u16 = 4;
const NFULNL_MSG_PACKET: u16 = 0;
const NFULNL_MSG_CONFIG: u16 = 1;
const NFULA_PAYLOAD: u16 = 9;
const NFULA_PREFIX: u16 = 10;
const NFULA_CFG_CMD: u16 = 1;
const NFULA_CFG_MODE: u16 = 2;
const NFULNL_CFG_CMD_BIND: u8 = 1;
const NFULNL_COPY_PACKET: u8 = 2;
const NLM_F_REQUEST: u16 = 1;
const NLM_F_ACK: u16 = 4;
const NLMSG_ERROR: u16 = 2;

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

fn attr(out: &mut Vec<u8>, typ: u16, data: &[u8]) {
    out.extend_from_slice(&((4 + data.len()) as u16).to_ne_bytes());
    out.extend_from_slice(&typ.to_ne_bytes());
    out.extend_from_slice(data);
    out.resize(align4(out.len()), 0);
}

/// Configuration message for the NFLOG group (family 0 = any).
fn config_msg(seq: u32, group: u16, attrs: &[(u16, Vec<u8>)]) -> Vec<u8> {
    let mut body = vec![0u8, 0]; // nfgenmsg: family, version
    body.extend_from_slice(&group.to_be_bytes()); // res_id
    for (t, d) in attrs {
        attr(&mut body, *t, d);
    }
    let mut m = Vec::with_capacity(16 + body.len());
    m.extend_from_slice(&((16 + body.len()) as u32).to_ne_bytes());
    m.extend_from_slice(&((NFNL_SUBSYS_ULOG << 8) | NFULNL_MSG_CONFIG).to_ne_bytes());
    m.extend_from_slice(&(NLM_F_REQUEST | NLM_F_ACK).to_ne_bytes());
    m.extend_from_slice(&seq.to_ne_bytes());
    m.extend_from_slice(&0u32.to_ne_bytes());
    m.extend_from_slice(&body);
    m
}

/// Messages binding the group and asking for packet copies.
pub fn bind_messages(group: u16) -> Vec<Vec<u8>> {
    let mut mode = 0xffffu32.to_be_bytes().to_vec(); // copy range (capped by the rule)
    mode.extend_from_slice(&[NFULNL_COPY_PACKET, 0]);
    vec![
        config_msg(1, group, &[(NFULA_CFG_CMD, vec![NFULNL_CFG_CMD_BIND])]),
        config_msg(2, group, &[(NFULA_CFG_MODE, mode)]),
    ]
}

/// What a netlink datagram holds.
#[derive(Debug, PartialEq, Eq)]
pub enum Message<'a> {
    /// A packet copied by a rule, with the rule's prefix.
    Packet { prefix: &'a str, payload: &'a [u8] },
    /// Answer to a configuration message (0 = success, else -errno).
    Ack(i32),
}

/// Split a netlink datagram into messages.
pub fn parse_datagram(buf: &[u8]) -> Vec<Message<'_>> {
    let mut out = Vec::new();
    let mut i = 0;
    while i + 16 <= buf.len() {
        let len = u32::from_ne_bytes(buf[i..i + 4].try_into().unwrap_or_default()) as usize;
        let typ = u16::from_ne_bytes([buf[i + 4], buf[i + 5]]);
        if len < 16 || i + len > buf.len() {
            break;
        }
        let body = &buf[i + 16..i + len];
        if typ == NLMSG_ERROR && body.len() >= 4 {
            out.push(Message::Ack(i32::from_ne_bytes(
                body[..4].try_into().unwrap_or_default(),
            )));
        } else if typ == (NFNL_SUBSYS_ULOG << 8) | NFULNL_MSG_PACKET && body.len() >= 4 {
            let (mut prefix, mut payload) = ("", &[][..]);
            let mut j = 4; // after nfgenmsg
            while j + 4 <= body.len() {
                let alen = u16::from_ne_bytes([body[j], body[j + 1]]) as usize;
                let atyp = u16::from_ne_bytes([body[j + 2], body[j + 3]]) & 0x3fff;
                if alen < 4 || j + alen > body.len() {
                    break;
                }
                let data = &body[j + 4..j + alen];
                match atyp {
                    NFULA_PAYLOAD => payload = data,
                    NFULA_PREFIX => {
                        let end = data.iter().position(|&c| c == 0).unwrap_or(data.len());
                        prefix = std::str::from_utf8(&data[..end]).unwrap_or("");
                    }
                    _ => {}
                }
                j += align4(alen);
            }
            out.push(Message::Packet { prefix, payload });
        }
        i += align4(len);
    }
    out
}

// --- Conntrack over netlink: bytes of each connection ------------------------------------
//
// The kernel counts the bytes of every connection it tracks (once
// `nf_conntrack_acct` is on). Cursus lists them regularly and is told when a
// connection ends, which gives the volume exchanged with each destination.

const NFNL_SUBSYS_CTNETLINK: u16 = 1;
const IPCTNL_MSG_CT_NEW: u16 = 0;
const IPCTNL_MSG_CT_GET: u16 = 1;
const IPCTNL_MSG_CT_DELETE: u16 = 2;
const NLM_F_DUMP: u16 = 0x300;
const NLMSG_DONE: u16 = 3;
/// Netlink group announcing the end of connections.
pub const NFNLGRP_CONNTRACK_DESTROY: u32 = 3;
const CTA_TUPLE_ORIG: u16 = 1;
const CTA_TUPLE_IP: u16 = 1;
const CTA_TUPLE_PROTO: u16 = 2;
const CTA_PROTO_NUM: u16 = 1;
const CTA_PROTO_DST_PORT: u16 = 3;
const CTA_COUNTERS_ORIG: u16 = 9;
const CTA_COUNTERS_REPLY: u16 = 10;
const CTA_COUNTERS_BYTES: u16 = 2;
const CTA_ID: u16 = 12;

/// One tracked connection, as opened by `src`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CtEntry {
    pub id: u32,
    /// The connection has ended (its last counters).
    pub gone: bool,
    pub src: IpAddr,
    pub dst: IpAddr,
    pub proto: u8,
    pub dport: u16,
    /// Bytes sent by `src`, then bytes sent back to it (none when the
    /// kernel does not count them).
    pub bytes: Option<(u64, u64)>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum CtMessage {
    Entry(CtEntry),
    /// End of a listing.
    Done,
    /// Answer to a request (0 = success, else -errno).
    Ack(i32),
}

/// Request listing every tracked connection (both families).
pub fn ct_dump_request(seq: u32) -> Vec<u8> {
    let mut m = Vec::with_capacity(20);
    m.extend_from_slice(&20u32.to_ne_bytes());
    m.extend_from_slice(&((NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_GET).to_ne_bytes());
    m.extend_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
    m.extend_from_slice(&seq.to_ne_bytes());
    m.extend_from_slice(&0u32.to_ne_bytes());
    m.extend_from_slice(&[0, 0, 0, 0]); // nfgenmsg: any family
    m
}

/// Netlink attributes of a message body: (type, data).
fn attrs(b: &[u8]) -> Vec<(u16, &[u8])> {
    let mut out = Vec::new();
    let mut j = 0;
    while j + 4 <= b.len() {
        let len = u16::from_ne_bytes([b[j], b[j + 1]]) as usize;
        let typ = u16::from_ne_bytes([b[j + 2], b[j + 3]]) & 0x3fff;
        if len < 4 || j + len > b.len() {
            break;
        }
        out.push((typ, &b[j + 4..j + len]));
        j += align4(len);
    }
    out
}

fn ct_entry(body: &[u8], gone: bool) -> Option<CtEntry> {
    let top = attrs(body.get(4..)?);
    let get = |list: &[(u16, &[u8])], typ: u16| -> Option<Vec<u8>> {
        list.iter()
            .find(|(t, _)| *t == typ)
            .map(|(_, d)| d.to_vec())
    };
    let tuple = get(&top, CTA_TUPLE_ORIG)?;
    let tuple = attrs(&tuple);
    let ip = get(&tuple, CTA_TUPLE_IP)?;
    let ip = attrs(&ip);
    let addr = |d: &[u8]| -> Option<IpAddr> {
        match d.len() {
            4 => Some(IpAddr::from(<[u8; 4]>::try_from(d).ok()?)),
            16 => Some(IpAddr::from(<[u8; 16]>::try_from(d).ok()?)),
            _ => None,
        }
    };
    // CTA_IP_V4_SRC/DST = 1/2, CTA_IP_V6_SRC/DST = 3/4.
    let src = get(&ip, 1).or_else(|| get(&ip, 3)).and_then(|d| addr(&d))?;
    let dst = get(&ip, 2).or_else(|| get(&ip, 4)).and_then(|d| addr(&d))?;
    let proto = get(&tuple, CTA_TUPLE_PROTO)
        .map(|p| {
            attrs(&p)
                .iter()
                .map(|(t, d)| (*t, d.to_vec()))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let num = proto
        .iter()
        .find(|(t, _)| *t == CTA_PROTO_NUM)
        .and_then(|(_, d)| d.first().copied())
        .unwrap_or(0);
    let dport = proto
        .iter()
        .find(|(t, _)| *t == CTA_PROTO_DST_PORT)
        .filter(|(_, d)| d.len() == 2)
        .map(|(_, d)| u16::from_be_bytes([d[0], d[1]]))
        .unwrap_or(0);
    let counter = |typ: u16| -> Option<u64> {
        let c = get(&top, typ)?;
        let b = get(&attrs(&c), CTA_COUNTERS_BYTES)?;
        Some(u64::from_be_bytes(b.as_slice().try_into().ok()?))
    };
    let bytes = counter(CTA_COUNTERS_ORIG).zip(counter(CTA_COUNTERS_REPLY));
    let id = get(&top, CTA_ID)
        .filter(|d| d.len() == 4)
        .map(|d| u32::from_be_bytes([d[0], d[1], d[2], d[3]]))?;
    Some(CtEntry {
        id,
        gone,
        src,
        dst,
        proto: num,
        dport,
        bytes,
    })
}

/// Split a conntrack netlink datagram into messages.
pub fn parse_ct(buf: &[u8]) -> Vec<CtMessage> {
    let mut out = Vec::new();
    let mut i = 0;
    while i + 16 <= buf.len() {
        let len = u32::from_ne_bytes(buf[i..i + 4].try_into().unwrap_or_default()) as usize;
        let typ = u16::from_ne_bytes([buf[i + 4], buf[i + 5]]);
        if len < 16 || i + len > buf.len() {
            break;
        }
        let body = &buf[i + 16..i + len];
        match typ {
            NLMSG_DONE => out.push(CtMessage::Done),
            NLMSG_ERROR if body.len() >= 4 => out.push(CtMessage::Ack(i32::from_ne_bytes(
                body[..4].try_into().unwrap_or_default(),
            ))),
            t if t >> 8 == NFNL_SUBSYS_CTNETLINK => {
                let msg = t & 0xff;
                if msg == IPCTNL_MSG_CT_NEW || msg == IPCTNL_MSG_CT_DELETE {
                    if let Some(e) = ct_entry(body, msg == IPCTNL_MSG_CT_DELETE) {
                        out.push(CtMessage::Entry(e));
                    }
                }
            }
            _ => {}
        }
        i += align4(len);
    }
    out
}

/// Netlink sockets: packet copies and connection counters (Linux only).
#[cfg(target_os = "linux")]
pub mod socket {
    use anyhow::{bail, Result};

    /// Turn on the byte counters of tracked connections (new connections
    /// only: those already open stay uncounted).
    pub fn enable_conntrack_accounting() -> std::io::Result<()> {
        std::fs::write("/proc/sys/net/netfilter/nf_conntrack_acct", "1")
    }

    /// Netlink netfilter socket: `groups` is the bitmask of the groups
    /// joined (0 for none).
    fn open_netfilter(groups: u32) -> Result<i32> {
        // SAFETY: plain socket calls on a new descriptor.
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                libc::NETLINK_NETFILTER,
            )
        };
        if fd < 0 {
            bail!("netlink socket: {}", std::io::Error::last_os_error());
        }
        // SAFETY: sockaddr_nl is plain data; zeroed is a valid value.
        let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as u16;
        addr.nl_groups = groups;
        let size = 4 << 20;
        // SAFETY: pointers to live locals with their exact sizes.
        unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                &size as *const i32 as *const libc::c_void,
                std::mem::size_of::<i32>() as libc::socklen_t,
            );
            // Wake up every 2 s even without traffic (flush, turned off?).
            let timeout = libc::timeval {
                tv_sec: 2,
                tv_usec: 0,
            };
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                &timeout as *const libc::timeval as *const libc::c_void,
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            );
            if libc::bind(
                fd,
                &addr as *const libc::sockaddr_nl as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            ) < 0
            {
                let err = std::io::Error::last_os_error();
                libc::close(fd);
                bail!("netlink bind: {err}");
            }
        }
        Ok(fd)
    }

    /// Counters of the tracked connections: a listing on demand, and the
    /// last counters of each connection that ends.
    pub struct ConntrackSocket {
        dump: NflogSocket,
        events: NflogSocket,
        seq: u32,
    }

    impl ConntrackSocket {
        pub fn open() -> Result<ConntrackSocket> {
            let events = NflogSocket {
                fd: open_netfilter(1 << (super::NFNLGRP_CONNTRACK_DESTROY - 1))?,
            };
            let dump = NflogSocket {
                fd: open_netfilter(0)?,
            };
            Ok(ConntrackSocket {
                dump,
                events,
                seq: 0,
            })
        }

        /// Every connection tracked now.
        pub fn list(&mut self, buf: &mut [u8]) -> Result<Vec<super::CtEntry>> {
            self.seq = self.seq.wrapping_add(1);
            self.dump.send(&super::ct_dump_request(self.seq))?;
            let mut out = Vec::new();
            loop {
                let n = self.dump.recv(buf, 0)?;
                if n == 0 {
                    bail!("no answer to the connection listing");
                }
                for m in super::parse_ct(&buf[..n]) {
                    match m {
                        super::CtMessage::Entry(e) => out.push(e),
                        super::CtMessage::Done => return Ok(out),
                        super::CtMessage::Ack(0) => {}
                        super::CtMessage::Ack(e) => bail!(
                            "cannot list the connections: {}",
                            std::io::Error::from_raw_os_error(-e)
                        ),
                    }
                }
            }
        }

        /// Connections that ended since the last call (never waits).
        pub fn ended(&self, buf: &mut [u8]) -> Result<Vec<super::CtEntry>> {
            let mut out = Vec::new();
            loop {
                let n = self.events.recv(buf, libc::MSG_DONTWAIT)?;
                if n == 0 {
                    return Ok(out);
                }
                out.extend(
                    super::parse_ct(&buf[..n])
                        .into_iter()
                        .filter_map(|m| match m {
                            super::CtMessage::Entry(e) if e.gone => Some(e),
                            _ => None,
                        }),
                );
            }
        }
    }

    pub struct NflogSocket {
        fd: i32,
    }

    impl NflogSocket {
        fn send(&self, msg: &[u8]) -> Result<()> {
            // SAFETY: msg is a live buffer of msg.len() bytes.
            let n =
                unsafe { libc::send(self.fd, msg.as_ptr() as *const libc::c_void, msg.len(), 0) };
            if n < 0 {
                bail!("netlink send: {}", std::io::Error::last_os_error());
            }
            Ok(())
        }

        pub fn open(group: u16) -> Result<NflogSocket> {
            let s = NflogSocket {
                fd: open_netfilter(0)?,
            };
            let mut buf = vec![0u8; 8192];
            for msg in super::bind_messages(group) {
                s.send(&msg)?;
                let n = s.recv(&mut buf, 0)?;
                for m in super::parse_datagram(&buf[..n]) {
                    if let super::Message::Ack(e) = m {
                        if e != 0 {
                            bail!(
                                "cannot bind NFLOG group {group}: {} (is another program using it?)",
                                std::io::Error::from_raw_os_error(-e)
                            );
                        }
                    }
                }
            }
            Ok(s)
        }

        /// Wait up to 2 s for the next datagram (0 bytes: nothing came; with
        /// MSG_DONTWAIT, nothing waiting). Lost datagrams (receive buffer
        /// full) are skipped.
        pub fn recv(&self, buf: &mut [u8], flags: i32) -> Result<usize> {
            loop {
                // SAFETY: buf is a live buffer of buf.len() bytes.
                let n = unsafe {
                    libc::recv(
                        self.fd,
                        buf.as_mut_ptr() as *mut libc::c_void,
                        buf.len(),
                        flags,
                    )
                };
                if n >= 0 {
                    return Ok(n as usize);
                }
                let err = std::io::Error::last_os_error();
                match err.raw_os_error() {
                    Some(libc::ENOBUFS) | Some(libc::EINTR) => continue,
                    Some(libc::EAGAIN) => return Ok(0), // timeout
                    _ => bail!("netlink recv: {err}"),
                }
            }
        }
    }

    impl Drop for NflogSocket {
        fn drop(&mut self) {
            // SAFETY: the descriptor is owned by this struct.
            unsafe {
                libc::close(self.fd);
            }
        }
    }
}

// --- Events -------------------------------------------------------------------------------

/// Client owning a VPN address.
#[derive(Debug, Clone)]
pub struct Owner {
    pub client: String,
    pub iface: String,
}

/// Turns copied packets into journal events, merging repeats: the same
/// connection, query or site within one minute is written once with a count.
/// It also sums the bytes of each client's connections per destination and
/// per minute, named from the DNS answers and HTTPS site names seen.
#[derive(Default)]
pub struct Aggregator {
    tls: TlsJoiner,
    seen: HashMap<Key, Seen>,
    /// (client address, destination address) → name and when it was seen.
    names: HashMap<(IpAddr, IpAddr), (String, u64)>,
    /// Counters of the connections of clients, by conntrack id.
    conns: HashMap<u32, Conn>,
    /// A first listing has set the starting counters.
    listed: bool,
    usage: HashMap<UsageKey, Usage>,
}

struct Conn {
    rx: u64,
    tx: u64,
    /// Name of the destination (its address when unknown).
    host: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct UsageKey {
    minute: u64,
    client: String,
    iface: String,
    host: String,
}

struct Usage {
    first: u64,
    rx: u64,
    tx: u64,
}

/// Names kept this long after they were last seen (long connections are
/// named when first listed, so this only needs to cover their start).
const NAME_TTL: u64 = 6 * 3600;
const MAX_NAMES: usize = 200_000;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Key {
    minute: u64,
    client: String,
    kind: &'static str,
    proto: &'static str,
    dst: String,
    port: u16,
    name: String,
}

struct Seen {
    first: u64,
    count: u64,
    iface: String,
}

impl Aggregator {
    pub fn packet(
        &mut self,
        prefix: &str,
        payload: &[u8],
        now: u64,
        owner: impl Fn(IpAddr) -> Option<Owner>,
    ) {
        let Some(p) = parse_ip(payload) else {
            return;
        };
        if prefix == "dnsr" {
            // DNS answer to a client: remember which name each address has.
            if p.proto == 17 && owner(p.dst).is_some() {
                if let Some((name, ips)) = dns_answer(p.data) {
                    for ip in ips {
                        self.name(p.dst, ip, &name, now);
                    }
                }
            }
            return;
        }
        let Some(o) = owner(p.src) else {
            return; // not from a client (or a client deleted since)
        };
        let dst = p.dst.to_string();
        let (kind, name) = match prefix {
            "dns" if p.proto == 17 => match dns_question(p.data) {
                Some((name, qtype)) => ("dns", format!("{name} {qtype}")),
                None => return,
            },
            "tls" if p.proto == 6 => match self.tls.feed(&p, now) {
                Some(name) => {
                    self.name(p.src, p.dst, &name, now);
                    ("tls", name)
                }
                None => return,
            },
            // DNS queries have their own rule: no flow line for them.
            "new" if !(p.proto == 17 && p.dport == 53) => ("flow", String::new()),
            _ => return,
        };
        let port = if matches!(p.proto, 6 | 17) {
            p.dport
        } else {
            0
        };
        let key = Key {
            minute: now / 60,
            client: o.client,
            kind,
            proto: proto_name(p.proto),
            dst,
            port,
            name,
        };
        self.seen
            .entry(key)
            .and_modify(|s| s.count += 1)
            .or_insert(Seen {
                first: now,
                count: 1,
                iface: o.iface,
            });
    }

    fn name(&mut self, client: IpAddr, dst: IpAddr, name: &str, now: u64) {
        if self.names.len() >= MAX_NAMES {
            self.names.retain(|_, (_, t)| now.saturating_sub(*t) < 600);
        }
        self.names.insert((client, dst), (name.to_string(), now));
    }

    /// Counters of a tracked connection, from a listing or at its end: the
    /// bytes since the previous look are added to its client's usage.
    pub fn connection(&mut self, e: &CtEntry, now: u64, owner: impl Fn(IpAddr) -> Option<Owner>) {
        let Some((rx, tx)) = e.bytes else {
            return; // counters off
        };
        if matches!(e.proto, 6 | 17) && e.dport == 53 {
            return; // DNS: counted as queries
        }
        let Some(o) = owner(e.src) else {
            return; // not opened by a client
        };
        let (rx0, tx0, host) = match self.conns.remove(&e.id) {
            Some(c) => (c.rx, c.tx, c.host),
            None => {
                let host = self
                    .names
                    .get(&(e.src, e.dst))
                    .map(|(n, _)| n.clone())
                    .unwrap_or_else(|| e.dst.to_string());
                // Open before the first listing: its past bytes are not ours.
                if !self.listed && !e.gone {
                    (rx, tx, host)
                } else {
                    (0, 0, host)
                }
            }
        };
        if !e.gone {
            self.conns.insert(
                e.id,
                Conn {
                    rx,
                    tx,
                    host: host.clone(),
                },
            );
        }
        let (drx, dtx) = (rx.saturating_sub(rx0), tx.saturating_sub(tx0));
        if drx + dtx == 0 {
            return;
        }
        let u = self
            .usage
            .entry(UsageKey {
                minute: now / 60,
                client: o.client,
                iface: o.iface,
                host,
            })
            .or_insert(Usage {
                first: now,
                rx: 0,
                tx: 0,
            });
        u.rx += drx;
        u.tx += dtx;
    }

    /// End of a listing: forget the connections it no longer holds (their
    /// end was missed).
    pub fn listed(&mut self, ids: &std::collections::HashSet<u32>) {
        self.conns.retain(|id, _| ids.contains(id));
        self.listed = true;
    }

    /// Events of the minutes before `now` (all of them with `all`).
    pub fn flush(&mut self, now: u64, all: bool) -> Vec<serde_json::Value> {
        let minute = now / 60;
        let mut out: Vec<(u64, serde_json::Value)> = Vec::new();
        self.seen.retain(|k, s| {
            if !all && k.minute >= minute {
                return true;
            }
            let mut e = serde_json::json!({
                "t": s.first, "client": k.client, "iface": s.iface, "kind": k.kind,
                "proto": k.proto, "dst": k.dst,
            });
            if k.port != 0 {
                e["port"] = k.port.into();
            }
            if !k.name.is_empty() {
                e["name"] = k.name.clone().into();
            }
            if s.count > 1 {
                e["count"] = s.count.into();
            }
            out.push((s.first, e));
            false
        });
        // Bytes exchanged with each destination ("rx": sent by the client,
        // as for the sessions, where it is what the server received).
        self.usage.retain(|k, u| {
            if !all && k.minute >= minute {
                return true;
            }
            let mut e = serde_json::json!({
                "t": u.first, "client": k.client, "iface": k.iface, "kind": "usage",
                "rx": u.rx, "tx": u.tx,
            });
            if k.host.parse::<IpAddr>().is_ok() {
                e["dst"] = k.host.clone().into();
            } else {
                e["name"] = k.host.clone().into();
            }
            out.push((u.first, e));
            false
        });
        self.names
            .retain(|_, (_, t)| now.saturating_sub(*t) < NAME_TTL);
        out.sort_by_key(|(t, _)| *t);
        out.into_iter().map(|(_, e)| e).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ipv4(proto: u8, src: [u8; 4], dst: [u8; 4], l4: &[u8]) -> Vec<u8> {
        let mut p = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, proto, 0, 0];
        p.extend_from_slice(&src);
        p.extend_from_slice(&dst);
        p.extend_from_slice(l4);
        let len = p.len() as u16;
        p[2..4].copy_from_slice(&len.to_be_bytes());
        p
    }

    fn udp(sport: u16, dport: u16, data: &[u8]) -> Vec<u8> {
        let mut u = sport.to_be_bytes().to_vec();
        u.extend_from_slice(&dport.to_be_bytes());
        u.extend_from_slice(&((8 + data.len()) as u16).to_be_bytes());
        u.extend_from_slice(&[0, 0]);
        u.extend_from_slice(data);
        u
    }

    fn tcp(sport: u16, dport: u16, data: &[u8]) -> Vec<u8> {
        let mut t = sport.to_be_bytes().to_vec();
        t.extend_from_slice(&dport.to_be_bytes());
        t.extend_from_slice(&[0; 8]);
        t.extend_from_slice(&[0x50, 0x18, 0, 0, 0, 0, 0, 0]);
        t.extend_from_slice(data);
        t
    }

    fn dns_query(name: &str, qtype: u16) -> Vec<u8> {
        let mut m = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            m.push(label.len() as u8);
            m.extend_from_slice(label.as_bytes());
        }
        m.push(0);
        m.extend_from_slice(&qtype.to_be_bytes());
        m.extend_from_slice(&[0, 1]);
        m
    }

    /// Minimal ClientHello with a few extensions before server_name.
    fn client_hello(name: &str) -> Vec<u8> {
        let mut exts = Vec::new();
        exts.extend_from_slice(&[0x00, 0x2b, 0, 3, 2, 3, 4]); // supported_versions
        exts.extend_from_slice(&[0x00, 0x33, 0x04, 0x00]); // big key_share (1024 bytes)
        exts.extend_from_slice(&[0u8; 1024]);
        let n = name.as_bytes();
        let mut sni = ((n.len() + 3) as u16).to_be_bytes().to_vec();
        sni.push(0);
        sni.extend_from_slice(&(n.len() as u16).to_be_bytes());
        sni.extend_from_slice(n);
        exts.extend_from_slice(&[0, 0]);
        exts.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        exts.extend_from_slice(&sni);
        let mut hello = vec![3, 3];
        hello.extend_from_slice(&[7; 32]);
        hello.push(0); // session id
        hello.extend_from_slice(&[0, 2, 0x13, 0x01, 1, 0]); // suites, compression
        hello.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        hello.extend_from_slice(&exts);
        let mut hs = vec![1];
        hs.extend_from_slice(&(hello.len() as u32).to_be_bytes()[1..]);
        hs.extend_from_slice(&hello);
        let mut rec = vec![22, 3, 1];
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    #[test]
    fn dns_queries_are_read() {
        let q = dns_query("WWW.Example.com", 28);
        assert_eq!(dns_question(&q), Some(("www.example.com".into(), "AAAA")));
        let mut answer = q.clone();
        answer[2] |= 0x80;
        assert_eq!(dns_question(&answer), None);
        assert_eq!(dns_question(&dns_query("bad name.com", 1)), None);
        assert_eq!(dns_question(&q[..q.len() - 3]), None);
        let pkt = ipv4(17, [10, 0, 0, 2], [192, 168, 60, 1], &udp(5353, 53, &q));
        let p = parse_ip(&pkt).unwrap();
        assert_eq!((p.proto, p.sport, p.dport), (17, 5353, 53));
        assert_eq!(p.data, &q[..]);
    }

    /// DNS answer to `dns_query(name, 1)`: a CNAME, then two A records.
    fn dns_reply(name: &str, ips: &[[u8; 4]]) -> Vec<u8> {
        let mut m = dns_query(name, 1);
        m[2] = 0x81;
        m[3] = 0x80;
        m[7] = 1 + ips.len() as u8;
        // CNAME pointing to "cdn" + the question name (compressed).
        m.extend_from_slice(&[
            0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 6, 3, b'c', b'd', b'n', 0xc0, 12,
        ]);
        for ip in ips {
            m.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
            m.extend_from_slice(ip);
        }
        m
    }

    #[test]
    fn dns_answers_give_the_addresses_of_the_name() {
        let r = dns_reply("video.example", &[[203, 0, 113, 5], [203, 0, 113, 6]]);
        let (name, ips) = dns_answer(&r).unwrap();
        assert_eq!(name, "video.example");
        assert_eq!(
            ips,
            [
                "203.0.113.5".parse::<IpAddr>().unwrap(),
                "203.0.113.6".parse().unwrap()
            ]
        );
        // A truncated copy keeps what it holds; a query or an error gives nothing.
        assert_eq!(dns_answer(&r[..r.len() - 2]).unwrap().1.len(), 1);
        assert_eq!(dns_answer(&dns_query("video.example", 1)), None);
        let mut nx = r.clone();
        nx[3] = 0x83;
        assert_eq!(dns_answer(&nx), None);
    }

    /// A conntrack message as the kernel sends it.
    fn ct_message(
        id: u32,
        gone: bool,
        src: [u8; 4],
        dst: [u8; 4],
        dport: u16,
        bytes: Option<(u64, u64)>,
    ) -> Vec<u8> {
        let nest = |typ: u16, inner: &[u8]| {
            let mut v = Vec::new();
            attr(&mut v, typ | 0x8000, inner);
            v
        };
        let mut ip = Vec::new();
        attr(&mut ip, 1, &src);
        attr(&mut ip, 2, &dst);
        let mut proto = Vec::new();
        attr(&mut proto, CTA_PROTO_NUM, &[6]);
        attr(&mut proto, 2, &40000u16.to_be_bytes());
        attr(&mut proto, CTA_PROTO_DST_PORT, &dport.to_be_bytes());
        let mut tuple = nest(CTA_TUPLE_IP, &ip);
        tuple.extend(nest(CTA_TUPLE_PROTO, &proto));
        let mut body = vec![2, 0, 0, 0];
        body.extend(nest(CTA_TUPLE_ORIG, &tuple));
        if let Some((orig, reply)) = bytes {
            for (typ, n) in [(CTA_COUNTERS_ORIG, orig), (CTA_COUNTERS_REPLY, reply)] {
                let mut c = Vec::new();
                attr(&mut c, 1, &7u64.to_be_bytes());
                attr(&mut c, CTA_COUNTERS_BYTES, &n.to_be_bytes());
                body.extend(nest(typ, &c));
            }
        }
        attr(&mut body, CTA_ID, &id.to_be_bytes());
        let typ = (NFNL_SUBSYS_CTNETLINK << 8)
            | if gone {
                IPCTNL_MSG_CT_DELETE
            } else {
                IPCTNL_MSG_CT_NEW
            };
        let mut m = ((16 + body.len()) as u32).to_ne_bytes().to_vec();
        m.extend_from_slice(&typ.to_ne_bytes());
        m.extend_from_slice(&[0; 10]);
        m.extend_from_slice(&body);
        m
    }

    #[test]
    fn connection_counters_are_read() {
        let req = ct_dump_request(9);
        assert_eq!(req.len(), 20);
        assert_eq!(u16::from_ne_bytes([req[4], req[5]]), (1 << 8) | 1);
        let mut dgram = ct_message(
            77,
            false,
            [10, 0, 0, 2],
            [203, 0, 113, 5],
            443,
            Some((1000, 50_000)),
        );
        dgram.extend(ct_message(
            78,
            true,
            [10, 0, 0, 2],
            [203, 0, 113, 6],
            443,
            None,
        ));
        let mut done = 20u32.to_ne_bytes().to_vec();
        done.extend_from_slice(&NLMSG_DONE.to_ne_bytes());
        done.extend_from_slice(&[0; 14]);
        dgram.extend(done);
        let msgs = parse_ct(&dgram);
        assert_eq!(msgs.len(), 3);
        assert_eq!(
            msgs[0],
            CtMessage::Entry(CtEntry {
                id: 77,
                gone: false,
                src: "10.0.0.2".parse().unwrap(),
                dst: "203.0.113.5".parse().unwrap(),
                proto: 6,
                dport: 443,
                bytes: Some((1000, 50_000)),
            })
        );
        match &msgs[1] {
            CtMessage::Entry(e) => assert!(e.gone && e.bytes.is_none() && e.id == 78),
            m => panic!("{m:?}"),
        }
        assert_eq!(msgs[2], CtMessage::Done);
    }

    #[test]
    fn bytes_are_summed_per_named_destination_and_minute() {
        let owner = |ip: IpAddr| {
            (ip.to_string() == "10.0.0.2").then(|| Owner {
                client: "alice".into(),
                iface: "wg0".into(),
            })
        };
        let entry = |id, dst: [u8; 4], rx, tx, gone| CtEntry {
            id,
            gone,
            src: "10.0.0.2".parse().unwrap(),
            dst: IpAddr::from(dst),
            proto: 17,
            dport: 443,
            bytes: Some((rx, tx)),
        };
        let mut a = Aggregator::default();
        // The answer names 203.0.113.5 for this client.
        let answer = ipv4(
            17,
            [192, 168, 60, 1],
            [10, 0, 0, 2],
            &udp(53, 5000, &dns_reply("video.example", &[[203, 0, 113, 5]])),
        );
        a.packet("dnsr", &answer, 100, owner);
        // First listing: a connection already open only sets its start.
        a.connection(
            &entry(1, [198, 51, 100, 1], 5_000, 9_000_000, false),
            100,
            owner,
        );
        a.listed(&[1].into_iter().collect());
        a.connection(
            &entry(1, [198, 51, 100, 1], 6_000, 9_100_000, false),
            110,
            owner,
        );
        // A new connection, listed twice, then ended.
        a.connection(
            &entry(2, [203, 0, 113, 5], 1_000, 400_000, false),
            110,
            owner,
        );
        a.connection(
            &entry(2, [203, 0, 113, 5], 2_000, 900_000, true),
            115,
            owner,
        );
        // Not from a client, and DNS itself: ignored.
        a.connection(
            &CtEntry {
                src: "192.168.60.9".parse().unwrap(),
                ..entry(3, [1, 1, 1, 1], 1, 1, false)
            },
            115,
            owner,
        );
        a.connection(
            &CtEntry {
                dport: 53,
                ..entry(4, [1, 1, 1, 1], 1, 1, false)
            },
            115,
            owner,
        );
        let ev: Vec<_> = a
            .flush(200, false)
            .into_iter()
            .filter(|e| e["kind"] == "usage")
            .collect();
        assert_eq!(ev.len(), 2);
        let named = ev.iter().find(|e| e["name"] == "video.example").unwrap();
        assert_eq!(
            (named["rx"].as_u64(), named["tx"].as_u64()),
            (Some(2_000), Some(900_000))
        );
        let bare = ev.iter().find(|e| e["dst"] == "198.51.100.1").unwrap();
        assert_eq!(
            (bare["rx"].as_u64(), bare["tx"].as_u64()),
            (Some(1_000), Some(100_000))
        );
        assert_eq!(bare["iface"], "wg0");
    }

    #[test]
    fn tls_names_are_read_also_when_split() {
        let hello = client_hello("GitHub.com");
        assert_eq!(tls_sni(&hello), Some(Sni::Found("github.com".into())));
        assert_eq!(tls_sni(&hello[..600]), Some(Sni::Incomplete));
        assert_eq!(tls_sni(b"GET / HTTP/1.1\r\n"), None);

        let mut j = TlsJoiner::default();
        let a = ipv4(
            6,
            [10, 0, 0, 2],
            [140, 82, 121, 4],
            &tcp(40000, 443, &hello[..700]),
        );
        let b = ipv4(
            6,
            [10, 0, 0, 2],
            [140, 82, 121, 4],
            &tcp(40000, 443, &hello[700..]),
        );
        assert_eq!(j.feed(&parse_ip(&a).unwrap(), 100), None);
        assert_eq!(
            j.feed(&parse_ip(&b).unwrap(), 101),
            Some("github.com".into())
        );
        assert!(j.pending.is_empty());
    }

    #[test]
    fn netlink_messages_round_trip() {
        let msgs = bind_messages(NFLOG_GROUP);
        assert_eq!(msgs.len(), 2);
        assert_eq!(msgs[0].len() % 4, 0);
        assert_eq!(&msgs[0][18..20], &NFLOG_GROUP.to_be_bytes());

        // A packet message as the kernel sends it: nfgenmsg, prefix, payload.
        let mut body = vec![2, 0, 0, 0];
        attr(&mut body, NFULA_PREFIX, b"dns\0");
        attr(&mut body, NFULA_PAYLOAD, &[0x45, 1, 2]);
        let mut dgram = ((16 + body.len()) as u32).to_ne_bytes().to_vec();
        dgram.extend_from_slice(&(NFNL_SUBSYS_ULOG << 8).to_ne_bytes());
        dgram.extend_from_slice(&[0; 10]);
        dgram.extend_from_slice(&body);
        let mut ack = 20u32.to_ne_bytes().to_vec();
        ack.extend_from_slice(&NLMSG_ERROR.to_ne_bytes());
        ack.extend_from_slice(&[0; 10]);
        ack.extend_from_slice(&(-16i32).to_ne_bytes());
        dgram.extend_from_slice(&ack);
        assert_eq!(
            parse_datagram(&dgram),
            [
                Message::Packet {
                    prefix: "dns",
                    payload: &[0x45, 1, 2]
                },
                Message::Ack(-16)
            ]
        );
    }

    #[test]
    fn events_are_merged_per_minute() {
        let owner = |ip: IpAddr| {
            (ip.to_string() == "10.0.0.2").then(|| Owner {
                client: "alice".into(),
                iface: "wg0".into(),
            })
        };
        let mut a = Aggregator::default();
        let flow = ipv4(6, [10, 0, 0, 2], [1, 1, 1, 1], &tcp(40000, 443, &[]));
        let dns = ipv4(
            17,
            [10, 0, 0, 2],
            [192, 168, 60, 1],
            &udp(5000, 53, &dns_query("a.fr", 1)),
        );
        let stranger = ipv4(6, [10, 0, 0, 9], [1, 1, 1, 1], &tcp(40000, 443, &[]));
        a.packet("new", &flow, 120, owner);
        a.packet("new", &flow, 150, owner);
        a.packet("new", &dns, 150, owner); // counted by the dns rule only
        a.packet("dns", &dns, 150, owner);
        a.packet("new", &stranger, 150, owner);
        a.packet("new", &flow, 185, owner);
        assert!(a.flush(170, false).is_empty(), "current minute kept");
        let ev = a.flush(200, false);
        assert_eq!(ev.len(), 2);
        assert_eq!(ev[0]["kind"], "flow");
        assert_eq!(ev[0]["count"], 2);
        assert_eq!(ev[0]["dst"], "1.1.1.1");
        assert_eq!(ev[0]["port"], 443);
        assert_eq!(ev[1]["kind"], "dns");
        assert_eq!(ev[1]["name"], "a.fr A");
        assert_eq!(ev[1]["iface"], "wg0");
        let rest = a.flush(200, true);
        assert_eq!(rest.len(), 1);
        assert!(rest[0].get("count").is_none());
    }
}
