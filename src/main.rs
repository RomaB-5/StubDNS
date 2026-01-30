use crossbeam_channel::{Receiver, Sender, bounded};
use socket2::{Domain, Protocol, Socket, Type};
use std::io::{Read, Write};
use std::net::{
    IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, TcpListener, TcpStream,
};
use std::os::fd::AsRawFd;
use std::thread;
use std::{env, process};

const FIXED_V4: [u8; 4] = [10, 0, 0, 42];
const FIXED_V6: [u8; 16] = [
    0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x42,
]; // 2001:db8::42
const TTL: u32 = 60;

fn main() -> std::io::Result<()> {
    let config = parse_args();
    let udp_threads = config.udp_threads;
    let tcp_accept_threads = config.tcp_accept_threads;
    let tcp_worker_threads = config.tcp_worker_threads;
    let port = config.port;
    let bind_v4 = config.bind_v4;
    let bind_v6 = config.bind_v6;

    eprintln!(
        "Starting DNS stub: UDP threads={}, TCP accept threads={}, TCP worker threads={}",
        udp_threads, tcp_accept_threads, tcp_worker_threads
    );
    eprintln!(
        "Listening on UDP/TCP port {} (v4: {}, v6: {})",
        port, bind_v4, bind_v6
    );

    // ---------- UDP workers (v4 + v6) ----------
    for i in 0..udp_threads {
        let udp4 = bind_udp_v4_reuseport(bind_v4, port)?;
        let udp6 = bind_udp_v6_reuseport(bind_v6, port)?;
        thread::Builder::new()
            .name(format!("udp-worker-{i}"))
            .spawn(move || udp_worker_loop(udp4, udp6))
            .expect("spawn udp worker");
    }

    // ---------- TCP: acceptors -> worker pool ----------
    let (tx, rx) = bounded::<TcpStream>(8192);

    // TCP workers
    for i in 0..tcp_worker_threads {
        let rx = rx.clone();
        thread::Builder::new()
            .name(format!("tcp-worker-{i}"))
            .spawn(move || tcp_worker_loop(rx))
            .expect("spawn tcp worker");
    }

    // TCP acceptors (v4)
    for i in 0..tcp_accept_threads {
        let tx = tx.clone();
        thread::Builder::new()
            .name(format!("tcp-accept-v4-{i}"))
            .spawn(move || tcp_accept_loop_v4(tx, bind_v4, port))
            .expect("spawn tcp accept v4");
    }

    // TCP acceptors (v6)
    for i in 0..tcp_accept_threads {
        let tx = tx.clone();
        thread::Builder::new()
            .name(format!("tcp-accept-v6-{i}"))
            .spawn(move || tcp_accept_loop_v6(tx, bind_v6, port))
            .expect("spawn tcp accept v6");
    }

    // Park forever.
    loop {
        thread::park();
    }
}

fn udp_worker_loop(udp4: std::net::UdpSocket, udp6: std::net::UdpSocket) {
    // Each worker owns its sockets => no locks.
    let mut buf = [0u8; 512];
    let mut out = [0u8; 512];

    let mut fds = [
        libc::pollfd {
            fd: udp4.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: udp6.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
    ];

    loop {
        let ready = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, -1) };
        if ready < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            continue;
        }

        for (idx, sock) in [(0usize, &udp4), (1usize, &udp6)] {
            if fds[idx].revents & libc::POLLIN != 0 {
                loop {
                    match sock.recv_from(&mut buf) {
                        Ok((len, src)) => {
                            if let Some(out_len) = build_dns_response(&buf[..len], &mut out) {
                                let _ = sock.send_to(&out[..out_len], src);
                            }
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                        Err(_) => break,
                    }
                }
            }
            fds[idx].revents = 0;
        }
    }
}

fn tcp_accept_loop_v4(tx: Sender<TcpStream>, bind: Ipv4Addr, port: u16) {
    let listener = bind_tcp_listener_v4_reuseport(bind, port).expect("bind tcp v4");
    for s in listener.incoming() {
        match s {
            Ok(stream) => {
                let _ = stream.set_nodelay(true);
                let _ = tx.try_send(stream);
            }
            Err(_) => continue,
        }
    }
}

fn tcp_accept_loop_v6(tx: Sender<TcpStream>, bind: Ipv6Addr, port: u16) {
    let listener = bind_tcp_listener_v6_reuseport(bind, port).expect("bind tcp v6");
    for s in listener.incoming() {
        match s {
            Ok(stream) => {
                let _ = stream.set_nodelay(true);
                let _ = tx.try_send(stream);
            }
            Err(_) => continue,
        }
    }
}

fn tcp_worker_loop(rx: Receiver<TcpStream>) {
    let mut inbuf = [0u8; 2048]; // enough for typical DNS-over-TCP
    let mut out = [0u8; 512];

    while let Ok(mut stream) = rx.recv() {
        // Serve this connection until client closes.
        loop {
            // DNS over TCP: 2-byte length prefix (big-endian).
            let mut len_prefix = [0u8; 2];
            if stream.read_exact(&mut len_prefix).is_err() {
                break;
            }
            let msg_len = u16::from_be_bytes(len_prefix) as usize;
            if msg_len == 0 || msg_len > inbuf.len() {
                break;
            }

            if stream.read_exact(&mut inbuf[..msg_len]).is_err() {
                break;
            }

            if let Some(out_len) = build_dns_response(&inbuf[..msg_len], &mut out) {
                let out_len_u16: u16 = out_len as u16;
                let prefix = out_len_u16.to_be_bytes();
                if stream.write_all(&prefix).is_err() {
                    break;
                }
                if stream.write_all(&out[..out_len]).is_err() {
                    break;
                }
            } else {
                // If request is malformed, drop connection quickly.
                break;
            }
        }
    }
}

/// Build a minimal valid DNS response into `out`, return response length.
/// - Assumes 1 question (QDCOUNT=1).
/// - Echoes the question verbatim.
/// - Answers A with FIXED_V4, AAAA with FIXED_V6.
/// - Other QTYPE: NOERROR with ANCOUNT=0.
///
/// Extremely small parsing: find question end, read QTYPE.
fn build_dns_response(req: &[u8], out: &mut [u8; 512]) -> Option<usize> {
    if req.len() < 12 {
        return None;
    }

    // Header fields:
    // 0..2  ID
    // 2..4  FLAGS
    // 4..6  QDCOUNT
    // 6..8  ANCOUNT
    // 8..10 NSCOUNT
    // 10..12 ARCOUNT

    // We only handle standard queries with 1 question. If not, still try if QDCOUNT==1.
    let qdcount = u16::from_be_bytes([req[4], req[5]]);
    if qdcount != 1 {
        return None;
    }

    let q_end = find_question_end(req)?;
    if q_end > req.len() || q_end < 12 + 5 {
        return None;
    }

    // QTYPE is the first 2 bytes after QNAME.
    // QNAME ends at the zero byte; then QTYPE(2), QCLASS(2)
    let qtype_pos = q_end - 4;
    let qtype = u16::from_be_bytes([req[qtype_pos], req[qtype_pos + 1]]);

    // Build response:
    // Header (12)
    // Question (q_end - 12)
    // Answer (if any)

    // Copy ID
    out[0] = req[0];
    out[1] = req[1];

    // Flags:
    // QR=1 (response)
    // OPCODE=0
    // AA=1 (authoritative) -- makes sense for a stub
    // TC=0
    // RD=copy from request
    // RA=0
    // RCODE=0
    let rd = req[2] & 0x01; // RD is LSB of first flags byte in network order? Actually flags are 16 bits:
    // req[2] is high byte, req[3] is low byte. RD bit is bit 8 (0x0100) => LSB of high byte.
    // So copying req[2] & 0x01 is correct for RD.
    out[2] = 0x80 | 0x04 | rd; // 0x80 QR + 0x04 AA + RD
    out[3] = 0x00; // no error, RA=0

    // QDCOUNT=1
    out[4] = 0x00;
    out[5] = 0x01;

    // Decide answer count
    let (ancount, answer_len) = match qtype {
        1 => (1u16, 16usize),  // A
        28 => (1u16, 28usize), // AAAA
        _ => (0u16, 0usize),
    };

    // ANCOUNT
    out[6..8].copy_from_slice(&ancount.to_be_bytes());
    // NSCOUNT, ARCOUNT = 0
    out[8] = 0;
    out[9] = 0;
    out[10] = 0;
    out[11] = 0;

    // Copy question verbatim
    let q_len = q_end - 12;
    out[12..12 + q_len].copy_from_slice(&req[12..q_end]);

    let mut pos = 12 + q_len;

    if ancount == 1 {
        // NAME as pointer to question name at offset 12 => 0xC00C
        out[pos] = 0xC0;
        out[pos + 1] = 0x0C;
        pos += 2;

        // TYPE + CLASS IN
        if qtype == 1 {
            out[pos..pos + 2].copy_from_slice(&1u16.to_be_bytes());
        } else {
            out[pos..pos + 2].copy_from_slice(&28u16.to_be_bytes());
        }
        out[pos + 2..pos + 4].copy_from_slice(&1u16.to_be_bytes());
        pos += 4;

        // TTL
        out[pos..pos + 4].copy_from_slice(&TTL.to_be_bytes());
        pos += 4;

        // RDLENGTH + RDATA
        if qtype == 1 {
            out[pos..pos + 2].copy_from_slice(&4u16.to_be_bytes());
            pos += 2;
            out[pos..pos + 4].copy_from_slice(&FIXED_V4);
            pos += 4;
        } else {
            out[pos..pos + 2].copy_from_slice(&16u16.to_be_bytes());
            pos += 2;
            out[pos..pos + 16].copy_from_slice(&FIXED_V6);
            pos += 16;
        }

        debug_assert_eq!(pos, 12 + q_len + answer_len);
    }

    Some(pos)
}

/// Finds end offset of the question section (start of answer).
/// Returns index just after QCLASS (i.e., end of question).
fn find_question_end(packet: &[u8]) -> Option<usize> {
    let mut i = 12;
    if i >= packet.len() {
        return None;
    }

    // Walk QNAME labels until zero-length label.
    loop {
        if i >= packet.len() {
            return None;
        }
        let len = packet[i] as usize;
        i += 1;

        if len == 0 {
            break;
        }

        // We do NOT support compressed QNAME in the question for this stub.
        // (Compression in questions is uncommon; if you need it, we can add it.)
        if len & 0xC0 != 0 {
            return None;
        }

        i = i.checked_add(len)?;
        if i > packet.len() {
            return None;
        }
    }

    // After the 0 label: QTYPE(2) + QCLASS(2)
    i.checked_add(4)
}

fn bind_udp_v4_reuseport(bind: Ipv4Addr, port: u16) -> std::io::Result<std::net::UdpSocket> {
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_reuse_address(true)?;
    // Linux-only fast scaling:
    sock.set_reuse_port(true)?;
    sock.bind(&SocketAddrV4::new(bind, port).into())?;
    let udp: std::net::UdpSocket = sock.into();
    udp.set_nonblocking(true)?;
    Ok(udp)
}

fn bind_udp_v6_reuseport(bind: Ipv6Addr, port: u16) -> std::io::Result<std::net::UdpSocket> {
    let sock = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_only_v6(true)?; // keep v4 and v6 separate
    sock.set_reuse_address(true)?;
    sock.set_reuse_port(true)?;
    sock.bind(&SocketAddrV6::new(bind, port, 0, 0).into())?;
    let udp: std::net::UdpSocket = sock.into();
    udp.set_nonblocking(true)?;
    Ok(udp)
}

fn bind_tcp_listener_v4_reuseport(bind: Ipv4Addr, port: u16) -> std::io::Result<TcpListener> {
    let sock = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
    sock.set_reuse_address(true)?;
    sock.set_reuse_port(true)?;
    sock.bind(&SocketAddr::V4(SocketAddrV4::new(bind, port)).into())?;
    sock.listen(1024)?;
    Ok(sock.into())
}

fn bind_tcp_listener_v6_reuseport(bind: Ipv6Addr, port: u16) -> std::io::Result<TcpListener> {
    let sock = Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP))?;
    sock.set_only_v6(true)?;
    sock.set_reuse_address(true)?;
    sock.set_reuse_port(true)?;
    sock.bind(&SocketAddr::V6(SocketAddrV6::new(bind, port, 0, 0)).into())?;
    sock.listen(1024)?;
    Ok(sock.into())
}

struct Config {
    udp_threads: usize,
    tcp_accept_threads: usize,
    tcp_worker_threads: usize,
    port: u16,
    bind_v4: Ipv4Addr,
    bind_v6: Ipv6Addr,
}

fn parse_args() -> Config {
    let default_udp_threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4);
    let default_tcp_accept_threads = 2;
    let default_tcp_worker_threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4);
    let default_port = 53u16;
    let default_bind_v4 = Ipv4Addr::UNSPECIFIED;
    let default_bind_v6 = Ipv6Addr::UNSPECIFIED;

    let mut udp_threads = default_udp_threads;
    let mut tcp_accept_threads = default_tcp_accept_threads;
    let mut tcp_worker_threads = default_tcp_worker_threads;
    let mut port = default_port;
    let mut bind_v4 = default_bind_v4;
    let mut bind_v6 = default_bind_v6;

    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--udp-threads" => {
                udp_threads = parse_usize("--udp-threads", args.next());
            }
            "--tcp-accept-threads" => {
                tcp_accept_threads = parse_usize("--tcp-accept-threads", args.next());
            }
            "--tcp-worker-threads" => {
                tcp_worker_threads = parse_usize("--tcp-worker-threads", args.next());
            }
            "--port" => {
                port = parse_u16("--port", args.next());
            }
            "--bind" => {
                let ip = parse_ip("--bind", args.next());
                match ip {
                    IpAddr::V4(v4) => bind_v4 = v4,
                    IpAddr::V6(v6) => bind_v6 = v6,
                }
            }
            "-h" | "--help" => {
                print_usage_and_exit(0);
            }
            _ => {
                eprintln!("Unknown argument: {}", arg);
                print_usage_and_exit(2);
            }
        }
    }

    if udp_threads == 0 || tcp_accept_threads == 0 || tcp_worker_threads == 0 {
        eprintln!("Thread counts must be >= 1.");
        print_usage_and_exit(2);
    }

    Config {
        udp_threads,
        tcp_accept_threads,
        tcp_worker_threads,
        port,
        bind_v4,
        bind_v6,
    }
}

fn parse_usize(flag: &str, value: Option<String>) -> usize {
    let Some(v) = value else {
        eprintln!("{} expects a value.", flag);
        print_usage_and_exit(2);
    };
    match v.parse::<usize>() {
        Ok(n) => n,
        Err(_) => {
            eprintln!("{} expects an integer.", flag);
            print_usage_and_exit(2);
        }
    }
}

fn parse_u16(flag: &str, value: Option<String>) -> u16 {
    let Some(v) = value else {
        eprintln!("{} expects a value.", flag);
        print_usage_and_exit(2);
    };
    match v.parse::<u16>() {
        Ok(n) => n,
        Err(_) => {
            eprintln!("{} expects a valid port (1-65535).", flag);
            print_usage_and_exit(2);
        }
    }
}

fn parse_ip(flag: &str, value: Option<String>) -> IpAddr {
    let Some(v) = value else {
        eprintln!("{} expects a value.", flag);
        print_usage_and_exit(2);
    };
    match v.parse::<IpAddr>() {
        Ok(ip) => ip,
        Err(_) => {
            eprintln!("{} expects a valid IP address.", flag);
            print_usage_and_exit(2);
        }
    }
}

fn print_usage_and_exit(code: i32) -> ! {
    eprintln!(
        "Usage: stub-dns [options]\n\
Options:\n\
  --udp-threads <n>         UDP worker threads (default: cores)\n\
  --tcp-accept-threads <n>  TCP acceptor threads (default: 2)\n\
  --tcp-worker-threads <n>  TCP worker threads (default: cores)\n\
  --port <n>                UDP/TCP port (default: 53)\n\
  --bind <ip>               Bind to specific IP (repeat for v4+v6)\n\
  -h, --help                Show this help\n"
    );
    process::exit(code);
}
