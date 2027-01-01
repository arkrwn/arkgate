//! A reverse proxy with nothing but what the framework does by itself.
//! It forwards to a loopback address only, and it listens on loopback or on
//! a private address of the machine, for a client on another machine.
use async_trait::async_trait;
use pingora::prelude::*;
use pingora::server::configuration::ServerConf;

struct Plain {
    upstream: String,
}

#[async_trait]
impl ProxyHttp for Plain {
    type CTX = ();

    fn new_ctx(&self) {}

    async fn upstream_peer(&self, _session: &mut Session, _ctx: &mut ()) -> Result<Box<HttpPeer>> {
        Ok(Box::new(HttpPeer::new(
            self.upstream.as_str(),
            false,
            String::new(),
        )))
    }
}

fn loopback(address: &str) -> bool {
    address
        .parse::<std::net::SocketAddr>()
        .is_ok_and(|parsed| parsed.ip().is_loopback())
}

/// Loopback, or an IPv4 address of a private network. Never every address
/// of the machine and never a public one: this proxy has no protection.
fn inside(address: &str) -> bool {
    address
        .parse::<std::net::SocketAddr>()
        .is_ok_and(|parsed| match parsed.ip() {
            std::net::IpAddr::V4(ip) => ip.is_loopback() || ip.is_private(),
            std::net::IpAddr::V6(ip) => ip.is_loopback(),
        })
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [listen, upstream] = args.as_slice() else {
        eprintln!("usage: pingora-plain <listen address> <upstream address>");
        std::process::exit(2);
    };
    if !inside(listen) || !loopback(upstream) {
        eprintln!("error: listen on loopback or a private address, and forward to loopback");
        std::process::exit(2);
    }
    // One worker thread for each CPU, which is what Arkgate sets. The
    // default of the framework is one thread for a listener.
    let conf = ServerConf {
        threads: std::thread::available_parallelism().map_or(1, usize::from),
        ..Default::default()
    };
    let mut server = Server::new_with_opt_and_conf(None, conf);
    server.bootstrap();
    let mut proxy = http_proxy_service(
        &server.configuration,
        Plain {
            upstream: upstream.clone(),
        },
    );
    proxy.add_tcp(listen);
    server.add_service(proxy);
    server.run_forever();
}
