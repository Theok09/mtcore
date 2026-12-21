use mtcore_framing::Transport;
use mtcore_network::TcpTransport;
use mtcore_types::{MemoryBudget, ResourceLimits};
use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let target = SocketAddr::from((Ipv4Addr::new(149, 154, 167, 40), 80));
    let transport = TcpTransport::connect(
        target,
        Transport::Abridged,
        ResourceLimits::default(),
        MemoryBudget::new(2 * 1024 * 1024),
        Duration::from_secs(10),
    )
    .map_err(|error| format!("connection failed: {error:?}"))?;
    println!("Native Rust TCP transport connected to Telegram test DC 2.");
    println!("Abridged preamble sent; see the test_dc_handshake example for a full handshake.");
    drop(transport);
    Ok(())
}
