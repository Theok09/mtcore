use mtcore_framing::{Transport, client_preamble};
use std::io::{self, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::time::Duration;

fn main() -> io::Result<()> {
    let target = SocketAddr::from((Ipv4Addr::new(149, 154, 167, 40), 80));
    let mut stream = TcpStream::connect_timeout(&target, Duration::from_secs(10))?;
    stream.set_write_timeout(Some(Duration::from_secs(10)))?;
    stream.write_all(client_preamble(Transport::Abridged))?;
    println!("TCP connected to Telegram test DC 2; abridged preamble sent.");
    println!("No handshake, server response, or authentication was tested.");
    Ok(())
}
