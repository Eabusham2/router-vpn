use futures_util::{FutureExt, StreamExt, future::BoxFuture, stream::FuturesUnordered};
use socks5_impl::protocol::Address;
use std::{collections::HashMap, io, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    net::UdpSocket,
    time::{self, Instant},
};

// Bound relay sockets per authenticated WebSocket. Existing flows retain their sockets under load.
const MAX_FLOWS: usize = 256;
const IDLE: Duration = Duration::from_secs(120);
type FlowKey = (Address, SocketAddr);
type Readiness = BoxFuture<'static, (FlowKey, io::Result<()>)>;

#[derive(Default)]
pub(super) struct UdpFlows {
    active: HashMap<FlowKey, (Arc<UdpSocket>, Instant)>,
    readers: FuturesUnordered<Readiness>,
}

fn watch(key: FlowKey, socket: Arc<UdpSocket>, expires: Instant) -> Readiness {
    async move {
        // A timeout prompts the owner to check the current deadline. A send may have extended it.
        let ready = time::timeout_at(expires, socket.readable()).await.unwrap_or(Ok(()));
        (key, ready)
    }
    .boxed()
}

impl UdpFlows {
    pub(super) async fn send(&mut self, source: Address, target: Address, packet: &[u8]) -> io::Result<()> {
        let peer = match target {
            Address::SocketAddress(peer) => peer,
            Address::DomainAddress(host, port) => tokio::net::lookup_host((host.as_ref(), port))
                .await?
                .min_by_key(|addr| addr.is_ipv6())
                .ok_or_else(|| io::Error::new(io::ErrorKind::AddrNotAvailable, "UDP target has no address"))?,
        };
        let key = (source, peer);
        let at_capacity = self.active.len() >= MAX_FLOWS;
        match self.active.entry(key) {
            std::collections::hash_map::Entry::Occupied(mut entry) => {
                let (socket, deadline) = entry.get_mut();
                socket.send(packet).await?;
                *deadline = Instant::now() + IDLE;
            }
            std::collections::hash_map::Entry::Vacant(entry) => {
                if at_capacity {
                    return Err(io::Error::new(io::ErrorKind::WouldBlock, "UDP flow limit reached"));
                }
                let bind = if peer.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
                let socket = Arc::new(UdpSocket::bind(bind).await?);
                // The kernel filters incoming datagrams to this exact peer. Two local clients
                // talking to the same resolver have distinct sockets and cannot exchange replies.
                socket.connect(peer).await?;
                socket.send(packet).await?;
                let expires = Instant::now() + IDLE;
                self.readers.push(watch(entry.key().clone(), socket.clone(), expires));
                entry.insert((socket, expires));
            }
        }
        Ok(())
    }

    pub(super) async fn recv(&mut self, packet: &mut [u8]) -> (Address, Address, usize) {
        loop {
            let Some((key, ready)) = self.readers.next().await else {
                return std::future::pending().await;
            };
            let Some((socket, deadline)) = self.active.get_mut(&key) else {
                continue;
            };
            let received = match ready.and_then(|()| socket.try_recv(packet)) {
                Ok(len) => {
                    *deadline = Instant::now() + IDLE;
                    Some(len)
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock && *deadline > Instant::now() => None,
                _ => {
                    self.active.remove(&key);
                    continue;
                }
            };
            self.readers.push(watch(key.clone(), socket.clone(), *deadline));
            if let Some(len) = received {
                return (key.0, key.1.into(), len);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn same_peer_keeps_simultaneous_clients_separate() {
        time::timeout(Duration::from_secs(5), async {
            for bind in ["127.0.0.1:0", "[::1]:0"] {
                let resolver = UdpSocket::bind(bind).await.unwrap();
                let peer = Address::from(resolver.local_addr().unwrap());
                let first = Address::from(SocketAddr::from(([127, 0, 0, 1], 30001)));
                let second = Address::from(SocketAddr::from(([127, 0, 0, 1], 30002)));
                let mut flows = UdpFlows::default();
                let mut buf = [0; 16];
                flows.send(first.clone(), peer.clone(), b"one").await.unwrap();
                let (len, first_socket) = resolver.recv_from(&mut buf).await.unwrap();
                assert_eq!(&buf[..len], b"one");
                flows.send(second.clone(), peer.clone(), b"two").await.unwrap();
                let (len, second_socket) = resolver.recv_from(&mut buf).await.unwrap();
                assert_eq!(&buf[..len], b"two");
                assert_ne!(first_socket, second_socket);
                for (client, socket, answer) in [(second, second_socket, b"2"), (first, first_socket, b"1")] {
                    resolver.send_to(answer, socket).await.unwrap();
                    let (owner, sender, len) = flows.recv(&mut buf).await;
                    assert_eq!((owner, sender), (client, peer.clone()));
                    assert_eq!(&buf[..len], answer);
                }
            }
        })
        .await
        .expect("UDP clients did not receive their own replies");
    }
}
