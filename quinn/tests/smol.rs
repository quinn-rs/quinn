#![cfg(all(
    feature = "runtime-smol",
    feature = "rustls",
    any(feature = "aws-lc-rs", feature = "ring")
))]

use std::{
    net::{Ipv4Addr, UdpSocket},
    sync::Arc,
    time::Duration,
};

use quinn::{
    ClientConfig, ConnectionError, Endpoint, EndpointConfig, ServerConfig, SmolRuntime,
    TransportConfig, TransportErrorCode,
};
use rustls::RootCertStore;
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::pki_types::PrivateKeyDer;
use smol::{Timer, future};

#[test]
fn smol_endpoint_responses() {
    let (server, client) = endpoints(EndpointConfig::default());
    let addr = server.local_addr().unwrap();
    let connect = || client.connect(addr, "localhost").unwrap();

    run_with_timeout(async {
        // Refuse individual attempts, then a burst on the same sender.
        for count in [1, 1, 3] {
            let attempts: Vec<_> = (0..count).map(|_| connect()).collect();
            let mut incoming = Vec::new();
            for _ in 0..count {
                incoming.push(server.accept().await.unwrap());
            }
            for attempt in incoming {
                attempt.refuse();
            }
            for attempt in attempts {
                let result = attempt.await;
                let Err(ConnectionError::ConnectionClosed(close)) = result else {
                    panic!("expected CONNECTION_REFUSED, got {result:?}");
                };
                assert_eq!(close.error_code, TransportErrorCode::CONNECTION_REFUSED);
            }
        }

        let connecting = connect();
        let incoming = server.accept().await.unwrap();
        assert!(!incoming.remote_address_validated());
        incoming.retry().unwrap();
        let retried = server.accept().await.unwrap();
        assert!(retried.remote_address_validated());
        let (accepted, connected) = future::zip(retried.into_future(), connecting).await;
        let _server_connection = accepted.unwrap();
        let _client_connection = connected.unwrap();
    });
}

#[test]
fn smol_version_negotiation() {
    // Advertise only draft-32 so the client's QUIC v1 Initial triggers Version Negotiation.
    let mut server_config = EndpointConfig::default();
    server_config.supported_versions(vec![0xff00_0020]);
    let (server, client) = endpoints(server_config);
    let addr = server.local_addr().unwrap();

    run_with_timeout(async {
        let attempt = client.connect(addr, "localhost").unwrap();
        assert_eq!(attempt.await.unwrap_err(), ConnectionError::VersionMismatch);
    });
}

fn run_with_timeout(f: impl Future<Output = ()>) {
    smol::block_on(future::or(f, async {
        Timer::after(TIMEOUT).await;
        panic!("timed out waiting for smol endpoint response");
    }));
}

fn endpoints(endpoint_config: EndpointConfig) -> (Endpoint, Endpoint) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let provider = Arc::new(default_provider());
    let key = PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into());
    let server =
        ServerConfig::with_single_cert(vec![cert.cert.der().clone()], key, provider.clone())
            .unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(cert.cert.into()).unwrap();
    let mut config = ClientConfig::with_root_certificates(Arc::new(roots), provider).unwrap();
    // A retransmitted Initial could mask a dropped response.
    let mut transport = TransportConfig::default();
    transport.initial_rtt(2 * TIMEOUT);
    config.transport_config(Arc::new(transport));

    let addr = (Ipv4Addr::LOCALHOST, 0).into();
    let client = Endpoint::client(addr).unwrap();
    client.set_default_client_config(config);

    let socket = UdpSocket::bind(addr).unwrap();
    let server =
        Endpoint::new(endpoint_config, Some(server), socket, Arc::new(SmolRuntime)).unwrap();
    (server, client)
}

const TIMEOUT: Duration = Duration::from_secs(5);
