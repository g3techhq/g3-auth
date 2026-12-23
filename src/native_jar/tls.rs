//! Which server certificates the session client accepts.
//!
//! The client carries passwords and the session cookie, so every build checks
//! the server's certificate. Windows, macOS, iOS and Linux ask the system,
//! which honors roots the machine's owner added. Android's system check needs
//! JNI set up and a Kotlin component the apps do not ship, and panics on the
//! first HTTPS request without them, so Android trusts Mozilla's roots, built
//! into the app.
//!
//! A debug build also accepts any certificate from a development server on the
//! same machine (`is_local_development`). A release build does not contain
//! that exception.

use std::sync::Arc;

use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::ServerCertVerifier;
use rustls::crypto::CryptoProvider;
use rustls::{ClientConfig, RootCertStore};

/// The session client's TLS settings. The process-wide crypto provider must
/// be installed first.
pub(super) fn config() -> ClientConfig {
    let provider = CryptoProvider::get_default()
        .expect("fullstack installed a crypto provider")
        .clone();
    let verifier = verifier(&provider);
    #[cfg(debug_assertions)]
    let verifier = Arc::new(development::AcceptLocalServers(verifier));

    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("the provider supports the default TLS versions")
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    // As fullstack's own client: a WebSocket upgrade needs HTTP/1.1.
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config
}

/// The system's verifier, or the built-in roots where there is none to ask.
fn verifier(provider: &Arc<CryptoProvider>) -> Arc<dyn ServerCertVerifier> {
    #[cfg(not(target_os = "android"))]
    if let Ok(system) = rustls_platform_verifier::Verifier::new(provider.clone()) {
        return Arc::new(system);
    }

    let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .expect("the built-in roots are not empty")
}

/// `dx serve` with HTTPS uses a certificate only the developer's machine
/// trusts, if any does.
#[cfg(debug_assertions)]
mod development {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::sync::Arc;

    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use rustls::{DigitallySignedStruct, Error, SignatureScheme};

    /// Accepts any certificate from a local development server, and leaves
    /// every other server to the wrapped verifier.
    #[derive(Debug)]
    pub(super) struct AcceptLocalServers(pub(super) Arc<dyn ServerCertVerifier>);

    impl ServerCertVerifier for AcceptLocalServers {
        fn verify_server_cert(
            &self,
            end_entity: &CertificateDer<'_>,
            intermediates: &[CertificateDer<'_>],
            server_name: &ServerName<'_>,
            ocsp_response: &[u8],
            now: UnixTime,
        ) -> Result<ServerCertVerified, Error> {
            if is_local_development(server_name) {
                return Ok(ServerCertVerified::assertion());
            }
            self.0
                .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            self.0.verify_tls12_signature(message, cert, dss)
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            self.0.verify_tls13_signature(message, cert, dss)
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.0.supported_verify_schemes()
        }
    }

    /// Whether a name can only be this machine: loopback, the names reserved
    /// for it and for testing (RFC 6761), and on Android the emulator's
    /// address for the computer it runs on.
    pub(super) fn is_local_development(server: &ServerName<'_>) -> bool {
        match server {
            ServerName::DnsName(name) => {
                let name = name.as_ref().trim_end_matches('.').to_ascii_lowercase();
                name == "localhost" || name.ends_with(".localhost") || name.ends_with(".test")
            }
            ServerName::IpAddress(address) => {
                let address = IpAddr::from(*address);
                address == Ipv4Addr::LOCALHOST
                    || address == Ipv6Addr::LOCALHOST
                    || (cfg!(target_os = "android") && address == Ipv4Addr::new(10, 0, 2, 2))
            }
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpListener};
    use std::sync::Arc;

    use dioxus::fullstack::reqwest::{Client, Error, StatusCode};
    use rustls::pki_types::PrivateKeyDer;
    use rustls::{ServerConfig, ServerConnection, Stream};

    /// Serves `ok` over HTTPS on this machine, with a certificate for `names`
    /// that no root vouches for.
    fn self_signed_server(names: &[&str]) -> SocketAddr {
        dioxus::fullstack::install_default_crypto_provider();
        let names: Vec<String> = names.iter().map(ToString::to_string).collect();
        let certified = rcgen::generate_simple_self_signed(names).expect("a certificate");
        let key = PrivateKeyDer::try_from(certified.signing_key.serialize_der()).expect("its key");
        let config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![certified.cert.der().clone()], key)
            .expect("the certificate matches its key");
        let config = Arc::new(config);

        let listener = TcpListener::bind("127.0.0.1:0").expect("a free port");
        let address = listener.local_addr().expect("a bound address");
        std::thread::spawn(move || {
            for mut socket in listener.incoming().flatten() {
                let mut session = ServerConnection::new(config.clone()).expect("a session");
                let mut stream = Stream::new(&mut session, &mut socket);
                // A client that refuses the certificate ends the handshake here.
                if stream.read(&mut [0; 1024]).is_ok() {
                    let _ = stream.write_all(
                        b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok",
                    );
                }
            }
        });
        address
    }

    /// `GET https://<host>:<port>/`, with `host` resolving to this machine.
    async fn get(host: &str, server: SocketAddr) -> Result<StatusCode, Error> {
        let client = Client::builder()
            .no_proxy()
            .resolve(host, server)
            .tls_backend_preconfigured(super::config())
            .build()
            .expect("the client builds");
        client
            .get(format!("https://{host}:{}/", server.port()))
            .send()
            .await
            .map(|response| response.status())
    }

    #[track_caller]
    fn assert_refused(result: Result<StatusCode, Error>) {
        let error = format!("{:?}", result.expect_err("the certificate is refused"));
        assert!(error.contains("InvalidCertificate"), "{error}");
    }

    #[tokio::test]
    async fn an_untrusted_certificate_is_refused() {
        let server = self_signed_server(&["app.example.com"]);
        assert_refused(get("app.example.com", server).await);
    }

    /// `just test` runs this both ways: with the debug build's exception, and
    /// as a release build is compiled.
    #[tokio::test]
    async fn only_a_debug_build_accepts_a_local_servers_own_certificate() {
        for host in ["localhost", "127.0.0.1", "app.localhost", "app.test"] {
            let result = get(host, self_signed_server(&[host])).await;
            if cfg!(debug_assertions) {
                assert_eq!(result.expect("a local server is accepted"), StatusCode::OK);
            } else {
                assert_refused(result);
            }
        }
    }

    #[tokio::test]
    #[ignore = "needs the network"]
    async fn a_public_sites_certificate_is_accepted() {
        dioxus::fullstack::install_default_crypto_provider();
        let client = Client::builder()
            .tls_backend_preconfigured(super::config())
            .build()
            .expect("the client builds");
        let response = client.get("https://example.com/").send().await;
        assert_eq!(response.expect("a response").status(), StatusCode::OK);
    }

    #[cfg(debug_assertions)]
    #[test]
    fn only_names_for_this_machine_are_local() {
        let local = |name: &str| {
            let name = rustls::pki_types::ServerName::try_from(name.to_string()).expect("a name");
            super::development::is_local_development(&name)
        };
        for name in [
            "localhost",
            "LOCALHOST",
            "app.localhost",
            "app.test",
            "127.0.0.1",
            "::1",
        ] {
            assert!(local(name), "{name}");
        }
        for name in [
            "example.com",
            "localhost.example.com",
            "notlocalhost",
            "contest",
            "tawny.local",
            "192.168.1.10",
            "10.0.2.3",
            "0.0.0.0",
        ] {
            assert!(!local(name), "{name}");
        }
        assert_eq!(local("10.0.2.2"), cfg!(target_os = "android"));
    }
}
