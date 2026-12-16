//! Wrapping and unwrapping via the crypto-service.
//!
//! identity-service needs somewhere safe to keep the private half of each
//! tenant's token signing key. Storing it under a key from its own environment
//! would recreate exactly the problem the seal exists to solve — key material
//! whose custody is a plaintext environment variable.
//!
//! So it delegates to the crypto-service, which puts signing keys under the
//! root KEK and therefore under the seal. The useful consequence: a sealed
//! vault cannot unwrap a signing key, so it cannot mint tokens. That is correct
//! behaviour, and it comes for free rather than needing a check of its own.

use std::time::Duration;

use tonic::Request;
use tracing::warn;

pub mod crypto_proto {
    tonic::include_proto!("wslvault.crypto.v1");
}

use crypto_proto::crypto_service_client::CryptoServiceClient;

/// Longest a single call may take, as in transit-engine. The channel's connect
/// timeout is 3 s; a crypto-service that accepted the connection and then hung
/// would otherwise stall every login that needs it.
const CALL_TIMEOUT: Duration = Duration::from_secs(5);

/// Thin client over a shared, lazily-connected channel.
#[derive(Clone)]
pub struct CryptoClient {
    channel: tonic::transport::Channel,
}

impl CryptoClient {
    /// # Panics
    /// If `endpoint` is not a valid URI — a startup-time configuration error.
    pub fn new(endpoint: &str) -> Self {
        let channel = wslvault_core::grpc_channel::lazy_channel(endpoint)
            .unwrap_or_else(|e| panic!("crypto-service endpoint is unusable: {e}"));
        Self { channel }
    }

    /// Encrypt `plaintext` under `tenant_id`'s key hierarchy.
    ///
    /// Returns `"<dek_id>:<ciphertext_b64>"`, the convention the crypto-service
    /// decrypt path expects back.
    pub async fn wrap(
        &self,
        tenant_id: String,
        plaintext: &[u8],
        aad: Vec<u8>,
    ) -> Result<String, CryptoError> {
        let mut client =
            CryptoServiceClient::new(wslvault_core::grpc_auth::authed(self.channel.clone()));
        let mut req = Request::new(crypto_proto::EncryptRequest {
            tenant_id,
            plaintext: plaintext.to_vec(),
            aad,
        });
        req.set_timeout(CALL_TIMEOUT);
        let resp = client
            .encrypt(req)
            .await
            .map_err(|e| {
                warn!(error = %e, "crypto-service wrap failed");
                describe(&e)
            })?
            .into_inner();

        Ok(format!("{}:{}", resp.dek_id, resp.ciphertext_b64))
    }

    /// Reverse of [`wrap`].
    pub async fn unwrap(
        &self,
        tenant_id: String,
        wrapped: &str,
        aad: Vec<u8>,
    ) -> Result<Vec<u8>, CryptoError> {
        let mut client =
            CryptoServiceClient::new(wslvault_core::grpc_auth::authed(self.channel.clone()));
        let mut req = Request::new(crypto_proto::DecryptRequest {
            tenant_id,
            ciphertext_b64: wrapped.to_string(),
            aad,
        });
        req.set_timeout(CALL_TIMEOUT);
        let resp = client
            .decrypt(req)
            .await
            .map_err(|e| {
                warn!(error = %e, "crypto-service unwrap failed");
                describe(&e)
            })?
            .into_inner();

        Ok(resp.plaintext)
    }
}

/// A failed call to the crypto-service.
#[derive(Debug, thiserror::Error)]
#[error("{message}")]
pub struct CryptoError {
    /// Sealed, unreachable or too slow (gRPC UNAVAILABLE, DEADLINE_EXCEEDED,
    /// or [`CALL_TIMEOUT`] expiring here): the request was fine, and the same
    /// call can succeed later.
    pub unavailable: bool,
    message: String,
}

impl From<CryptoError> for String {
    fn from(e: CryptoError) -> Self {
        e.message
    }
}

/// Turn a transport failure into something an operator can act on.
///
/// A sealed vault is the expected case here, not an error to bury: it means
/// somebody needs to run `sys/unseal`, and saying so beats "transport error".
fn describe(status: &tonic::Status) -> CryptoError {
    // tonic reports its own expiry of `CALL_TIMEOUT` as CANCELLED.
    let unavailable = matches!(
        status.code(),
        tonic::Code::Unavailable | tonic::Code::DeadlineExceeded | tonic::Code::Cancelled
    );
    let message =
        if status.code() == tonic::Code::Unavailable && status.message().contains("sealed") {
            "vault is sealed: unseal it before issuing tokens".to_string()
        } else {
            format!("crypto-service: {}", status.message())
        };
    CryptoError {
        unavailable,
        message,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Sealed and unreachable are "try later" (503 at issuance); a refusal of
    /// the request itself is not.
    #[test]
    fn only_unavailability_is_unavailable() {
        let sealed = describe(&tonic::Status::unavailable("vault is sealed"));
        assert!(sealed.unavailable);
        assert!(sealed.to_string().contains("unseal"));
        assert!(describe(&tonic::Status::unavailable("tcp connect error")).unavailable);
        assert!(describe(&tonic::Status::deadline_exceeded("deadline exceeded")).unavailable);
        for refused in [
            tonic::Status::internal("decryption operation failed"),
            tonic::Status::not_found("key not found"),
            tonic::Status::unauthenticated("internal service credential required"),
        ] {
            assert!(!describe(&refused).unavailable, "{refused:?}");
        }
    }

    /// A crypto-service that accepts the connection and never answers fails
    /// the call as unavailable (503) within [`CALL_TIMEOUT`], rather than
    /// stalling the login.
    #[tokio::test]
    async fn a_hung_crypto_service_is_unavailable_within_the_call_timeout() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((socket, _)) = listener.accept().await {
                held.push(socket);
            }
        });

        let client = CryptoClient::new(&endpoint);
        let bound = CALL_TIMEOUT + Duration::from_secs(2);
        let started = std::time::Instant::now();
        let (unwrap, wrap) = tokio::join!(
            tokio::time::timeout(bound, client.unwrap("t".into(), "d:AA==", vec![])),
            tokio::time::timeout(bound, client.wrap("t".into(), b"k", vec![])),
        );
        let unwrap = unwrap.expect("unwrap must give up within the call timeout");
        assert!(unwrap.unwrap_err().unavailable);
        let wrap = wrap.expect("wrap must give up within the call timeout");
        assert!(wrap.unwrap_err().unavailable);
        assert!(
            started.elapsed() >= CALL_TIMEOUT,
            "it waited for the timeout"
        );
    }
}

/// A crypto-service for tests, on a local port. Its "ciphertext" carries the
/// tenant and the AAD, and decrypt refuses any other, as AES-GCM would.
#[cfg(test)]
pub(crate) async fn fake() -> CryptoClient {
    use crypto_proto as pb;
    use pb::crypto_service_server::{CryptoService, CryptoServiceServer};
    use tonic::{Request, Response, Status};

    struct Fake;

    #[tonic::async_trait]
    impl CryptoService for Fake {
        async fn encrypt(
            &self,
            req: Request<pb::EncryptRequest>,
        ) -> Result<Response<pb::EncryptResponse>, Status> {
            let req = req.into_inner();
            Ok(Response::new(pb::EncryptResponse {
                ciphertext_b64: format!(
                    "{}.{}.{}",
                    hex::encode(req.tenant_id),
                    hex::encode(req.aad),
                    hex::encode(req.plaintext)
                ),
                dek_id: "fake".into(),
            }))
        }

        async fn decrypt(
            &self,
            req: Request<pb::DecryptRequest>,
        ) -> Result<Response<pb::DecryptResponse>, Status> {
            let req = req.into_inner();
            let want = format!(
                "fake:{}.{}.",
                hex::encode(&req.tenant_id),
                hex::encode(&req.aad)
            );
            let plaintext = req
                .ciphertext_b64
                .strip_prefix(&want)
                .and_then(|pt| hex::decode(pt).ok())
                .ok_or_else(|| Status::invalid_argument("wrong tenant or AAD"))?;
            Ok(Response::new(pb::DecryptResponse { plaintext }))
        }

        async fn generate_dek(
            &self,
            _: Request<pb::GenerateDekRequest>,
        ) -> Result<Response<pb::GenerateDekResponse>, Status> {
            Err(Status::unimplemented("fake"))
        }

        async fn rotate_key(
            &self,
            _: Request<pb::RotateKeyRequest>,
        ) -> Result<Response<pb::RotateKeyResponse>, Status> {
            Err(Status::unimplemented("fake"))
        }

        async fn get_key_descriptor(
            &self,
            _: Request<pb::GetKeyDescriptorRequest>,
        ) -> Result<Response<pb::GetKeyDescriptorResponse>, Status> {
            Err(Status::unimplemented("fake"))
        }
    }

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let incoming =
        tonic::transport::server::TcpIncoming::from_listener(listener, true, None).unwrap();
    tokio::spawn(
        tonic::transport::Server::builder()
            .add_service(CryptoServiceServer::new(Fake))
            .serve_with_incoming(incoming),
    );
    CryptoClient::new(&format!("http://{addr}"))
}
