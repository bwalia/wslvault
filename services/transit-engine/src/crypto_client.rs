//! Wrapping and unwrapping transit key material via crypto-service.
//!
//! transit used to wrap its keys under `VAULT_ROOT_KEY` itself, so every
//! transit pod held the root key. crypto-service wraps them instead, under
//! each key's own tenant, the way identity-service wraps its signing keys, so
//! the seal stops them. transit holds no root key once it is no longer given
//! `VAULT_ROOT_KEY` (a later change; see `pg_store.rs`).
//!
//! Errors come back as the `tonic::Status` crypto-service answered, because
//! the caller has to tell "this blob is not ours" (skip that version) from
//! "crypto-service is sealed or unreachable" (fail the request).

use std::time::Duration;

use tonic::{Request, Status};
use zeroize::Zeroizing;

use wslvault_core::VaultError;

pub mod crypto_proto {
    tonic::include_proto!("wslvault.crypto.v1");
}

use crypto_proto::crypto_service_client::CryptoServiceClient;

/// Longest a single call may take. The channel's connect timeout is 3 s; a
/// call to a crypto-service that accepted the connection and then hung would
/// otherwise hold the request that needed it indefinitely.
const CALL_TIMEOUT: Duration = Duration::from_secs(5);

/// Thin client over a shared, lazily-connected channel.
#[derive(Clone)]
pub struct CryptoClient {
    channel: tonic::transport::Channel,
}

impl CryptoClient {
    /// # Errors
    /// `endpoint` is not a usable URI.
    pub fn new(endpoint: &str) -> Result<Self, VaultError> {
        Ok(Self {
            channel: wslvault_core::grpc_channel::lazy_channel(endpoint)?,
        })
    }

    fn client(&self) -> CryptoServiceClient<wslvault_core::grpc_auth::AuthedChannel> {
        CryptoServiceClient::new(wslvault_core::grpc_auth::authed(self.channel.clone()))
    }

    /// Encrypt `plaintext` under `tenant_id`'s key hierarchy. Returns
    /// `"<dek_id>:<ciphertext_b64>"`, the form [`Self::unwrap`] takes back.
    pub async fn wrap(
        &self,
        tenant_id: &str,
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<String, Status> {
        let mut req = Request::new(crypto_proto::EncryptRequest {
            tenant_id: tenant_id.to_string(),
            plaintext: plaintext.to_vec(),
            aad: aad.to_vec(),
        });
        req.set_timeout(CALL_TIMEOUT);
        let resp = self.client().encrypt(req).await?.into_inner();
        Ok(format!("{}:{}", resp.dek_id, resp.ciphertext_b64))
    }

    /// Reverse of [`Self::wrap`].
    pub async fn unwrap(
        &self,
        tenant_id: &str,
        wrapped: &str,
        aad: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, Status> {
        let mut req = Request::new(crypto_proto::DecryptRequest {
            tenant_id: tenant_id.to_string(),
            ciphertext_b64: wrapped.to_string(),
            aad: aad.to_vec(),
        });
        req.set_timeout(CALL_TIMEOUT);
        let resp = self.client().decrypt(req).await?.into_inner();
        Ok(Zeroizing::new(resp.plaintext))
    }

    /// Whether crypto-service can serve transit: reachable, accepting this
    /// service's internal token, and unsealed. Creates nothing.
    ///
    /// Asks it to decrypt under a DEK id that never exists (the nil UUID; DEK
    /// ids are v7). crypto-service checks the internal token in its
    /// interceptor, then whether it is sealed, and only then looks the DEK up,
    /// finds no row and answers NOT_FOUND without touching any tenant's KEK.
    /// So NOT_FOUND is the healthy answer.
    pub async fn probe(&self) -> Result<(), String> {
        let nil = uuid::Uuid::nil();
        probe_outcome(
            self.unwrap(&nil.to_string(), &format!("{nil}:AA=="), b"")
                .await
                .map(drop),
        )
    }
}

/// What [`CryptoClient::probe`]'s answer means.
fn probe_outcome(answer: Result<(), Status>) -> Result<(), String> {
    let status = match answer {
        // Cannot happen for a DEK that does not exist, but it would mean the
        // same thing: the call got through and was served.
        Ok(()) => return Ok(()),
        Err(s) => s,
    };
    match status.code() {
        tonic::Code::NotFound => Ok(()),
        tonic::Code::Unauthenticated => Err(format!(
            "crypto-service rejected this service's internal token: VAULT_INTERNAL_TOKEN \
             differs from crypto-service's ({})",
            status.message()
        )),
        tonic::Code::Unavailable if is_sealed(&status) => {
            Err("the vault is sealed: unseal crypto-service".to_string())
        }
        tonic::Code::Unavailable => Err(format!(
            "crypto-service is unreachable (check CRYPTO_SERVICE_ENDPOINT and the network \
             policy): {}",
            status.message()
        )),
        code => Err(format!(
            "crypto-service answered {code:?}: {}",
            status.message()
        )),
    }
}

/// Whether crypto-service answered that the vault is sealed.
pub fn is_sealed(status: &Status) -> bool {
    status.code() == tonic::Code::Unavailable && status.message().contains("sealed")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The readiness gate passes on NOT_FOUND only, and says why otherwise.
    #[test]
    fn probe_answers_are_told_apart() {
        assert!(probe_outcome(Err(Status::not_found("key not found: x"))).is_ok());
        assert!(probe_outcome(Ok(())).is_ok());

        let refused = |s: Status| probe_outcome(Err(s)).unwrap_err();
        assert!(refused(Status::unauthenticated(
            "internal service credential required"
        ))
        .contains("internal token"));
        assert!(refused(Status::unavailable("vault is sealed")).contains("sealed"));
        assert!(refused(Status::unavailable("tcp connect error")).contains("unreachable"));
        assert!(refused(Status::internal("internal service error")).contains("Internal"));
        assert!(refused(Status::invalid_argument("bad")).contains("InvalidArgument"));
    }
}

/// A stand-in crypto-service for tests: AES-256-GCM under one fixed key with
/// exactly the AAD it is given, answering as crypto-service does.
///
/// It deliberately does NOT bind the tenant (crypto-service does, through DEK
/// ownership): a copy moved to another tenant's row then fails only if
/// transit's own AAD names the tenant, which is what the tests pin.
#[cfg(test)]
pub(crate) mod fake {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
    use std::sync::Arc;

    use tonic::{Request, Response, Status};
    use wslvault_core::crypto::envelope::{decrypt_with_dek, encrypt_with_dek};

    use super::crypto_proto::crypto_service_server::{CryptoService, CryptoServiceServer};
    use super::crypto_proto::*;

    const KEY: [u8; 32] = [7; 32];
    const DEK: &str = "fake-dek";

    #[derive(Default)]
    pub struct Fake {
        /// Answer every call UNAVAILABLE "vault is sealed".
        pub sealed: AtomicBool,
        /// Answer every call UNAUTHENTICATED, as a token mismatch does.
        pub reject_token: AtomicBool,
        /// Return copies that do not unwrap.
        pub corrupt: AtomicBool,
        /// Encrypts allowed before the fake seals itself (`usize::MAX`: no limit).
        pub encrypt_budget: AtomicUsize,
        pub encrypts: AtomicUsize,
        pub decrypts: AtomicUsize,
        /// The AAD of every plaintext it was asked to wrap.
        pub wrapped_aads: std::sync::Mutex<Vec<Vec<u8>>>,
        /// Refuse to wrap under this AAD (FAILED_PRECONDITION), serving
        /// every other call: a refusal of one row, not an outage.
        pub refuse_aad: std::sync::Mutex<Option<Vec<u8>>>,
        /// Answer copies whose DEK id ends in a NUL byte, which PostgreSQL
        /// will not store as text: copies that unwrap but cannot be written.
        pub nul_dek: AtomicBool,
    }

    impl Fake {
        /// In crypto-service's order: the token (interceptor), then the seal.
        #[allow(clippy::result_large_err)]
        fn admit(&self) -> Result<(), Status> {
            if self.reject_token.load(SeqCst) {
                return Err(Status::unauthenticated(
                    "internal service credential required",
                ));
            }
            if self.sealed.load(SeqCst) {
                return Err(Status::unavailable("vault is sealed"));
            }
            Ok(())
        }
    }

    struct Served(Arc<Fake>);

    #[tonic::async_trait]
    impl CryptoService for Served {
        async fn encrypt(
            &self,
            req: Request<EncryptRequest>,
        ) -> Result<Response<EncryptResponse>, Status> {
            self.0.admit()?;
            if self.0.encrypt_budget.load(SeqCst) == 0 {
                self.0.sealed.store(true, SeqCst);
                return Err(Status::unavailable("vault is sealed"));
            }
            self.0.encrypt_budget.fetch_sub(1, SeqCst);
            self.0.encrypts.fetch_add(1, SeqCst);
            let req = req.into_inner();
            self.0.wrapped_aads.lock().unwrap().push(req.aad.clone());
            if self.0.refuse_aad.lock().unwrap().as_ref() == Some(&req.aad) {
                return Err(Status::failed_precondition("refused for this AAD"));
            }
            let mut ct = encrypt_with_dek(&KEY, &req.plaintext, &req.aad)
                .unwrap()
                .ciphertext_b64;
            if self.0.corrupt.load(SeqCst) {
                ct = encrypt_with_dek(&KEY, b"something else", &req.aad)
                    .unwrap()
                    .ciphertext_b64;
            }
            let mut dek_id = DEK.to_string();
            if self.0.nul_dek.load(SeqCst) {
                dek_id.push('\0');
            }
            Ok(Response::new(EncryptResponse {
                ciphertext_b64: ct,
                dek_id,
            }))
        }

        async fn decrypt(
            &self,
            req: Request<DecryptRequest>,
        ) -> Result<Response<DecryptResponse>, Status> {
            self.0.admit()?;
            self.0.decrypts.fetch_add(1, SeqCst);
            let req = req.into_inner();
            let (dek, ct) = req
                .ciphertext_b64
                .split_once(':')
                .ok_or_else(|| Status::invalid_argument("not <dek_id>:<ciphertext>"))?;
            if dek.trim_end_matches('\0') != DEK {
                return Err(Status::not_found(format!("key not found: {dek}")));
            }
            let plaintext = decrypt_with_dek(&KEY, ct, &req.aad)
                .map_err(|_| Status::internal("decryption operation failed"))?;
            Ok(Response::new(DecryptResponse {
                plaintext: plaintext.to_vec(),
            }))
        }

        async fn generate_dek(
            &self,
            _: Request<GenerateDekRequest>,
        ) -> Result<Response<GenerateDekResponse>, Status> {
            Err(Status::unimplemented("fake"))
        }

        async fn rotate_key(
            &self,
            _: Request<RotateKeyRequest>,
        ) -> Result<Response<RotateKeyResponse>, Status> {
            Err(Status::unimplemented("fake"))
        }

        async fn get_key_descriptor(
            &self,
            _: Request<GetKeyDescriptorRequest>,
        ) -> Result<Response<GetKeyDescriptorResponse>, Status> {
            Err(Status::unimplemented("fake"))
        }
    }

    /// Serve a fresh fake on a free port; returns its endpoint and handle.
    pub async fn serve() -> (String, Arc<Fake>) {
        let fake = Arc::new(Fake {
            encrypt_budget: AtomicUsize::new(usize::MAX),
            ..Fake::default()
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let incoming =
            tonic::transport::server::TcpIncoming::from_listener(listener, true, None).unwrap();
        tokio::spawn(
            tonic::transport::Server::builder()
                .add_service(CryptoServiceServer::new(Served(fake.clone())))
                .serve_with_incoming(incoming),
        );
        (format!("http://{addr}"), fake)
    }
}
