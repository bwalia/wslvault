//! Passkeys (WebAuthn) for API keys.
//!
//! A passkey is a key's second factor, in place of an authenticator code,
//! and also signs in on its own: the authenticator names the account, so
//! nothing is typed. Only public keys are stored (migration 059); the
//! private key never leaves the user's device or password manager, and the
//! browser binds every signature to this site, so a passkey cannot be
//! phished the way a code can.
//!
//! Off unless `VAULT_WEBAUTHN_RP_ID` is set and per-tenant signing keys are
//! configured; every route here then answers 404. A key that holds passkeys
//! is held to them whether they are on or not: switched off, such a key
//! signs in with its authenticator if it has one, and is otherwise refused
//! (503), never let in on the API key alone.
//!
//! A superuser key, or one carrying the platform-admin policy, never signs
//! in with a passkey alone: a synced passkey is only as safe as the account
//! it syncs through. Its passkeys are its second factor, after the API key.
//!
//! Routes (all under `/v1/auth`, which the ingress sends to identity):
//! - `GET /passkey`: whether passkeys are on (200) or not (404).
//! - `POST /passkey/challenge`, `POST /passkey`: sign in with a passkey alone.
//! - `POST /mfa/passkey`: a passkey as the second factor after an API key.
//! - `GET /passkeys`, `POST /passkeys/registration`, `POST /passkeys`,
//!   `PATCH`/`DELETE /passkeys/:id`: the caller's own passkeys, by an API
//!   key's session token this service signed with its own keys (EdDSA;
//!   HS256 is refused). Adding one also takes the API key itself, as
//!   enrolling an authenticator app does: a stolen session token alone must
//!   not be able to leave its thief a lasting way in.

use std::{
    collections::{hash_map::Entry, BTreeMap, HashMap},
    sync::Arc,
    time::Duration,
};

use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde::Deserialize;
use tokio::sync::Mutex;
use tracing::{error, info, warn};
use uuid::Uuid;
use webauthn_rs::prelude::{
    AuthenticationResult, CreationChallengeResponse, DiscoverableAuthentication, Passkey,
    PasskeyAuthentication, PasskeyRegistration, PublicKeyCredential, RegisterPublicKeyCredential,
    RequestChallengeResponse, Url, Webauthn, WebauthnBuilder, WebauthnError,
};
use webauthn_rs_proto::ResidentKeyRequirement;
use wslvault_core::types::tenant::TenantId;
use wslvault_storage::{api_key_store, tenant_scope::ScopedTx, webauthn_store};

use crate::api_keys::{finish_login, ApiKeyError, ApiKeyState};

pub const RP_ID_ENV: &str = "VAULT_WEBAUTHN_RP_ID";
pub const ORIGINS_ENV: &str = "VAULT_WEBAUTHN_ORIGINS";
pub const RP_NAME_ENV: &str = "VAULT_WEBAUTHN_RP_NAME";

/// How long a started ceremony waits for the browser. Matches the MFA
/// challenge it may belong to, and is the timeout the browser is given.
const CEREMONY_TTL_SECONDS: i64 = 120;

/// Ceremonies held at once, of each kind: sign-ins, and the rest. Starting a
/// sign-in needs no credential, so those are bounded on their own: a flood of
/// them cannot crowd out the second factor of a login that has passed its key
/// check, or a registration. Past the bound a start answers 503 until some
/// expire.
const MAX_CEREMONIES: usize = 10_000;

/// Second factors and registrations held at once for one key, so that one
/// leaked key or session cannot fill the store for everyone else.
const MAX_CEREMONIES_PER_KEY: usize = 10;

/// Removing a passkey needs a session this young. (Adding one needs the API
/// key itself, which is stronger.)
pub const REAUTH_WINDOW_SECONDS: i64 = 300;

const MAX_LABEL_CHARS: usize = 64;

/// A started ceremony, waiting for the browser's answer.
enum Ceremony {
    Register {
        key_id: Uuid,
        tenant_id: Uuid,
        user_handle: Uuid,
        state: PasskeyRegistration,
    },
    /// Keyed by the login's MFA challenge.
    SecondFactor {
        key_id: Uuid,
        state: PasskeyAuthentication,
    },
    SignIn(DiscoverableAuthentication),
}

impl Ceremony {
    /// The key it belongs to; `None` for a sign-in, which names none yet.
    fn key(&self) -> Option<Uuid> {
        match self {
            Self::Register { key_id, .. } | Self::SecondFactor { key_id, .. } => Some(*key_id),
            Self::SignIn(_) => None,
        }
    }
}

struct Held {
    ceremony: Ceremony,
    expires_at: i64,
    seq: u64,
}

/// The ceremonies in flight, with what bounds them. Each operation costs
/// O(log n): expired ceremonies are dropped in the order they expire.
#[derive(Default)]
struct Ceremonies {
    held: HashMap<String, Held>,
    /// `(expires_at, seq)` → id.
    expiry: BTreeMap<(i64, u64), String>,
    seq: u64,
    sign_ins: usize,
    others: usize,
    per_key: HashMap<Uuid, usize>,
}

impl Ceremonies {
    /// `false` if its kind, or its key, has too many in flight.
    fn hold(&mut self, id: String, ceremony: Ceremony, now: i64) -> bool {
        self.expire(now);
        let key = ceremony.key();
        let full = match key {
            None => self.sign_ins >= MAX_CEREMONIES,
            Some(k) => {
                self.others >= MAX_CEREMONIES
                    || self
                        .per_key
                        .get(&k)
                        .is_some_and(|n| *n >= MAX_CEREMONIES_PER_KEY)
            }
        };
        if full || self.held.contains_key(&id) {
            return false;
        }
        self.added(key);
        self.seq += 1;
        let expires_at = now + CEREMONY_TTL_SECONDS;
        self.expiry.insert((expires_at, self.seq), id.clone());
        self.held.insert(
            id,
            Held {
                ceremony,
                expires_at,
                seq: self.seq,
            },
        );
        true
    }

    /// Single use: taking removes it.
    fn take(&mut self, id: &str, now: i64) -> Option<Ceremony> {
        let held = self.held.remove(id)?;
        self.expiry.remove(&(held.expires_at, held.seq));
        self.removed(held.ceremony.key());
        (held.expires_at > now).then_some(held.ceremony)
    }

    fn expire(&mut self, now: i64) {
        while let Some(next) = self.expiry.first_entry() {
            if next.key().0 > now {
                break;
            }
            let id = next.remove();
            if let Some(held) = self.held.remove(&id) {
                self.removed(held.ceremony.key());
            }
        }
    }

    fn added(&mut self, key: Option<Uuid>) {
        match key {
            None => self.sign_ins += 1,
            Some(k) => {
                self.others += 1;
                *self.per_key.entry(k).or_default() += 1;
            }
        }
    }

    fn removed(&mut self, key: Option<Uuid>) {
        match key {
            None => self.sign_ins -= 1,
            Some(k) => {
                self.others -= 1;
                if let Entry::Occupied(mut n) = self.per_key.entry(k) {
                    *n.get_mut() -= 1;
                    if *n.get() == 0 {
                        n.remove();
                    }
                }
            }
        }
    }
}

/// The relying party, and the ceremonies in flight.
///
/// ponytail: in-process, like the MFA challenge store: a ceremony must come
/// back to the replica that started it. identity runs one replica per
/// region; move both stores to Postgres before it runs more.
#[derive(Clone)]
pub struct Passkeys {
    webauthn: Arc<Webauthn>,
    ceremonies: Arc<Mutex<Ceremonies>>,
}

impl Passkeys {
    /// `Ok(None)` when `VAULT_WEBAUTHN_RP_ID` is unset or empty.
    pub fn from_env() -> Result<Option<Self>, String> {
        let Some(rp_id) = std::env::var(RP_ID_ENV)
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
        else {
            return Ok(None);
        };
        let origins = std::env::var(ORIGINS_ENV)
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| format!("https://{rp_id}"));
        let rp_name = std::env::var(RP_NAME_ENV)
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| "WSLVault".to_string());
        Self::new(&rp_id, &origins, &rp_name).map(Some)
    }

    /// `origins`: a comma-separated list of the pages' origins.
    pub fn new(rp_id: &str, origins: &str, rp_name: &str) -> Result<Self, String> {
        let mut urls = Vec::new();
        for origin in origins.split(',').map(str::trim).filter(|o| !o.is_empty()) {
            urls.push(
                Url::parse(origin)
                    .map_err(|e| format!("{ORIGINS_ENV}: {origin:?} is not a URL: {e}"))?,
            );
        }
        let Some((first, rest)) = urls.split_first() else {
            return Err(format!("{ORIGINS_ENV} names no origin"));
        };
        let mut builder = WebauthnBuilder::new(rp_id, first)
            .map_err(|e| format!("{RP_ID_ENV}={rp_id:?} does not suit {first}: {e}"))?
            .rp_name(rp_name)
            .timeout(Duration::from_secs(CEREMONY_TTL_SECONDS as u64));
        for url in rest {
            builder = builder.append_allowed_origin(url);
        }
        let webauthn = builder
            .build()
            .map_err(|e| format!("invalid passkey configuration: {e}"))?;
        Ok(Self {
            webauthn: Arc::new(webauthn),
            ceremonies: Arc::default(),
        })
    }

    /// `false` if too many ceremonies of its kind, or of its key, are in
    /// flight.
    async fn hold(&self, id: String, ceremony: Ceremony) -> bool {
        let now = chrono::Utc::now().timestamp();
        self.ceremonies.lock().await.hold(id, ceremony, now)
    }

    /// Single use: taking removes it.
    async fn take(&self, id: &str) -> Option<Ceremony> {
        let now = chrono::Utc::now().timestamp();
        self.ceremonies.lock().await.take(id, now)
    }

    /// Drop the passkey half of a login answered with a code: the login's
    /// challenge is spent either way, and its place counts against the key.
    pub(crate) async fn forget(&self, challenge: &str) {
        self.take(challenge).await;
    }

    /// Start the passkey half of key `key_id`'s MFA login over its
    /// `passkeys`, under the login's `challenge`. The options for the
    /// browser, or `None` if it could not start; the login can still take a
    /// code.
    pub(crate) async fn start_second_factor(
        &self,
        challenge: &str,
        key_id: Uuid,
        passkeys: &[Passkey],
    ) -> Option<RequestChallengeResponse> {
        let (options, state) = match self.webauthn.start_passkey_authentication(passkeys) {
            Ok(started) => started,
            Err(e) => {
                error!(error = %e, "could not start a passkey login");
                return None;
            }
        };
        if !self
            .hold(
                challenge.to_string(),
                Ceremony::SecondFactor { key_id, state },
            )
            .await
        {
            warn!(%key_id, "too many passkey ceremonies in flight; offering no passkey");
            return None;
        }
        Some(options)
    }
}

/// The key's live passkeys, parsed. One that does not parse (written by a
/// newer release, say) is skipped and logged, not fatal: the key's other
/// factors still work.
pub(crate) fn parse_passkeys(stored: &[webauthn_store::StoredPasskey]) -> Vec<Passkey> {
    stored
        .iter()
        .filter_map(|p| match serde_json::from_value(p.passkey.clone()) {
            Ok(pk) => Some(pk),
            Err(e) => {
                error!(key_id = %p.api_key_id, cred_id = %hex::encode(&p.cred_id), error = %e,
                    "a stored passkey does not parse; skipping it");
                None
            }
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Responses
// ---------------------------------------------------------------------------

fn reply(status: StatusCode, code: &str, message: &str) -> Response {
    (
        status,
        Json(serde_json::json!({ "code": code, "message": message })),
    )
        .into_response()
}

fn disabled() -> Response {
    reply(
        StatusCode::NOT_FOUND,
        "passkeys_disabled",
        "passkeys are not enabled on this vault",
    )
}

fn unavailable(what: &str, e: impl std::fmt::Display) -> Response {
    error!(error = %e, "{what}");
    reply(
        StatusCode::SERVICE_UNAVAILABLE,
        "unavailable",
        "passkeys are temporarily unavailable",
    )
}

fn not_accepted() -> Response {
    reply(
        StatusCode::UNAUTHORIZED,
        "passkey_not_accepted",
        "that passkey was not accepted; try again",
    )
}

fn challenge_expired(message: &str) -> Response {
    reply(StatusCode::FORBIDDEN, "challenge_expired", message)
}

fn busy() -> Response {
    reply(
        StatusCode::SERVICE_UNAVAILABLE,
        "busy",
        "too many passkey requests in flight; try again shortly",
    )
}

/// What a passkey looks like to its owner. Never the public key itself:
/// nothing needs it.
fn view(p: &webauthn_store::StoredPasskey) -> serde_json::Value {
    serde_json::json!({
        "id": hex::encode(&p.cred_id),
        "label": p.label,
        "synced": p.backup_eligible,
        "created_at": p.created_at,
        "last_used_at": p.last_used_at,
    })
}

// ---------------------------------------------------------------------------
// The caller
// ---------------------------------------------------------------------------

/// Who is managing passkeys: an API key's session.
struct Caller {
    key: Uuid,
    tenant: Uuid,
    /// When the session signed in (`iat`).
    issued_at: i64,
}

impl Caller {
    /// Whether the session signed in within the last `window` seconds.
    fn signed_in_within(&self, window: i64, now: i64) -> bool {
        self.issued_at <= now + 60 && now - self.issued_at <= window
    }
}

fn unauthenticated(message: &str) -> Response {
    reply(StatusCode::UNAUTHORIZED, "unauthenticated", message)
}

/// The caller, from a session token this service signed with its own
/// per-tenant keys (EdDSA), and that is not revoked. HS256 is refused here:
/// every service holds its secret, so any of them could forge a session for
/// any key, add a passkey to it, and then sign in with that passkey alone.
/// Only an API key's session has passkeys: the token says so (`wslv_login`),
/// and its subject is the key's id. The mark matters: another login's
/// subject can be chosen by its user (an LDAP username shaped like a key's
/// id).
async fn caller(state: &ApiKeyState, headers: &HeaderMap) -> Result<Caller, Response> {
    let Some(keys) = state.signing_keys.as_ref() else {
        // `main` turns passkeys off without them; this is not reached.
        return Err(unavailable(
            "passkeys need per-tenant signing keys",
            "none configured",
        ));
    };
    let Some(token) = wslvault_core::auth::extract_token(headers) else {
        return Err(unauthenticated("sign in first"));
    };
    let claims = keys.verify(&token).await.map_err(|e| {
        warn!(error = %e, "passkey management refused a session token");
        unauthenticated("the session is not valid; sign in again")
    })?;
    match wslvault_core::auth::is_token_revoked(&token, &claims.tenant_id, &claims.sub).await {
        Ok(false) => {}
        Ok(true) => return Err(unauthenticated("the session has ended; sign in again")),
        Err(e) => return Err(unavailable("revocation lookup failed", e.0)),
    }
    if claims.login.as_deref() != Some(crate::token::API_KEY_LOGIN) {
        return Err(not_an_api_key());
    }
    match (
        Uuid::parse_str(&claims.sub),
        Uuid::parse_str(claims.tenant_id.trim()),
    ) {
        (Ok(key), Ok(tenant)) => Ok(Caller {
            key,
            tenant,
            issued_at: claims.iat,
        }),
        _ => Err(not_an_api_key()),
    }
}

fn not_an_api_key() -> Response {
    reply(
        StatusCode::FORBIDDEN,
        "not_an_api_key",
        "only a session signed in with an API key has passkeys: sign in with your key",
    )
}

/// 403, not 401: the console signs out on any 401, and this session is
/// still good for everything else.
fn reauth_required() -> Response {
    reply(
        StatusCode::FORBIDDEN,
        "reauth_required",
        "sign in again to change your passkeys",
    )
}

fn parse_label(label: &str) -> Result<String, Response> {
    let label = label.trim();
    if label.is_empty()
        || label.chars().count() > MAX_LABEL_CHARS
        || label.chars().any(char::is_control)
    {
        return Err(reply(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_label",
            "give the passkey a name of 1 to 64 characters",
        ));
    }
    Ok(label.to_string())
}

fn too_many_passkeys() -> Response {
    reply(
        StatusCode::CONFLICT,
        "too_many_passkeys",
        &webauthn_store::too_many(),
    )
}

fn passkey_not_found() -> Response {
    reply(
        StatusCode::NOT_FOUND,
        "passkey_not_found",
        "no such passkey on this key",
    )
}

fn parse_cred_id(id: &str) -> Result<Vec<u8>, Response> {
    hex::decode(id)
        .ok()
        .filter(|c| !c.is_empty())
        .ok_or_else(passkey_not_found)
}

async fn tenant_scope(state: &ApiKeyState, tenant: Uuid) -> Result<ScopedTx<'_>, Response> {
    let Some(pool) = state.mfa_pool.as_ref() else {
        return Err(unavailable("passkeys need a database", "no pool"));
    };
    pool.begin_tenant(&TenantId(tenant))
        .await
        .map_err(|e| unavailable("could not open the tenant scope", e))
}

// ---------------------------------------------------------------------------
// Managing one's own passkeys
// ---------------------------------------------------------------------------

/// `GET /v1/auth/passkey` — whether passkeys are on here, so the sign-in
/// page offers them only then.
pub async fn handle_available(State(state): State<ApiKeyState>) -> Response {
    if state.passkeys.is_none() {
        return disabled();
    }
    (StatusCode::OK, Json(serde_json::json!({ "enabled": true }))).into_response()
}

/// `GET /v1/auth/passkeys` — the caller's live passkeys.
pub async fn handle_list(State(state): State<ApiKeyState>, headers: HeaderMap) -> Response {
    if state.passkeys.is_none() {
        return disabled();
    }
    let c = match caller(&state, &headers).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let mut scope = match tenant_scope(&state, c.tenant).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    match webauthn_store::list(scope.conn(), c.tenant, c.key).await {
        Ok(list) => (
            StatusCode::OK,
            Json(serde_json::json!({ "passkeys": list.iter().map(view).collect::<Vec<_>>() })),
        )
            .into_response(),
        Err(e) => unavailable("could not list passkeys", e),
    }
}

#[derive(Deserialize)]
pub struct RegisterStart {
    pub api_key: String,
}

fn api_key_required() -> Response {
    reply(
        StatusCode::FORBIDDEN,
        "api_key_required",
        "paste the API key this session signed in with",
    )
}

/// `POST /v1/auth/passkeys/registration` `{api_key}` — start adding a
/// passkey to the caller's key. Takes the key itself, as enrolling an
/// authenticator app does: a passkey signs in without the key, so a session
/// token alone, which every service sees, must not be able to add one.
pub async fn handle_register_start(
    State(state): State<ApiKeyState>,
    headers: HeaderMap,
    Json(req): Json<RegisterStart>,
) -> Response {
    let Some(passkeys) = state.passkeys.as_ref() else {
        return disabled();
    };
    let c = match caller(&state, &headers).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    // Never the key check's own answer: a 401 would sign the console out.
    match state.manager.validate_key(req.api_key.trim()).await {
        Ok(v) if v.key_id == c.key && v.tenant_id.trim() == c.tenant.to_string() => {}
        Ok(_) => return api_key_required(),
        Err(ApiKeyError::Storage(e)) => return unavailable("API key check failed", e),
        Err(_) => return api_key_required(),
    }
    let mut scope = match tenant_scope(&state, c.tenant).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    match api_key_store::find_by_id(scope.conn(), c.key, c.tenant).await {
        Ok(Some(k)) if k.revoked_at.is_none() => {}
        Ok(Some(_)) => return ApiKeyError::KeyRevoked.into_response(),
        // A service account's subject is a UUID too, but no key's id.
        Ok(None) => return not_an_api_key(),
        Err(e) => return unavailable("API key lookup failed", e),
    }
    let names = webauthn_store::account_names(scope.conn(), c.tenant, c.key).await;
    let existing = webauthn_store::list(scope.conn(), c.tenant, c.key).await;
    let handle = webauthn_store::user_handle(scope.conn(), c.tenant, c.key).await;
    drop(scope);
    let (names, existing, handle) = match (names, existing, handle) {
        (Ok(Some(n)), Ok(e), Ok(h)) => (n, e, h),
        (Ok(None), ..) => return ApiKeyError::KeyRevoked.into_response(),
        (Err(e), ..) | (_, Err(e), _) | (.., Err(e)) => {
            return unavailable("could not read the key's passkeys", e)
        }
    };
    // Refused here too, before anyone touches an authenticator; `add` counts
    // again under the key's row lock.
    if existing.len() as i64 >= webauthn_store::MAX_PASSKEYS_PER_KEY {
        return too_many_passkeys();
    }
    // Every passkey of a key shares one user handle: to a device the key is
    // one account. A rotation's new key starts with none, and a new handle.
    let user_handle = handle.unwrap_or_else(Uuid::new_v4);
    let (key_name, slug, display) = names;
    let exclude = existing.iter().map(|p| p.cred_id.clone()).collect();
    let (mut options, reg) = match passkeys.webauthn.start_passkey_registration(
        user_handle,
        &format!("{key_name}@{slug}"),
        &format!("{key_name} ({display})"),
        Some(exclude),
    ) {
        Ok(started) => started,
        Err(e) => return unavailable("could not start a passkey registration", e),
    };
    require_discoverable(&mut options);

    let id = Uuid::new_v4().to_string();
    let ceremony = Ceremony::Register {
        key_id: c.key,
        tenant_id: c.tenant,
        user_handle,
        state: reg,
    };
    if !passkeys.hold(id.clone(), ceremony).await {
        return busy();
    }
    (
        StatusCode::OK,
        Json(serde_json::json!({ "challenge": id, "options": options })),
    )
        .into_response()
}

/// Ask the authenticator for a discoverable credential (one it stores with
/// the account), so the passkey can also sign in with nothing typed. Every
/// platform passkey is one; a security key without room for it refuses.
fn require_discoverable(options: &mut CreationChallengeResponse) {
    let selection = options
        .public_key
        .authenticator_selection
        .get_or_insert_with(Default::default);
    selection.resident_key = Some(ResidentKeyRequirement::Required);
    selection.require_resident_key = true;
}

#[derive(Deserialize)]
pub struct RegisterFinish {
    pub challenge: String,
    pub label: String,
    pub credential: RegisterPublicKeyCredential,
}

/// `POST /v1/auth/passkeys` — finish adding a passkey. From then on the key
/// needs a second factor at login, as after confirming an authenticator.
pub async fn handle_register_finish(
    State(state): State<ApiKeyState>,
    headers: HeaderMap,
    Json(req): Json<RegisterFinish>,
) -> Response {
    let Some(passkeys) = state.passkeys.as_ref() else {
        return disabled();
    };
    let c = match caller(&state, &headers).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let label = match parse_label(&req.label) {
        Ok(l) => l,
        Err(r) => return r,
    };
    let Some(Ceremony::Register {
        key_id: started_by,
        tenant_id,
        user_handle,
        state: reg,
    }) = passkeys.take(&req.challenge).await
    else {
        return challenge_expired("the registration expired; start again");
    };
    if (started_by, tenant_id) != (c.key, c.tenant) {
        return challenge_expired("the registration expired; start again");
    }
    let passkey = match passkeys
        .webauthn
        .finish_passkey_registration(&req.credential, &reg)
    {
        Ok(p) => p,
        Err(e) => {
            warn!(key_id = %c.key, error = %e, "passkey registration refused");
            return reply(
                StatusCode::BAD_REQUEST,
                "registration_failed",
                &format!("the passkey could not be registered: {e}"),
            );
        }
    };
    let document = match serde_json::to_value(&passkey) {
        Ok(d) => d,
        Err(e) => return unavailable("could not serialise a passkey", e),
    };
    let row = webauthn_store::StoredPasskey {
        api_key_id: c.key,
        tenant_id: c.tenant,
        cred_id: passkey.cred_id().to_vec(),
        user_handle,
        // Synced passkeys (iCloud Keychain, Google Password Manager) are
        // "backup eligible"; a security key is not.
        backup_eligible: document["cred"]["backup_eligible"]
            .as_bool()
            .unwrap_or(false),
        passkey: document,
        label,
        created_at: chrono::Utc::now(),
        last_used_at: None,
    };

    let mut scope = match tenant_scope(&state, c.tenant).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Err(e) = webauthn_store::add(scope.conn(), &row).await {
        return match e {
            wslvault_core::VaultError::ValidationError { field, reason } if field == "api_key" => {
                warn!(key_id = %c.key, "passkey refused: {reason}");
                ApiKeyError::KeyRevoked.into_response()
            }
            wslvault_core::VaultError::QuotaExceeded { .. } => too_many_passkeys(),
            wslvault_core::VaultError::ValidationError { reason, .. } => {
                reply(StatusCode::CONFLICT, "already_registered", &reason)
            }
            other => unavailable("could not store a passkey", other),
        };
    }
    if let Err(e) = scope.commit().await {
        return unavailable("could not store a passkey", e);
    }
    info!(key_id = %c.key, tenant_id = %c.tenant, cred_id = %hex::encode(&row.cred_id),
        synced = row.backup_eligible, "passkey added; the key now needs a second factor");
    (
        StatusCode::CREATED,
        Json(serde_json::json!({ "passkey": view(&row) })),
    )
        .into_response()
}

#[derive(Deserialize)]
pub struct Rename {
    pub label: String,
}

/// `PATCH /v1/auth/passkeys/:id` — rename one of the caller's passkeys.
pub async fn handle_rename(
    State(state): State<ApiKeyState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<Rename>,
) -> Response {
    if state.passkeys.is_none() {
        return disabled();
    }
    let c = match caller(&state, &headers).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let (label, cred_id) = match (parse_label(&req.label), parse_cred_id(&id)) {
        (Ok(l), Ok(c)) => (l, c),
        (Err(r), _) | (_, Err(r)) => return r,
    };
    let mut scope = match tenant_scope(&state, c.tenant).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    match webauthn_store::rename(scope.conn(), c.tenant, c.key, &cred_id, &label).await {
        Ok(true) => match scope.commit().await {
            Ok(()) => StatusCode::NO_CONTENT.into_response(),
            Err(e) => unavailable("could not rename a passkey", e),
        },
        Ok(false) => passkey_not_found(),
        Err(e) => unavailable("could not rename a passkey", e),
    }
}

/// `DELETE /v1/auth/passkeys/:id` — revoke one of the caller's passkeys, in
/// every region. Needs a recent sign-in, and is refused for the key's last
/// second factor: the key would then be locked out.
pub async fn handle_remove(
    State(state): State<ApiKeyState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if state.passkeys.is_none() {
        return disabled();
    }
    let c = match caller(&state, &headers).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    if !c.signed_in_within(REAUTH_WINDOW_SECONDS, chrono::Utc::now().timestamp()) {
        return reauth_required();
    }
    let cred_id = match parse_cred_id(&id) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let mut scope = match tenant_scope(&state, c.tenant).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    // The key's row first, as adding a passkey and a TOTP confirm take it:
    // two removals of a key's last two passkeys cannot both see the other.
    let mfa_required = match webauthn_store::lock_key(scope.conn(), c.key, c.tenant).await {
        Ok(Some(m)) => m,
        Ok(None) => return ApiKeyError::KeyRevoked.into_response(),
        Err(e) => return unavailable("API key lookup failed", e),
    };
    let live = match webauthn_store::list(scope.conn(), c.tenant, c.key).await {
        Ok(l) => l,
        Err(e) => return unavailable("could not read the key's passkeys", e),
    };
    if !live.iter().any(|p| p.cred_id == cred_id) {
        return passkey_not_found();
    }
    let totp = match wslvault_storage::mfa_store::find(scope.conn(), c.key).await {
        Ok(e) => e.is_some_and(|e| e.is_active()),
        Err(e) => return unavailable("could not read the key's authenticator", e),
    };
    if mfa_required && !totp && live.len() == 1 {
        return reply(
            StatusCode::CONFLICT,
            "last_factor",
            "this is the key's only second factor: add another passkey or an authenticator \
             app first",
        );
    }
    match webauthn_store::revoke(scope.conn(), c.tenant, c.key, &cred_id).await {
        Ok(true) => {}
        Ok(false) => return passkey_not_found(),
        Err(e) => return unavailable("could not remove a passkey", e),
    }
    if let Err(e) = scope.commit().await {
        return unavailable("could not remove a passkey", e);
    }
    info!(key_id = %c.key, cred_id = %id, "passkey removed");
    StatusCode::NO_CONTENT.into_response()
}

// ---------------------------------------------------------------------------
// Signing in
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct Assertion {
    pub challenge: String,
    pub credential: PublicKeyCredential,
}

/// What a verified signature does to the stored passkey.
enum Use {
    /// Its new document (counter, backup state), if anything changed.
    Fresh(Option<serde_json::Value>),
    /// Its counter did not move forward since it was stored: a copy of the
    /// key is probably in use beside the original.
    Copied,
}

/// Check `result` against the passkey as stored now (locked by the caller),
/// as the library checks it against the passkey it was given: a signature
/// counter, once in use, must move forward. Synced passkeys keep it at 0.
fn counted(
    stored: &webauthn_store::StoredPasskey,
    result: &AuthenticationResult,
) -> Result<Use, String> {
    let mut passkey: Passkey =
        serde_json::from_value(stored.passkey.clone()).map_err(|e| e.to_string())?;
    // The library keeps the counter to itself; it is stored at `cred.counter`.
    let before = stored.passkey["cred"]["counter"]
        .as_u64()
        .ok_or("the stored passkey has no counter")?;
    let now = u64::from(result.counter());
    if (now > 0 || before > 0) && now <= before {
        return Ok(Use::Copied);
    }
    match passkey.update_credential(result) {
        Some(true) => serde_json::to_value(&passkey)
            .map(|v| Use::Fresh(Some(v)))
            .map_err(|e| e.to_string()),
        Some(false) => Ok(Use::Fresh(None)),
        None => Err("the stored passkey is not the one that signed".into()),
    }
}

/// A passkey whose counter went backwards has probably been copied: revoke
/// it everywhere, in `scope` (which may hold its row), and refuse.
async fn compromised(mut scope: ScopedTx<'_>, tenant: Uuid, key: Uuid, cred_id: &[u8]) -> Response {
    error!(key_id = %key, cred_id = %hex::encode(cred_id),
        "passkey counter went backwards: it may have been copied; revoking it");
    let revoked = match webauthn_store::revoke(scope.conn(), tenant, key, cred_id).await {
        Ok(_) => scope.commit().await,
        Err(e) => Err(e),
    };
    if let Err(e) = revoked {
        return unavailable("could not revoke a passkey that may be copied", e);
    }
    reply(
        StatusCode::FORBIDDEN,
        "passkey_revoked",
        "this passkey looks copied and has been turned off; sign in another way",
    )
}

/// Store the use of the passkey `result` proved, locked as `stored`, and
/// commit. `Err` is the response to give instead of a token.
async fn record(
    mut scope: ScopedTx<'_>,
    stored: &webauthn_store::StoredPasskey,
    result: &AuthenticationResult,
) -> Result<(), Response> {
    let (tenant, key) = (stored.tenant_id, stored.api_key_id);
    let document = match counted(stored, result) {
        Ok(Use::Fresh(d)) => d,
        Ok(Use::Copied) => return Err(compromised(scope, tenant, key, &stored.cred_id).await),
        Err(e) => return Err(unavailable("could not update a passkey", e)),
    };
    match webauthn_store::record_use(
        scope.conn(),
        tenant,
        key,
        &stored.cred_id,
        document.as_ref(),
    )
    .await
    {
        Ok(true) => {}
        // It is locked, so this is not reached; refused if it were.
        Ok(false) => return Err(not_accepted()),
        Err(e) => return Err(unavailable("could not record a passkey's use", e)),
    }
    scope
        .commit()
        .await
        .map_err(|e| unavailable("could not record a passkey's use", e))
}

/// `POST /v1/auth/mfa/passkey` — finish an API-key login with a passkey
/// instead of a code. The login's challenge offered it (`methods`).
pub async fn handle_mfa_passkey(
    State(state): State<ApiKeyState>,
    Json(req): Json<Assertion>,
) -> Response {
    let Some(passkeys) = state.passkeys.as_ref() else {
        return disabled();
    };
    // Both halves are single use, so neither can be replayed.
    let pending = state.challenges.take(&req.challenge).await;
    let ceremony = passkeys.take(&req.challenge).await;
    let (
        Some(pending),
        Some(Ceremony::SecondFactor {
            key_id,
            state: ceremony,
        }),
    ) = (pending, ceremony)
    else {
        return challenge_expired("challenge is unknown or expired");
    };
    if key_id != pending.api_key_id {
        return challenge_expired("challenge is unknown or expired");
    }
    let Ok(tenant) = Uuid::parse_str(pending.tenant_id.trim()) else {
        return unavailable("a challenge names no tenant", &pending.tenant_id);
    };
    let mut scope = match tenant_scope(&state, tenant).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    // The key as it is now, as the code path reads it.
    let key = match api_key_store::find_by_id(scope.conn(), key_id, tenant).await {
        Ok(Some(k)) if k.revoked_at.is_none() => k,
        Ok(_) => return ApiKeyError::KeyRevoked.into_response(),
        Err(e) => return unavailable("API key lookup failed", e),
    };
    if key.expires_at.is_some_and(|t| chrono::Utc::now() > t) {
        return ApiKeyError::KeyExpired.into_response();
    }
    // Checked against the passkeys as they were when the login began.
    let result = match passkeys
        .webauthn
        .finish_passkey_authentication(&req.credential, &ceremony)
    {
        Ok(r) => r,
        Err(WebauthnError::CredentialPossibleCompromise) => {
            let cred_id = req.credential.raw_id.as_ref();
            return compromised(scope, tenant, key.id, cred_id).await;
        }
        Err(e) => {
            warn!(key_id = %key.id, error = %e, "passkey second factor refused");
            return not_accepted();
        }
    };
    // Then against the passkey as it is now, locked: removed since, it no
    // longer counts; used since (by another login), its counter must still
    // have moved forward.
    let stored =
        match webauthn_store::lock_passkey(scope.conn(), tenant, key.id, result.cred_id()).await {
            Ok(Some(s)) => s,
            Ok(None) => {
                warn!(key_id = %key.id, "passkey second factor refused: the passkey was removed");
                return not_accepted();
            }
            Err(e) => return unavailable("could not read the passkey", e),
        };
    if let Err(r) = record(scope, &stored, &result).await {
        return r;
    }
    finish_login(
        &state,
        key.id,
        &pending.tenant_id,
        key.policies,
        key.is_superuser,
        "passkey",
    )
    .await
}

/// A superuser key, or one carrying the platform-admin policy. Such a key
/// never signs in with a passkey alone.
fn privileged(key: &api_key_store::ApiKeyRow) -> bool {
    key.is_superuser
        || key
            .policies
            .contains(&wslvault_core::auth::admin_policy_name())
}

/// `POST /v1/auth/passkey/challenge` — start signing in with a passkey alone.
pub async fn handle_sign_in_start(State(state): State<ApiKeyState>) -> Response {
    let Some(passkeys) = state.passkeys.as_ref() else {
        return disabled();
    };
    let (mut options, ceremony) = match passkeys.webauthn.start_discoverable_authentication() {
        Ok(started) => started,
        Err(e) => return unavailable("could not start a passkey sign-in", e),
    };
    // A "Sign in with a passkey" button, not autofill into a username field:
    // there is none.
    options.mediation = None;
    let id = Uuid::new_v4().to_string();
    if !passkeys.hold(id.clone(), Ceremony::SignIn(ceremony)).await {
        return busy();
    }
    (
        StatusCode::OK,
        Json(serde_json::json!({ "challenge": id, "options": options })),
    )
        .into_response()
}

/// `POST /v1/auth/passkey` — finish signing in with a passkey alone. The
/// passkey names its key; the token is the key's, as an API-key login's.
pub async fn handle_sign_in(
    State(state): State<ApiKeyState>,
    Json(req): Json<Assertion>,
) -> Response {
    let Some(passkeys) = state.passkeys.as_ref() else {
        return disabled();
    };
    let Some(Ceremony::SignIn(ceremony)) = passkeys.take(&req.challenge).await else {
        return challenge_expired("the sign-in expired; start again");
    };
    let Ok((user_handle, cred_id)) = passkeys
        .webauthn
        .identify_discoverable_authentication(&req.credential)
    else {
        return not_accepted();
    };
    let Some(pool) = state.mfa_pool.as_ref() else {
        return unavailable("passkeys need a database", "no pool");
    };
    // Declared bypass: the credential is what names the tenant.
    let found = async {
        let mut scope = pool
            .begin_cross_tenant("passkey sign-in: the credential names the tenant")
            .await?;
        let found = webauthn_store::find_for_sign_in(scope.conn(), cred_id, user_handle).await?;
        scope.commit().await?;
        Ok::<_, wslvault_core::VaultError>(found)
    }
    .await;
    let found = match found {
        Ok(f) => f,
        Err(e) => return unavailable("could not look up a passkey", e),
    };
    let (key_id, tenant) = match found.as_slice() {
        [one] => (one.api_key_id, one.tenant_id),
        [] => {
            warn!(cred_id = %hex::encode(cred_id), "passkey sign-in: no live key holds this passkey");
            return not_accepted();
        }
        _ => {
            // Registration refuses an id any key holds, so only two regions
            // registering the same id at once get here. Picking one could
            // pick the wrong one, so neither.
            error!(cred_id = %hex::encode(cred_id), keys = found.len(),
                "passkey sign-in: more than one live key holds this passkey; refusing");
            return not_accepted();
        }
    };

    let mut scope = match tenant_scope(&state, tenant).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    // Read again in the tenant's own scope, as every login reads its key.
    let key = match api_key_store::find_by_id(scope.conn(), key_id, tenant).await {
        Ok(Some(k)) if k.revoked_at.is_none() => k,
        Ok(_) => return ApiKeyError::KeyRevoked.into_response(),
        Err(e) => return unavailable("API key lookup failed", e),
    };
    if key.expires_at.is_some_and(|t| chrono::Utc::now() > t) {
        return ApiKeyError::KeyExpired.into_response();
    }
    // Verified against the passkey as it is now, locked until the use is
    // stored: two sign-ins with one passkey are checked one after the other.
    let stored = match webauthn_store::lock_passkey(scope.conn(), tenant, key.id, cred_id).await {
        Ok(Some(s)) if s.user_handle == user_handle => s,
        Ok(_) => return not_accepted(),
        Err(e) => return unavailable("could not read the passkey", e),
    };
    let Ok(passkey) = serde_json::from_value::<Passkey>(stored.passkey.clone()) else {
        return unavailable(
            "a stored passkey does not parse",
            hex::encode(&stored.cred_id),
        );
    };
    let result = match passkeys.webauthn.finish_discoverable_authentication_v2(
        &req.credential,
        ceremony,
        &passkey,
    ) {
        Ok(r) => r,
        Err(WebauthnError::CredentialPossibleCompromise) => {
            return compromised(scope, tenant, key.id, &stored.cred_id).await;
        }
        Err(e) => {
            warn!(key_id = %key.id, error = %e, "passkey sign-in refused");
            return not_accepted();
        }
    };
    // After the signature, so a stranger cannot learn which passkeys are a
    // privileged key's.
    if privileged(&key) {
        warn!(key_id = %key.id, "a privileged key tried to sign in with a passkey alone");
        return reply(
            StatusCode::FORBIDDEN,
            "passkey_needs_api_key",
            "this key is privileged: sign in with the API key, then confirm with your passkey",
        );
    }
    if let Err(r) = record(scope, &stored, &result).await {
        return r;
    }
    finish_login(
        &state,
        key.id,
        &tenant.to_string(),
        key.policies,
        key.is_superuser,
        "passkey",
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_recent_sign_in_counts() {
        let now = 1_900_000_000;
        let at = |issued_at: i64| Caller {
            key: Uuid::nil(),
            tenant: Uuid::nil(),
            issued_at,
        };
        assert!(at(now - 10).signed_in_within(300, now));
        assert!(at(now - 300).signed_in_within(300, now));
        assert!(!at(now - 301).signed_in_within(300, now));
        assert!(
            !at(now + 3600).signed_in_within(300, now),
            "a token from the future"
        );
    }

    #[test]
    fn labels_are_short_printable_names() {
        assert_eq!(parse_label("  MacBook  ").ok().as_deref(), Some("MacBook"));
        assert!(parse_label("").is_err());
        assert!(parse_label("   ").is_err());
        assert!(parse_label(&"x".repeat(65)).is_err());
        assert!(parse_label("a\nb").is_err());
        assert!(parse_label(&"é".repeat(64)).is_ok());
    }

    #[test]
    fn configuration_is_checked() {
        assert!(Passkeys::new("vault.example.com", "https://vault.example.com", "V").is_ok());
        assert!(Passkeys::new(
            "vault.example.com",
            "https://vault.example.com, https://a.vault.example.com",
            "V"
        )
        .is_ok());
        assert!(Passkeys::new("vault.example.com", "", "V").is_err());
        assert!(Passkeys::new("vault.example.com", "not a url", "V").is_err());
        assert!(
            Passkeys::new("vault.example.com", "https://evil.example.net", "V").is_err(),
            "the origin must be the RP ID or under it"
        );
    }

    /// One key cannot fill the store; places come back when a ceremony is
    /// taken or expires, and an expired one is not given out.
    #[test]
    fn ceremonies_are_bounded_per_key_and_expire() {
        let passkeys =
            Passkeys::new("vault.example.com", "https://vault.example.com", "V").unwrap();
        let register = |key_id: Uuid| {
            let (_, state) = passkeys
                .webauthn
                .start_passkey_registration(Uuid::new_v4(), "a", "a", None)
                .unwrap();
            Ceremony::Register {
                key_id,
                tenant_id: Uuid::nil(),
                user_handle: Uuid::nil(),
                state,
            }
        };
        let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
        let mut store = Ceremonies::default();
        for i in 0..MAX_CEREMONIES_PER_KEY {
            assert!(store.hold(format!("a{i}"), register(a), 0));
        }
        assert!(
            !store.hold("a-more".into(), register(a), 0),
            "one key is bounded"
        );
        assert!(store.hold("b".into(), register(b), 0), "another key is not");

        assert!(store.take("a0", 1).is_some());
        assert!(store.take("a0", 1).is_none(), "single use");
        assert!(
            store.hold("a-again".into(), register(a), 1),
            "its place is free"
        );
        assert!(
            !store.hold("a-again".into(), register(a), 1),
            "an id is held once"
        );

        assert!(
            store.take("a1", CEREMONY_TTL_SECONDS).is_none(),
            "expired: not given out"
        );
        let later = CEREMONY_TTL_SECONDS + 1;
        for i in 0..MAX_CEREMONIES_PER_KEY {
            assert!(store.hold(format!("late{i}"), register(a), later));
        }
        assert_eq!(store.held.len(), MAX_CEREMONIES_PER_KEY, "the rest expired");
        assert_eq!(store.expiry.len(), MAX_CEREMONIES_PER_KEY);
        assert_eq!(store.others, MAX_CEREMONIES_PER_KEY);
        assert_eq!(store.per_key.len(), 1);
        assert_eq!(store.sign_ins, 0);
    }
}

/// The whole flow through the router, with a software authenticator and
/// sessions signed as in production (EdDSA, keys wrapped by a fake
/// crypto-service). Needs Postgres with the migrations applied; skipped when
/// DATABASE_URL is unset.
#[cfg(test)]
mod flow_tests {
    use super::*;
    use crate::api_keys::{router, AdminAuth, ApiKeyCreateRequest, ApiKeyManager};
    use crate::signing_keys::SigningKeys;
    use crate::token::TokenManager;
    use axum::body::Body;
    use base64::Engine as _;
    use serde_json::{json, Value};
    use tower::ServiceExt;
    use webauthn_authenticator_rs::{softpasskey::SoftPasskey, WebauthnAuthenticator};
    use wslvault_storage::pool::DbPool;

    /// What every test here sets `VAULT_JWT_SECRET` to, so they do not race.
    const SECRET: &str = "test-secret-that-is-at-least-32-bytes!!";
    const ORIGIN: &str = "https://vault.example.com";

    fn b64(bytes: &[u8]) -> String {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
    }

    fn claims_of(token: &str) -> Value {
        let payload = token.split('.').nth(1).unwrap();
        serde_json::from_slice(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(payload)
                .unwrap(),
        )
        .unwrap()
    }

    /// The same claims under the shared HS256 secret, as any service holding
    /// it could sign them.
    fn hs256(token: &str) -> String {
        jsonwebtoken::encode(
            &jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256),
            &claims_of(token),
            &jsonwebtoken::EncodingKey::from_secret(SECRET.as_bytes()),
        )
        .unwrap()
    }

    struct Harness {
        pool: DbPool,
        state: ApiKeyState,
        tenant: Uuid,
        other_tenant: Uuid,
    }

    impl Harness {
        async fn new() -> Option<Self> {
            let url = std::env::var("DATABASE_URL").ok()?;
            std::env::set_var("VAULT_JWT_SECRET", SECRET);
            let config = wslvault_core::config::DatabaseConfig {
                url,
                ..Default::default()
            };
            let pool = DbPool::connect(&config).await.expect("connect");
            let mut tenants = Vec::new();
            let mut setup = pool.begin_cross_tenant("test setup").await.unwrap();
            for _ in 0..2 {
                let tenant = Uuid::now_v7();
                sqlx::query(
                    "INSERT INTO system.tenants (id, slug, display_name, tier, root_key_id)
                     VALUES ($1, $2, 'Passkey Test', 'shared', 'test')",
                )
                .bind(tenant)
                .bind(format!("pk-{tenant}"))
                .execute(setup.conn())
                .await
                .unwrap();
                tenants.push(tenant);
            }
            setup.commit().await.unwrap();
            let crypto = crate::crypto_client::fake().await;
            let keys = SigningKeys::new(pool.clone(), crypto.clone());
            let state = ApiKeyState {
                manager: ApiKeyManager::with_pool(pool.clone()),
                token_manager: TokenManager::new(SECRET.as_bytes()),
                signing_keys: Some(keys),
                mfa_pool: Some(pool.clone()),
                crypto: Some(crypto),
                challenges: crate::mfa::ChallengeStore::new(),
                passkeys: Some(Passkeys::new("vault.example.com", ORIGIN, "WSLVault").unwrap()),
            };
            Some(Self {
                pool,
                state,
                tenant: tenants[0],
                other_tenant: tenants[1],
            })
        }

        /// The same service with passkeys switched off.
        fn switched_off(&self) -> ApiKeyState {
            ApiKeyState {
                passkeys: None,
                ..self.state.clone()
            }
        }

        async fn key_in(&self, tenant: Uuid, name: &str, policies: &[String]) -> (Uuid, String) {
            self.key_as(tenant, name, policies, false).await
        }

        async fn key_as(
            &self,
            tenant: Uuid,
            name: &str,
            policies: &[String],
            superuser: bool,
        ) -> (Uuid, String) {
            let created = self
                .state
                .manager
                .create_key(
                    ApiKeyCreateRequest {
                        name: name.into(),
                        tenant_id: tenant.to_string(),
                        policies: Some(policies.to_vec()),
                        path_prefixes: None,
                        expires_in_seconds: None,
                        rate_limit_per_minute: None,
                        is_superuser: superuser,
                        mfa_required: superuser,
                    },
                    "op",
                )
                .await
                .unwrap();
            (created.id, created.key)
        }

        async fn key(&self, name: &str) -> (Uuid, String) {
            self.key_in(self.tenant, name, &["read".into()]).await
        }

        async fn call_as(
            &self,
            state: &ApiKeyState,
            method: &str,
            uri: &str,
            token: Option<&str>,
            body: Option<Value>,
        ) -> (StatusCode, Value) {
            let app = router(
                state.clone(),
                AdminAuth::new(TokenManager::new(SECRET.as_bytes()), None, "admin"),
            );
            let mut req = axum::http::Request::builder().method(method).uri(uri);
            if let Some(t) = token {
                req = req.header("authorization", format!("Bearer {t}"));
            }
            let req = match body {
                Some(b) => req
                    .header("content-type", "application/json")
                    .body(Body::from(b.to_string())),
                None => req.body(Body::empty()),
            }
            .unwrap();
            let resp = app.oneshot(req).await.unwrap();
            let status = resp.status();
            let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
                .await
                .unwrap();
            let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
            (status, json)
        }

        async fn call(
            &self,
            method: &str,
            uri: &str,
            token: Option<&str>,
            body: Option<Value>,
        ) -> (StatusCode, Value) {
            self.call_as(&self.state, method, uri, token, body).await
        }

        /// `POST /v1/auth/api-key`.
        async fn login(&self, api_key: &str) -> (StatusCode, Value) {
            self.call(
                "POST",
                "/v1/auth/api-key",
                None,
                Some(json!({ "api_key": api_key })),
            )
            .await
        }

        /// Sign in with the API key alone (it has no second factor yet).
        async fn session(&self, api_key: &str) -> String {
            let (status, body) = self.login(api_key).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            let token = body["token"].as_str().unwrap().to_string();
            let header = jsonwebtoken::decode_header(&token).unwrap();
            assert_eq!(header.alg, jsonwebtoken::Algorithm::EdDSA);
            token
        }

        /// The same session with its claims changed, signed by its
        /// tenant's key as identity signs it.
        async fn resigned(&self, token: &str, change: impl FnOnce(&mut Value)) -> String {
            let mut claims = claims_of(token);
            change(&mut claims);
            let tenant = Uuid::parse_str(claims["tenant_id"].as_str().unwrap()).unwrap();
            let keys = self.state.signing_keys.as_ref().unwrap();
            let signer = keys.signer_for(Some(&tenant)).await.unwrap();
            jsonwebtoken::encode(&SigningKeys::header(&signer.kid), &claims, &signer.encoding)
                .unwrap()
        }

        /// The same session, signed `secs` earlier.
        async fn aged(&self, token: &str, secs: i64) -> String {
            self.resigned(token, |c| {
                c["iat"] = (c["iat"].as_i64().unwrap() - secs).into()
            })
            .await
        }

        /// Enrol and confirm an authenticator app on the key, as the routes
        /// do it. Its secret.
        async fn totp(&self, api_key: &str) -> String {
            let (status, body) = self
                .call(
                    "POST",
                    "/v1/auth/mfa/totp/enroll",
                    None,
                    Some(json!({ "api_key": api_key })),
                )
                .await;
            assert_eq!(status, StatusCode::OK, "{body}");
            let secret = body["secret"].as_str().unwrap().to_string();
            let code = crate::mfa::code_at(&secret, chrono::Utc::now().timestamp());
            let (status, body) = self
                .call(
                    "POST",
                    "/v1/auth/mfa/totp/confirm",
                    None,
                    Some(json!({ "api_key": api_key, "code": code })),
                )
                .await;
            assert_eq!(status, StatusCode::OK, "{body}");
            secret
        }

        /// Sign in with the API key and a code from the step after the one
        /// confirming spent.
        async fn totp_session(&self, api_key: &str, secret: &str) -> String {
            let (status, body) = self.login(api_key).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            let code = crate::mfa::code_at(secret, chrono::Utc::now().timestamp() + 30);
            let (status, body) = self
                .call(
                    "POST",
                    "/v1/auth/mfa/totp",
                    None,
                    Some(json!({ "challenge": body["challenge"], "code": code })),
                )
                .await;
            assert_eq!(status, StatusCode::OK, "{body}");
            body["token"].as_str().unwrap().to_string()
        }

        /// Register a passkey on the session's key. Returns the credential's
        /// base64url id, as a browser names it, and the user handle.
        async fn register(
            &self,
            authenticator: &mut SoftPasskey,
            token: &str,
            api_key: &str,
            label: &str,
        ) -> (Value, Value) {
            let (status, body) = self
                .call(
                    "POST",
                    "/v1/auth/passkeys/registration",
                    Some(token),
                    Some(json!({ "api_key": api_key })),
                )
                .await;
            assert_eq!(status, StatusCode::OK, "{body}");
            let options: CreationChallengeResponse =
                serde_json::from_value(body["options"].clone()).unwrap();
            assert_eq!(
                options
                    .public_key
                    .authenticator_selection
                    .as_ref()
                    .unwrap()
                    .resident_key,
                Some(ResidentKeyRequirement::Required)
            );
            let user_handle = json!(b64(&options.public_key.user.id));
            let credential = creation(authenticator, &body["options"]);
            let id = credential["id"].clone();
            let (status, body) = self
                .call(
                    "POST",
                    "/v1/auth/passkeys",
                    Some(token),
                    Some(json!({
                        "challenge": body["challenge"],
                        "label": label,
                        "credential": credential,
                    })),
                )
                .await;
            assert_eq!(status, StatusCode::CREATED, "{body}");
            (id, user_handle)
        }

        /// Sign in with the passkey `id` alone.
        async fn sign_in(
            &self,
            authenticator: &mut SoftPasskey,
            id: &Value,
            user_handle: &Value,
        ) -> (StatusCode, Value) {
            let (status, body) = self
                .call("POST", "/v1/auth/passkey/challenge", None, None)
                .await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert!(body["options"].get("mediation").is_none());
            let mut options = body["options"].clone();
            // A platform passkey finds itself; the software one must be told.
            options["publicKey"]["allowCredentials"] = json!([{ "type": "public-key", "id": id }]);
            let mut credential = assertion(authenticator, &options);
            credential["response"]["userHandle"] = user_handle.clone();
            self.call(
                "POST",
                "/v1/auth/passkey",
                None,
                Some(json!({ "challenge": body["challenge"], "credential": credential })),
            )
            .await
        }

        async fn sql(&self, sql: &str, id: Uuid) {
            let mut c = self.pool.begin_cross_tenant("test").await.unwrap();
            sqlx::query(sql).bind(id).execute(c.conn()).await.unwrap();
            c.commit().await.unwrap();
        }

        async fn cleanup(self) {
            let mut c = self.pool.begin_cross_tenant("test cleanup").await.unwrap();
            for tenant in [self.tenant, self.other_tenant] {
                for sql in [
                    "DELETE FROM shared.api_keys WHERE tenant_id = $1",
                    "DELETE FROM system.tenant_signing_keys WHERE tenant_id = $1",
                    "DELETE FROM system.tenants WHERE id = $1",
                ] {
                    sqlx::query(sql)
                        .bind(tenant)
                        .execute(c.conn())
                        .await
                        .unwrap();
                }
            }
            c.commit().await.unwrap();
        }
    }

    /// What a software authenticator makes of the server's creation options.
    fn creation(authenticator: &mut SoftPasskey, options: &Value) -> Value {
        let mut options: CreationChallengeResponse =
            serde_json::from_value(options.clone()).unwrap();
        let selection = options.public_key.authenticator_selection.as_mut().unwrap();
        // The software authenticator cannot store a credential; a platform
        // passkey always does.
        selection.require_resident_key = false;
        selection.resident_key = None;
        let credential = authenticator
            .do_registration(Url::parse(ORIGIN).unwrap(), options)
            .unwrap();
        serde_json::to_value(credential).unwrap()
    }

    fn assertion(authenticator: &mut SoftPasskey, options: &Value) -> Value {
        let options: RequestChallengeResponse = serde_json::from_value(options.clone()).unwrap();
        let credential = authenticator
            .do_authentication(Url::parse(ORIGIN).unwrap(), options)
            .unwrap();
        serde_json::to_value(credential).unwrap()
    }

    #[tokio::test]
    async fn a_passkey_is_registered_and_then_required() {
        let Some(h) = Harness::new().await else {
            return;
        };
        let (status, body) = h.call("GET", "/v1/auth/passkey", None, None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["enabled"], true);

        let (key_id, api_key) = h.key("laptop").await;
        let (_, other_key) = h.key("bystander").await;
        let token = h.session(&api_key).await;

        // Adding one takes the session's own API key, not another's, and a
        // refusal is a 403 so the console keeps the session.
        for (sent, why) in [
            (json!({ "api_key": other_key }), "another key"),
            (json!({ "api_key": "wslv_not-a-key" }), "no key"),
        ] {
            let (status, body) = h
                .call(
                    "POST",
                    "/v1/auth/passkeys/registration",
                    Some(&token),
                    Some(sent),
                )
                .await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{why}: {body}");
            assert_eq!(body["code"], "api_key_required", "{why}");
        }

        // A session under the shared secret is refused: any service could
        // have signed it. So is one identity signed that is not an API
        // key's session (an LDAP login whose username is the key's id).
        let unmarked = h
            .resigned(&token, |c| {
                c.as_object_mut().unwrap().remove("wslv_login");
            })
            .await;
        assert_eq!(claims_of(&token)["wslv_login"], "api_key");
        let register = json!({ "api_key": api_key });
        for (session, want) in [
            (hs256(&token), StatusCode::UNAUTHORIZED),
            (unmarked, StatusCode::FORBIDDEN),
        ] {
            for (method, uri, body) in [
                (
                    "POST",
                    "/v1/auth/passkeys/registration",
                    Some(register.clone()),
                ),
                ("GET", "/v1/auth/passkeys", None),
            ] {
                let (status, got) = h.call(method, uri, Some(&session), body).await;
                assert_eq!(status, want, "{uri}: {got}");
            }
        }

        let mut laptop = SoftPasskey::new(true);
        let (laptop_id, _) = h.register(&mut laptop, &token, &api_key, "Laptop").await;

        // The key now needs a second factor, and the passkey is offered.
        let (status, body) = h.login(&api_key).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["mfa_required"], true);
        assert_eq!(body["methods"], json!(["passkey"]));
        let allowed = &body["passkey"]["publicKey"]["allowCredentials"];
        assert_eq!(allowed.as_array().unwrap().len(), 1);
        assert_eq!(allowed[0]["id"], laptop_id);

        let challenge = body["challenge"].clone();
        let credential = assertion(&mut laptop, &body["passkey"]);
        let finish = json!({ "challenge": challenge, "credential": credential });
        let (status, body) = h
            .call("POST", "/v1/auth/mfa/passkey", None, Some(finish.clone()))
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["tenant_id"], h.tenant.to_string());
        let token = body["token"].as_str().unwrap().to_string();

        // Single use.
        let (status, _) = h
            .call("POST", "/v1/auth/mfa/passkey", None, Some(finish))
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        // A signature with one byte changed is refused, and spends the login.
        let (_, body) = h.login(&api_key).await;
        let mut forged = assertion(&mut laptop, &body["passkey"]);
        let mut signature = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(forged["response"]["signature"].as_str().unwrap())
            .unwrap();
        let middle = signature.len() / 2;
        signature[middle] ^= 0x01;
        forged["response"]["signature"] = json!(b64(&signature));
        let (status, refused) = h
            .call(
                "POST",
                "/v1/auth/mfa/passkey",
                None,
                Some(json!({ "challenge": body["challenge"], "credential": forged })),
            )
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{refused}");
        assert_eq!(refused["code"], "passkey_not_accepted");
        let (status, _) = h
            .call(
                "POST",
                "/v1/auth/mfa/totp",
                None,
                Some(json!({ "challenge": body["challenge"], "code": "123456" })),
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "the challenge is spent");

        // The API key alone cannot add an authenticator app beside it.
        let (status, body) = h
            .call(
                "POST",
                "/v1/auth/mfa/totp/enroll",
                None,
                Some(json!({ "api_key": api_key })),
            )
            .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(body["code"], "passkey_enrolled");

        // Status goes through `resolve_identity`, which reads EdDSA from a
        // JWKS URL this test has none of; the HS256 twin stands in.
        let (status, body) = h
            .call(
                "GET",
                "/v1/auth/mfa/totp/status",
                Some(&hs256(&token)),
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["passkeys"], 1);
        assert_eq!(body["passkeys_enabled"], true);

        // A second one, then sign in with it and nothing else.
        let mut phone = SoftPasskey::new(true);
        let (phone_id, user_handle) = h.register(&mut phone, &token, &api_key, "Phone").await;
        let (status, body) = h.sign_in(&mut phone, &phone_id, &user_handle).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["tenant_id"], h.tenant.to_string());

        // A handle that is not the passkey's finds nothing.
        let stranger = json!(b64(Uuid::new_v4().as_bytes()));
        let (status, _) = h.sign_in(&mut phone, &phone_id, &stranger).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        // Listed, renamed, removed; the last factor stays.
        let (status, body) = h.call("GET", "/v1/auth/passkeys", Some(&token), None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let listed = body["passkeys"].as_array().unwrap().clone();
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0]["label"], "Laptop");
        assert!(listed[0].get("passkey").is_none(), "no key material");
        let laptop_hex = listed[0]["id"].as_str().unwrap().to_string();
        let phone_hex = listed[1]["id"].as_str().unwrap().to_string();

        let (status, body) = h
            .call(
                "PATCH",
                &format!("/v1/auth/passkeys/{laptop_hex}"),
                Some(&token),
                Some(json!({ "label": "Work laptop" })),
            )
            .await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{body}");

        let (status, body) = h
            .call(
                "DELETE",
                &format!("/v1/auth/passkeys/{laptop_hex}"),
                Some(&h.aged(&token, 600).await),
                None,
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(body["code"], "reauth_required");
        let (status, body) = h
            .call(
                "DELETE",
                &format!("/v1/auth/passkeys/{laptop_hex}"),
                Some(&token),
                None,
            )
            .await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
        let (status, body) = h
            .call(
                "DELETE",
                &format!("/v1/auth/passkeys/{phone_hex}"),
                Some(&token),
                None,
            )
            .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(body["code"], "last_factor");

        for (method, id) in [
            ("PATCH", "ab"),
            ("DELETE", "ab"),
            ("DELETE", ""),
            ("PATCH", "zz"),
        ] {
            let (status, body) = h
                .call(
                    method,
                    &format!("/v1/auth/passkeys/{id}"),
                    Some(&token),
                    Some(json!({ "label": "x" })),
                )
                .await;
            assert!(
                matches!(
                    status,
                    StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED
                ),
                "{method} {id}: {status} {body}"
            );
        }

        // A credential id is registered once, across every key and tenant.
        let mut scope = h.pool.begin_tenant(&TenantId(h.tenant)).await.unwrap();
        let row = webauthn_store::list(scope.conn(), h.tenant, key_id)
            .await
            .unwrap()
            .remove(0);
        drop(scope);
        let (here, _) = h.key("other").await;
        let (there, _) = h.key_in(h.other_tenant, "elsewhere", &[]).await;
        for (tenant, key) in [(h.tenant, here), (h.other_tenant, there)] {
            let mut copy = row.clone();
            (copy.tenant_id, copy.api_key_id) = (tenant, key);
            let mut scope = h.pool.begin_tenant(&TenantId(tenant)).await.unwrap();
            let refused = webauthn_store::add(scope.conn(), &copy).await;
            assert!(
                matches!(refused, Err(wslvault_core::VaultError::ValidationError { ref field, .. }) if field == "passkey"),
                "{refused:?}"
            );
        }

        h.cleanup().await;
    }

    /// A passkey signs in only for a live key of a live tenant.
    #[tokio::test]
    async fn a_sign_in_needs_a_live_key_and_tenant() {
        let Some(h) = Harness::new().await else {
            return;
        };
        let (key_id, api_key) = h.key("phone").await;
        let token = h.session(&api_key).await;
        let mut phone = SoftPasskey::new(true);
        let (id, handle) = h.register(&mut phone, &token, &api_key, "Phone").await;
        let (status, body) = h.sign_in(&mut phone, &id, &handle).await;
        assert_eq!(status, StatusCode::OK, "{body}");

        for (gone, back) in [
            (
                "UPDATE shared.api_keys SET expires_at = now() - interval '1 minute' WHERE id = $1",
                "UPDATE shared.api_keys SET expires_at = NULL WHERE id = $1",
            ),
            (
                "UPDATE system.tenants SET deleted_at = now()
                  WHERE id = (SELECT tenant_id FROM shared.api_keys WHERE id = $1)",
                "UPDATE system.tenants SET deleted_at = NULL
                  WHERE id = (SELECT tenant_id FROM shared.api_keys WHERE id = $1)",
            ),
            (
                "UPDATE shared.api_keys SET revoked_at = now() WHERE id = $1",
                "SELECT $1",
            ),
        ] {
            h.sql(gone, key_id).await;
            let (status, body) = h.sign_in(&mut phone, &id, &handle).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{gone}: {body}");
            h.sql(back, key_id).await;
        }
        h.cleanup().await;
    }

    /// A security key whose counter went backwards has been copied: it is
    /// turned off everywhere, whether the counter moved before the login
    /// began or during it.
    #[tokio::test]
    async fn a_copied_passkey_is_turned_off() {
        let Some(h) = Harness::new().await else {
            return;
        };
        let (key_id, api_key) = h.key("token").await;
        let token = h.session(&api_key).await;
        let raise = "UPDATE shared.webauthn_credentials
                        SET passkey = jsonb_set(passkey, '{cred,counter}', '1000')
                      WHERE api_key_id = $1 AND revoked_at IS NULL";
        let live = |h: &Harness| {
            let pool = h.pool.clone();
            let tenant = h.tenant;
            async move {
                let mut scope = pool.begin_tenant(&TenantId(tenant)).await.unwrap();
                webauthn_store::list(scope.conn(), tenant, key_id)
                    .await
                    .unwrap()
                    .len()
            }
        };

        // As a second factor: raised after the login began, so only the
        // check against the locked row sees it.
        let mut first = SoftPasskey::new(true);
        h.register(&mut first, &token, &api_key, "First").await;
        let (_, body) = h.login(&api_key).await;
        h.sql(raise, key_id).await;
        let credential = assertion(&mut first, &body["passkey"]);
        let (status, body) = h
            .call(
                "POST",
                "/v1/auth/mfa/passkey",
                None,
                Some(json!({ "challenge": body["challenge"], "credential": credential })),
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(body["code"], "passkey_revoked");
        assert_eq!(live(&h).await, 0);

        // As a second factor, raised before the login began: the library's
        // own check against the login's snapshot.
        let mut early = SoftPasskey::new(true);
        h.register(&mut early, &token, &api_key, "Early").await;
        h.sql(raise, key_id).await;
        let (_, body) = h.login(&api_key).await;
        let credential = assertion(&mut early, &body["passkey"]);
        let (status, body) = h
            .call(
                "POST",
                "/v1/auth/mfa/passkey",
                None,
                Some(json!({ "challenge": body["challenge"], "credential": credential })),
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(body["code"], "passkey_revoked");
        assert_eq!(live(&h).await, 0);

        // Signing in with it alone.
        let mut second = SoftPasskey::new(true);
        let (id, handle) = h.register(&mut second, &token, &api_key, "Second").await;
        h.sql(raise, key_id).await;
        let (status, body) = h.sign_in(&mut second, &id, &handle).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(body["code"], "passkey_revoked");
        assert_eq!(live(&h).await, 0);
        h.cleanup().await;
    }

    /// A passkey removed while a login waits on it no longer counts.
    #[tokio::test]
    async fn a_passkey_removed_during_a_login_no_longer_counts() {
        let Some(h) = Harness::new().await else {
            return;
        };
        let (key_id, api_key) = h.key("laptop").await;
        let token = h.session(&api_key).await;
        let mut laptop = SoftPasskey::new(true);
        let (laptop_id, _) = h.register(&mut laptop, &token, &api_key, "Laptop").await;
        let mut phone = SoftPasskey::new(true);
        h.register(&mut phone, &token, &api_key, "Phone").await;

        let (_, body) = h.login(&api_key).await;
        let cred_id = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(laptop_id.as_str().unwrap())
            .unwrap();
        let mut scope = h.pool.begin_tenant(&TenantId(h.tenant)).await.unwrap();
        assert!(
            webauthn_store::revoke(scope.conn(), h.tenant, key_id, &cred_id)
                .await
                .unwrap()
        );
        scope.commit().await.unwrap();

        let credential = assertion(&mut laptop, &body["passkey"]);
        let (status, body) = h
            .call(
                "POST",
                "/v1/auth/mfa/passkey",
                None,
                Some(json!({ "challenge": body["challenge"], "credential": credential })),
            )
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        assert_eq!(body["code"], "passkey_not_accepted");
        h.cleanup().await;
    }

    /// A key holds at most `MAX_PASSKEYS_PER_KEY` live passkeys: refused when
    /// a registration starts, and again when it finishes, counted under the
    /// key's row lock, so a registration started with a place left can lose
    /// it to one that finishes first.
    #[tokio::test]
    async fn a_key_holds_a_bounded_number_of_passkeys() {
        let Some(h) = Harness::new().await else {
            return;
        };
        let (_, api_key) = h.key("many").await;
        let token = h.session(&api_key).await;
        let max = webauthn_store::MAX_PASSKEYS_PER_KEY as usize;
        for i in 0..max - 1 {
            let mut device = SoftPasskey::new(true);
            h.register(&mut device, &token, &api_key, &format!("Device {i}"))
                .await;
        }
        let start = || {
            h.call(
                "POST",
                "/v1/auth/passkeys/registration",
                Some(&token),
                Some(json!({ "api_key": api_key })),
            )
        };
        let (status, started) = start().await;
        assert_eq!(status, StatusCode::OK, "{started}");
        let mut last = SoftPasskey::new(true);
        h.register(&mut last, &token, &api_key, "Last").await;
        let credential = creation(&mut SoftPasskey::new(true), &started["options"]);
        let (status, body) = h
            .call(
                "POST",
                "/v1/auth/passkeys",
                Some(&token),
                Some(json!({
                    "challenge": started["challenge"],
                    "label": "Late",
                    "credential": credential,
                })),
            )
            .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(body["code"], "too_many_passkeys");

        // A full key is refused before anyone touches an authenticator.
        let (status, body) = start().await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(body["code"], "too_many_passkeys");

        // Removing one makes room again.
        let (_, listed) = h.call("GET", "/v1/auth/passkeys", Some(&token), None).await;
        assert_eq!(listed["passkeys"].as_array().unwrap().len(), max);
        let first = listed["passkeys"][0]["id"].as_str().unwrap();
        let (status, body) = h
            .call(
                "DELETE",
                &format!("/v1/auth/passkeys/{first}"),
                Some(&token),
                None,
            )
            .await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
        h.register(&mut SoftPasskey::new(true), &token, &api_key, "Again")
            .await;
        h.cleanup().await;
    }

    /// One key's session can neither see, rename or remove another key's
    /// passkeys, in its own tenant or another, nor finish a registration
    /// the other key started.
    #[tokio::test]
    async fn a_session_reaches_only_its_own_keys_passkeys() {
        let Some(h) = Harness::new().await else {
            return;
        };
        let (_, owner_key) = h.key("owner").await;
        let owner = h.session(&owner_key).await;
        h.register(&mut SoftPasskey::new(true), &owner, &owner_key, "Owner's")
            .await;
        let (_, listed) = h.call("GET", "/v1/auth/passkeys", Some(&owner), None).await;
        let id = listed["passkeys"][0]["id"].as_str().unwrap().to_string();

        let (_, neighbour) = h.key("neighbour").await;
        let (_, stranger) = h.key_in(h.other_tenant, "stranger", &["read".into()]).await;
        for api_key in [neighbour, stranger] {
            let token = h.session(&api_key).await;
            let (status, body) = h.call("GET", "/v1/auth/passkeys", Some(&token), None).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(body["passkeys"], json!([]));
            let (status, body) = h
                .call(
                    "PATCH",
                    &format!("/v1/auth/passkeys/{id}"),
                    Some(&token),
                    Some(json!({ "label": "Mine now" })),
                )
                .await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
            let (status, body) = h
                .call(
                    "DELETE",
                    &format!("/v1/auth/passkeys/{id}"),
                    Some(&token),
                    None,
                )
                .await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{body}");

            let (status, started) = h
                .call(
                    "POST",
                    "/v1/auth/passkeys/registration",
                    Some(&owner),
                    Some(json!({ "api_key": owner_key })),
                )
                .await;
            assert_eq!(status, StatusCode::OK, "{started}");
            let credential = creation(&mut SoftPasskey::new(true), &started["options"]);
            let (status, body) = h
                .call(
                    "POST",
                    "/v1/auth/passkeys",
                    Some(&token),
                    Some(json!({
                        "challenge": started["challenge"],
                        "label": "Planted",
                        "credential": credential,
                    })),
                )
                .await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
            assert_eq!(body["code"], "challenge_expired");
        }
        let (_, listed) = h.call("GET", "/v1/auth/passkeys", Some(&owner), None).await;
        let passkeys = listed["passkeys"].as_array().unwrap();
        assert_eq!(passkeys.len(), 1, "{listed}");
        assert_eq!(passkeys[0]["label"], "Owner's");
        h.cleanup().await;
    }

    /// A key carrying the platform-admin policy uses its passkey after its
    /// API key, never alone.
    #[tokio::test]
    async fn a_privileged_key_needs_its_api_key_too() {
        let Some(h) = Harness::new().await else {
            return;
        };
        let admin = wslvault_core::auth::admin_policy_name();
        let (_, api_key) = h.key_in(h.tenant, "admin", &[admin]).await;
        let token = h.session(&api_key).await;
        let mut laptop = SoftPasskey::new(true);
        let (id, handle) = h.register(&mut laptop, &token, &api_key, "Laptop").await;

        let (status, body) = h.sign_in(&mut laptop, &id, &handle).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(body["code"], "passkey_needs_api_key");

        let (_, body) = h.login(&api_key).await;
        let credential = assertion(&mut laptop, &body["passkey"]);
        let (status, body) = h
            .call(
                "POST",
                "/v1/auth/mfa/passkey",
                None,
                Some(json!({ "challenge": body["challenge"], "credential": credential })),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");

        // A superuser key too. It must have a second factor from the start,
        // so it signs in with an authenticator app first; its session is
        // signed by the system key.
        let started = chrono::Utc::now() - chrono::Duration::seconds(1);
        let (_, root) = h.key_as(h.tenant, "root", &[], true).await;
        let secret = h.totp(&root).await;
        let token = h.totp_session(&root, &secret).await;
        assert_eq!(claims_of(&token)["superuser"], true);
        let mut phone = SoftPasskey::new(true);
        let (id, handle) = h.register(&mut phone, &token, &root, "Phone").await;
        let (status, body) = h.sign_in(&mut phone, &id, &handle).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(body["code"], "passkey_needs_api_key");

        // The system key this may have made, wrapped by the fake.
        let mut c = h.pool.begin_cross_tenant("test cleanup").await.unwrap();
        sqlx::query(
            "DELETE FROM system.tenant_signing_keys WHERE tenant_id IS NULL AND created_at >= $1",
        )
        .bind(started)
        .execute(c.conn())
        .await
        .unwrap();
        c.commit().await.unwrap();
        h.cleanup().await;
    }

    /// A key may hold an authenticator app and passkeys. A passkey added
    /// while an app's enrolment waits for its code stops that enrolment
    /// (the check under the key's row lock). Switched off, the app alone is
    /// offered; a login answered with a code releases its passkey half.
    #[tokio::test]
    async fn an_authenticator_app_and_passkeys_together() {
        let Some(h) = Harness::new().await else {
            return;
        };
        let (_, api_key) = h.key("racing").await;
        let token = h.session(&api_key).await;
        let (status, body) = h
            .call(
                "POST",
                "/v1/auth/mfa/totp/enroll",
                None,
                Some(json!({ "api_key": api_key })),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let secret = body["secret"].as_str().unwrap().to_string();
        let mut laptop = SoftPasskey::new(true);
        h.register(&mut laptop, &token, &api_key, "Laptop").await;
        let code = crate::mfa::code_at(&secret, chrono::Utc::now().timestamp());
        let (status, body) = h
            .call(
                "POST",
                "/v1/auth/mfa/totp/confirm",
                None,
                Some(json!({ "api_key": api_key, "code": code })),
            )
            .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(body["code"], "passkey_enrolled");

        // Both: the app first, then a passkey from its session.
        let (_, api_key) = h.key("both").await;
        let secret = h.totp(&api_key).await;
        let token = h.totp_session(&api_key, &secret).await;
        let mut phone = SoftPasskey::new(true);
        h.register(&mut phone, &token, &api_key, "Phone").await;

        let (status, body) = h.login(&api_key).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["methods"], json!(["totp", "passkey"]));
        let held = || async {
            let passkeys = h.state.passkeys.as_ref().unwrap();
            passkeys.ceremonies.lock().await.held.len()
        };
        assert_eq!(held().await, 1);
        let (status, _) = h
            .call(
                "POST",
                "/v1/auth/mfa/totp",
                None,
                Some(json!({ "challenge": body["challenge"], "code": "000000" })),
            )
            .await;
        assert!(status.is_client_error(), "{status}");
        assert_eq!(held().await, 0, "the code spent the passkey half too");

        let (status, body) = h
            .call_as(
                &h.switched_off(),
                "POST",
                "/v1/auth/api-key",
                None,
                Some(json!({ "api_key": api_key })),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["methods"], json!(["totp"]));
        assert!(body.get("passkey").is_none());
        h.cleanup().await;
    }

    /// Switched off, the routes are gone, but a key that holds a passkey is
    /// still held to it: it neither signs in on the API key alone nor adds
    /// an authenticator app by pasting the key. Other keys are untouched.
    #[tokio::test]
    async fn switched_off_a_key_is_still_held_to_its_passkeys() {
        let Some(h) = Harness::new().await else {
            return;
        };
        let (_, api_key) = h.key("laptop").await;
        let token = h.session(&api_key).await;
        let mut laptop = SoftPasskey::new(true);
        h.register(&mut laptop, &token, &api_key, "Laptop").await;
        let (_, plain) = h.key("plain").await;

        let off = h.switched_off();
        let register = json!({ "api_key": api_key });
        for (method, uri, sent) in [
            ("GET", "/v1/auth/passkey", None),
            ("GET", "/v1/auth/passkeys", None),
            ("POST", "/v1/auth/passkeys/registration", Some(register)),
            ("POST", "/v1/auth/passkey/challenge", None),
        ] {
            let (status, body) = h.call_as(&off, method, uri, Some(&token), sent).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{uri}: {body}");
        }

        let (status, body) = h
            .call_as(
                &off,
                "POST",
                "/v1/auth/api-key",
                None,
                Some(json!({ "api_key": api_key })),
            )
            .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert_eq!(body["code"], "passkeys_disabled");
        assert!(body.get("token").is_none());

        let (status, body) = h
            .call_as(
                &off,
                "POST",
                "/v1/auth/mfa/totp/enroll",
                None,
                Some(json!({ "api_key": api_key })),
            )
            .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(body["code"], "passkey_enrolled");

        let (status, body) = h
            .call_as(
                &off,
                "GET",
                "/v1/auth/mfa/totp/status",
                Some(&hs256(&token)),
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["passkeys_enabled"], false);
        assert_eq!(body["passkeys"], 1);

        let (status, body) = h
            .call_as(
                &off,
                "POST",
                "/v1/auth/api-key",
                None,
                Some(json!({ "api_key": plain })),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(body["token"].is_string());
        h.cleanup().await;
    }

    /// A flood of sign-in starts, which need no credential, leaves room for
    /// a login's second factor; one key's logins cannot fill that room.
    #[tokio::test]
    async fn sign_ins_cannot_crowd_out_a_second_factor() {
        let passkeys = Passkeys::new("vault.example.com", ORIGIN, "WSLVault").unwrap();
        for i in 0..MAX_CEREMONIES {
            let (_, state) = passkeys
                .webauthn
                .start_discoverable_authentication()
                .unwrap();
            assert!(passkeys.hold(i.to_string(), Ceremony::SignIn(state)).await);
        }
        let (_, state) = passkeys
            .webauthn
            .start_discoverable_authentication()
            .unwrap();
        assert!(
            !passkeys
                .hold("one more".into(), Ceremony::SignIn(state))
                .await
        );
        let pk: Passkey = {
            let mut soft = SoftPasskey::new(true);
            let (mut options, reg) = passkeys
                .webauthn
                .start_passkey_registration(Uuid::new_v4(), "a", "a", None)
                .unwrap();
            options
                .public_key
                .authenticator_selection
                .as_mut()
                .unwrap()
                .require_resident_key = false;
            let cred = soft
                .do_registration(Url::parse(ORIGIN).unwrap(), options)
                .unwrap();
            passkeys
                .webauthn
                .finish_passkey_registration(&cred, &reg)
                .unwrap()
        };
        let (key, other, pks) = (Uuid::new_v4(), Uuid::new_v4(), [pk]);
        for i in 0..MAX_CEREMONIES_PER_KEY {
            let login = format!("login {i}");
            let started = passkeys.start_second_factor(&login, key, &pks);
            assert!(started.await.is_some());
        }
        let more = passkeys.start_second_factor("one more", key, &pks);
        assert!(more.await.is_none(), "one key is bounded");
        let other = passkeys.start_second_factor("other", other, &pks);
        assert!(other.await.is_some());
    }
}
