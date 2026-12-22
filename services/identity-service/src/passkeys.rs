//! Passkeys (WebAuthn) for API keys.
//!
//! A passkey is a key's second factor, in place of an authenticator code,
//! and also signs in on its own: the authenticator names the account, so
//! nothing is typed. Only public keys are stored (migration 059); the
//! private key never leaves the user's device or password manager, and the
//! browser binds every signature to this site, so a passkey cannot be
//! phished the way a code can.
//!
//! Off unless `VAULT_WEBAUTHN_RP_ID` is set. Every route here then answers
//! 404, and a key's passkeys count for nothing at login.
//!
//! Routes (all under `/v1/auth`, which the ingress sends to identity):
//! - `POST /passkey/challenge`, `POST /passkey`: sign in with a passkey alone.
//! - `POST /mfa/passkey`: a passkey as the second factor after an API key.
//! - `GET /passkeys`, `POST /passkeys/registration`, `POST /passkeys`,
//!   `PATCH`/`DELETE /passkeys/:id`: the caller's own passkeys, by session.

use std::{collections::HashMap, sync::Arc};

use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use base64::Engine as _;
use serde::Deserialize;
use tokio::sync::Mutex;
use tracing::{error, info, warn};
use uuid::Uuid;
use webauthn_rs::prelude::{
    CreationChallengeResponse, DiscoverableAuthentication, Passkey, PasskeyAuthentication,
    PasskeyRegistration, PublicKeyCredential, RegisterPublicKeyCredential,
    RequestChallengeResponse, Url, Webauthn, WebauthnBuilder, WebauthnError,
};
use webauthn_rs_proto::ResidentKeyRequirement;
use wslvault_core::types::tenant::TenantId;
use wslvault_storage::{api_key_store, webauthn_store};

use crate::api_keys::{finish_login, ApiKeyError, ApiKeyState};

pub const RP_ID_ENV: &str = "VAULT_WEBAUTHN_RP_ID";
pub const ORIGINS_ENV: &str = "VAULT_WEBAUTHN_ORIGINS";
pub const RP_NAME_ENV: &str = "VAULT_WEBAUTHN_RP_NAME";

/// How long a started ceremony waits for the browser. Matches the MFA
/// challenge it may belong to.
const CEREMONY_TTL_SECONDS: i64 = 120;

/// Ceremonies held at once, of each kind. Starting a sign-in needs no
/// credential, so those are bounded on their own: a flood of them cannot
/// crowd out the second factor of a login that has passed its key check, or
/// a registration. Past the bound a start answers 503 until some expire.
const MAX_CEREMONIES: usize = 10_000;

/// Adding or removing a passkey needs a session this young, so a stolen
/// session token cannot quietly add the thief's passkey hours later.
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
    SecondFactor(PasskeyAuthentication),
    SignIn(DiscoverableAuthentication),
}

struct Held {
    ceremony: Ceremony,
    expires_at: i64,
}

/// The relying party, and the ceremonies in flight.
///
/// ponytail: in-process, like the MFA challenge store: a ceremony must come
/// back to the replica that started it. identity runs one replica per
/// region; move both stores to Postgres before it runs more.
#[derive(Clone)]
pub struct Passkeys {
    webauthn: Arc<Webauthn>,
    ceremonies: Arc<Mutex<HashMap<String, Held>>>,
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
            .rp_name(rp_name);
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

    /// `false` if too many ceremonies of its kind are in flight.
    async fn hold(&self, id: String, ceremony: Ceremony) -> bool {
        let now = chrono::Utc::now().timestamp();
        let public = matches!(ceremony, Ceremony::SignIn(_));
        let mut held = self.ceremonies.lock().await;
        held.retain(|_, h| h.expires_at > now);
        let alike = held
            .values()
            .filter(|h| matches!(h.ceremony, Ceremony::SignIn(_)) == public)
            .count();
        if alike >= MAX_CEREMONIES {
            return false;
        }
        held.insert(
            id,
            Held {
                ceremony,
                expires_at: now + CEREMONY_TTL_SECONDS,
            },
        );
        true
    }

    /// Single use: taking removes it.
    async fn take(&self, id: &str) -> Option<Ceremony> {
        let held = self.ceremonies.lock().await.remove(id)?;
        (held.expires_at > chrono::Utc::now().timestamp()).then_some(held.ceremony)
    }

    /// Start the passkey half of an MFA login over the key's `passkeys`,
    /// under the login's `challenge`. The options for the browser, or `None`
    /// if it could not start; the login can still take a code.
    pub(crate) async fn start_second_factor(
        &self,
        challenge: &str,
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
            .hold(challenge.to_string(), Ceremony::SecondFactor(state))
            .await
        {
            warn!("too many passkey ceremonies in flight; offering codes only");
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

/// The caller's API key and tenant, from the session token. Only an API
/// key's session has passkeys: the token's subject is the key's id.
async fn caller(headers: &HeaderMap) -> Result<(Uuid, Uuid), Response> {
    let identity = wslvault_core::auth::resolve_identity(headers)
        .await
        .map_err(|e| reply(StatusCode::UNAUTHORIZED, "unauthenticated", &e.to_string()))?;
    let key = Uuid::parse_str(&identity.principal_id);
    let tenant = Uuid::parse_str(identity.tenant_id.trim());
    match (key, tenant) {
        (Ok(k), Ok(t)) => Ok((k, t)),
        _ => Err(not_an_api_key()),
    }
}

fn not_an_api_key() -> Response {
    reply(
        StatusCode::FORBIDDEN,
        "not_an_api_key",
        "only a session signed in with an API key has passkeys",
    )
}

/// Whether the session token in `headers` was issued within the last
/// `window` seconds. Reads the token `resolve_identity` verified (the same
/// header, by the same rule), so a second, unverified token cannot vouch for
/// it.
fn signed_in_within(headers: &HeaderMap, window: i64, now: i64) -> bool {
    wslvault_core::auth::extract_token(headers)
        .and_then(|t| issued_at(&t))
        .is_some_and(|iat| iat <= now + 60 && now - iat <= window)
}

/// The `iat` claim of a JWT, unverified: the caller verified it.
fn issued_at(token: &str) -> Option<i64> {
    let payload = token.split('.').nth(1)?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload.trim_end_matches('='))
        .ok()?;
    serde_json::from_slice::<serde_json::Value>(&bytes)
        .ok()?
        .get("iat")?
        .as_i64()
}

fn reauth_required() -> Response {
    reply(
        StatusCode::UNAUTHORIZED,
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

// ---------------------------------------------------------------------------
// Managing one's own passkeys
// ---------------------------------------------------------------------------

/// `GET /v1/auth/passkeys` — the caller's live passkeys.
pub async fn handle_list(State(state): State<ApiKeyState>, headers: HeaderMap) -> Response {
    if state.passkeys.is_none() {
        return disabled();
    }
    let (key, tenant) = match caller(&headers).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let Some(pool) = state.mfa_pool.as_ref() else {
        return unavailable("passkeys need a database", "no pool");
    };
    let mut scope = match pool.begin_tenant(&TenantId(tenant)).await {
        Ok(s) => s,
        Err(e) => return unavailable("could not open the tenant scope", e),
    };
    match webauthn_store::list(scope.conn(), key).await {
        Ok(list) => (
            StatusCode::OK,
            Json(serde_json::json!({ "passkeys": list.iter().map(view).collect::<Vec<_>>() })),
        )
            .into_response(),
        Err(e) => unavailable("could not list passkeys", e),
    }
}

/// `POST /v1/auth/passkeys/registration` — start adding a passkey to the
/// caller's key. Needs a recent sign-in.
pub async fn handle_register_start(
    State(state): State<ApiKeyState>,
    headers: HeaderMap,
) -> Response {
    let Some(passkeys) = state.passkeys.as_ref() else {
        return disabled();
    };
    let (key_id, tenant) = match caller(&headers).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    if !signed_in_within(
        &headers,
        REAUTH_WINDOW_SECONDS,
        chrono::Utc::now().timestamp(),
    ) {
        return reauth_required();
    }
    let Some(pool) = state.mfa_pool.as_ref() else {
        return unavailable("passkeys need a database", "no pool");
    };
    let mut scope = match pool.begin_tenant(&TenantId(tenant)).await {
        Ok(s) => s,
        Err(e) => return unavailable("could not open the tenant scope", e),
    };
    let key = match api_key_store::find_by_id(scope.conn(), key_id, tenant).await {
        Ok(Some(k)) if k.revoked_at.is_none() => k,
        Ok(Some(_)) => return ApiKeyError::KeyRevoked.into_response(),
        // A service account's subject is a UUID too, but no key's id.
        Ok(None) => return not_an_api_key(),
        Err(e) => return unavailable("API key lookup failed", e),
    };
    let names = webauthn_store::account_names(scope.conn(), key_id).await;
    let existing = webauthn_store::list(scope.conn(), key_id).await;
    let handle = webauthn_store::user_handle(scope.conn(), key_id).await;
    drop(scope);
    let (names, existing, handle) = match (names, existing, handle) {
        (Ok(Some(n)), Ok(e), Ok(h)) => (n, e, h),
        (Ok(None), ..) => return ApiKeyError::KeyRevoked.into_response(),
        (Err(e), ..) | (_, Err(e), _) | (.., Err(e)) => {
            return unavailable("could not read the key's passkeys", e)
        }
    };
    // Every passkey of a key shares one user handle, kept across rotations,
    // so a device holds one entry for the account rather than one per key.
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
        key_id: key.id,
        tenant_id: tenant,
        user_handle,
        state: reg,
    };
    if !passkeys.hold(id.clone(), ceremony).await {
        return reply(
            StatusCode::SERVICE_UNAVAILABLE,
            "busy",
            "too many passkey requests in flight; try again shortly",
        );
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
    let (key_id, tenant) = match caller(&headers).await {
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
        return reply(
            StatusCode::FORBIDDEN,
            "challenge_expired",
            "the registration expired; start again",
        );
    };
    if (started_by, tenant_id) != (key_id, tenant) {
        return reply(
            StatusCode::FORBIDDEN,
            "challenge_expired",
            "the registration expired; start again",
        );
    }
    let passkey = match passkeys
        .webauthn
        .finish_passkey_registration(&req.credential, &reg)
    {
        Ok(p) => p,
        Err(e) => {
            warn!(key_id = %key_id, error = %e, "passkey registration refused");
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
        api_key_id: key_id,
        tenant_id: tenant,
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

    let Some(pool) = state.mfa_pool.as_ref() else {
        return unavailable("passkeys need a database", "no pool");
    };
    let mut scope = match pool.begin_tenant(&TenantId(tenant)).await {
        Ok(s) => s,
        Err(e) => return unavailable("could not open the tenant scope", e),
    };
    if let Err(e) = webauthn_store::add(scope.conn(), &row).await {
        return match e {
            wslvault_core::VaultError::ValidationError { field, reason } if field == "api_key" => {
                warn!(key_id = %key_id, "passkey refused: {reason}");
                ApiKeyError::KeyRevoked.into_response()
            }
            wslvault_core::VaultError::ValidationError { reason, .. } => {
                reply(StatusCode::CONFLICT, "already_registered", &reason)
            }
            other => unavailable("could not store a passkey", other),
        };
    }
    if let Err(e) = scope.commit().await {
        return unavailable("could not store a passkey", e);
    }
    info!(key_id = %key_id, tenant_id = %tenant, cred_id = %hex::encode(&row.cred_id),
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
    let (key, tenant) = match caller(&headers).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let (label, cred_id) = match (parse_label(&req.label), parse_cred_id(&id)) {
        (Ok(l), Ok(c)) => (l, c),
        (Err(r), _) | (_, Err(r)) => return r,
    };
    let Some(pool) = state.mfa_pool.as_ref() else {
        return unavailable("passkeys need a database", "no pool");
    };
    let mut scope = match pool.begin_tenant(&TenantId(tenant)).await {
        Ok(s) => s,
        Err(e) => return unavailable("could not open the tenant scope", e),
    };
    match webauthn_store::rename(scope.conn(), key, &cred_id, &label).await {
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
    let (key, tenant) = match caller(&headers).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    if !signed_in_within(
        &headers,
        REAUTH_WINDOW_SECONDS,
        chrono::Utc::now().timestamp(),
    ) {
        return reauth_required();
    }
    let cred_id = match parse_cred_id(&id) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let Some(pool) = state.mfa_pool.as_ref() else {
        return unavailable("passkeys need a database", "no pool");
    };
    let mut scope = match pool.begin_tenant(&TenantId(tenant)).await {
        Ok(s) => s,
        Err(e) => return unavailable("could not open the tenant scope", e),
    };
    // The key's row first, as adding a passkey and a TOTP confirm take it:
    // two removals of a key's last two passkeys cannot both see the other.
    let mfa_required = match webauthn_store::lock_key(scope.conn(), key, tenant).await {
        Ok(Some(m)) => m,
        Ok(None) => return ApiKeyError::KeyRevoked.into_response(),
        Err(e) => return unavailable("API key lookup failed", e),
    };
    let live = match webauthn_store::list(scope.conn(), key).await {
        Ok(l) => l,
        Err(e) => return unavailable("could not read the key's passkeys", e),
    };
    if !live.iter().any(|p| p.cred_id == cred_id) {
        return passkey_not_found();
    }
    let totp = match wslvault_storage::mfa_store::find(scope.conn(), key).await {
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
    match webauthn_store::revoke(scope.conn(), key, &cred_id).await {
        Ok(true) => {}
        Ok(false) => return passkey_not_found(),
        Err(e) => return unavailable("could not remove a passkey", e),
    }
    if let Err(e) = scope.commit().await {
        return unavailable("could not remove a passkey", e);
    }
    info!(key_id = %key, cred_id = %id, "passkey removed");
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

/// The stored passkey `result` proved, updated with its counter. A counter
/// that went backwards is refused by the library; see `compromised`.
fn counted(
    stored: &webauthn_store::StoredPasskey,
    result: &webauthn_rs::prelude::AuthenticationResult,
) -> Option<serde_json::Value> {
    let mut passkey: Passkey = serde_json::from_value(stored.passkey.clone()).ok()?;
    match passkey.update_credential(result) {
        Some(true) => serde_json::to_value(&passkey).ok(),
        _ => None,
    }
}

/// A hardware key whose counter went backwards has probably been cloned:
/// revoke the passkey everywhere and refuse.
async fn compromised(
    pool: &wslvault_storage::pool::DbPool,
    tenant: Uuid,
    key: Uuid,
    cred_id: &[u8],
) -> Response {
    error!(key_id = %key, cred_id = %hex::encode(cred_id),
        "passkey counter went backwards: it may have been cloned; revoking it");
    let revoked = async {
        let mut scope = pool.begin_tenant(&TenantId(tenant)).await?;
        webauthn_store::revoke(scope.conn(), key, cred_id).await?;
        scope.commit().await
    }
    .await;
    if let Err(e) = revoked {
        error!(key_id = %key, error = %e, "could not revoke a passkey that may be cloned");
    }
    reply(
        StatusCode::FORBIDDEN,
        "passkey_revoked",
        "this passkey looks copied and has been turned off; sign in another way",
    )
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
    let (Some(pending), Some(Ceremony::SecondFactor(ceremony))) = (pending, ceremony) else {
        return reply(
            StatusCode::FORBIDDEN,
            "challenge_expired",
            "challenge is unknown or expired",
        );
    };
    let Some(pool) = state.mfa_pool.as_ref() else {
        return unavailable("passkeys need a database", "no pool");
    };
    let Ok(tenant) = Uuid::parse_str(pending.tenant_id.trim()) else {
        return unavailable("a challenge names no tenant", &pending.tenant_id);
    };
    let mut scope = match pool.begin_tenant(&TenantId(tenant)).await {
        Ok(s) => s,
        Err(e) => return unavailable("could not open the tenant scope", e),
    };
    // The key as it is now, as the code path reads it.
    let key = match api_key_store::find_by_id(scope.conn(), pending.api_key_id, tenant).await {
        Ok(Some(k)) if k.revoked_at.is_none() => k,
        Ok(_) => return ApiKeyError::KeyRevoked.into_response(),
        Err(e) => return unavailable("API key lookup failed", e),
    };
    if key.expires_at.is_some_and(|t| chrono::Utc::now() > t) {
        return ApiKeyError::KeyExpired.into_response();
    }
    let live = match webauthn_store::list(scope.conn(), key.id).await {
        Ok(l) => l,
        Err(e) => return unavailable("could not read the key's passkeys", e),
    };
    let result = match passkeys
        .webauthn
        .finish_passkey_authentication(&req.credential, &ceremony)
    {
        Ok(r) => r,
        Err(WebauthnError::CredentialPossibleCompromise) => {
            drop(scope);
            return compromised(pool, tenant, key.id, req.credential.raw_id.as_ref()).await;
        }
        Err(e) => {
            warn!(key_id = %key.id, error = %e, "passkey second factor refused");
            return not_accepted();
        }
    };
    // Removed since the login started: it no longer counts.
    let Some(stored) = live.iter().find(|p| p.cred_id[..] == result.cred_id()[..]) else {
        warn!(key_id = %key.id, "passkey second factor refused: the passkey was removed");
        return not_accepted();
    };
    if let Err(e) = webauthn_store::record_use(
        scope.conn(),
        key.id,
        &stored.cred_id,
        counted(stored, &result).as_ref(),
    )
    .await
    {
        return unavailable("could not record a passkey's use", e);
    }
    if let Err(e) = scope.commit().await {
        return unavailable("could not record a passkey's use", e);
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
        return reply(
            StatusCode::SERVICE_UNAVAILABLE,
            "busy",
            "too many sign-ins in flight; try again shortly",
        );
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
        return reply(
            StatusCode::FORBIDDEN,
            "challenge_expired",
            "the sign-in expired; start again",
        );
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
    let stored = match found.as_slice() {
        [one] => one.clone(),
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
            return compromised(pool, stored.tenant_id, stored.api_key_id, &stored.cred_id).await;
        }
        Err(e) => {
            warn!(key_id = %stored.api_key_id, error = %e, "passkey sign-in refused");
            return not_accepted();
        }
    };

    let mut scope = match pool.begin_tenant(&TenantId(stored.tenant_id)).await {
        Ok(s) => s,
        Err(e) => return unavailable("could not open the tenant scope", e),
    };
    // Read again in the tenant's own scope, as every login reads its key.
    let key =
        match api_key_store::find_by_id(scope.conn(), stored.api_key_id, stored.tenant_id).await {
            Ok(Some(k)) if k.revoked_at.is_none() => k,
            Ok(_) => return ApiKeyError::KeyRevoked.into_response(),
            Err(e) => return unavailable("API key lookup failed", e),
        };
    if key.expires_at.is_some_and(|t| chrono::Utc::now() > t) {
        return ApiKeyError::KeyExpired.into_response();
    }
    if let Err(e) = webauthn_store::record_use(
        scope.conn(),
        key.id,
        &stored.cred_id,
        counted(&stored, &result).as_ref(),
    )
    .await
    {
        return unavailable("could not record a passkey's use", e);
    }
    if let Err(e) = scope.commit().await {
        return unavailable("could not record a passkey's use", e);
    }
    finish_login(
        &state,
        key.id,
        &stored.tenant_id.to_string(),
        key.policies,
        key.is_superuser,
        "passkey",
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bearer(payload: serde_json::Value) -> HeaderMap {
        let b64 = |v: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(v);
        let token = format!(
            "{}.{}.sig",
            b64(br#"{"alg":"HS256"}"#),
            b64(payload.to_string().as_bytes())
        );
        let mut headers = HeaderMap::new();
        headers.insert("authorization", format!("Bearer {token}").parse().unwrap());
        headers
    }

    #[test]
    fn only_a_recent_sign_in_counts() {
        let now = 1_900_000_000;
        let at = |iat: i64| bearer(serde_json::json!({ "iat": iat }));
        assert!(signed_in_within(&at(now - 10), 300, now));
        assert!(signed_in_within(&at(now - 300), 300, now));
        assert!(!signed_in_within(&at(now - 301), 300, now));
        assert!(
            !signed_in_within(&at(now + 3600), 300, now),
            "a token from the future"
        );
        assert!(!signed_in_within(&bearer(serde_json::json!({})), 300, now));
        assert!(!signed_in_within(&HeaderMap::new(), 300, now));
    }

    /// `resolve_identity` verifies `X-Vault-Token` when both are sent, so
    /// that is the token whose age counts.
    #[test]
    fn the_age_is_read_from_the_verified_header() {
        let now = 1_900_000_000;
        let mut headers = bearer(serde_json::json!({ "iat": now }));
        let old = bearer(serde_json::json!({ "iat": now - 3600 }));
        let old_token = old["authorization"]
            .to_str()
            .unwrap()
            .trim_start_matches("Bearer ")
            .to_string();
        headers.insert("x-vault-token", old_token.parse().unwrap());
        assert!(!signed_in_within(&headers, 300, now));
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
}

/// The whole flow through the router, with a software authenticator. Needs
/// Postgres with the migrations applied; skipped when DATABASE_URL is unset.
#[cfg(test)]
mod flow_tests {
    use super::*;
    use crate::api_keys::{router, AdminAuth, ApiKeyCreateRequest, ApiKeyManager};
    use crate::token::TokenManager;
    use axum::body::Body;
    use tower::ServiceExt;
    use webauthn_authenticator_rs::{softpasskey::SoftPasskey, WebauthnAuthenticator};
    use webauthn_rs_proto::ResidentKeyRequirement;
    use wslvault_storage::pool::DbPool;

    /// What every test here sets `VAULT_JWT_SECRET` to, so they do not race.
    const SECRET: &str = "test-secret-that-is-at-least-32-bytes!!";
    const ORIGIN: &str = "https://vault.example.com";

    struct Harness {
        pool: DbPool,
        state: ApiKeyState,
        tenant: Uuid,
    }

    impl Harness {
        async fn new(enabled: bool) -> Option<Self> {
            let url = std::env::var("DATABASE_URL").ok()?;
            std::env::set_var("VAULT_JWT_SECRET", SECRET);
            let config = wslvault_core::config::DatabaseConfig {
                url,
                ..Default::default()
            };
            let pool = DbPool::connect(&config).await.expect("connect");
            let tenant = Uuid::now_v7();
            let mut setup = pool.begin_cross_tenant("test setup").await.unwrap();
            sqlx::query(
                "INSERT INTO system.tenants (id, slug, display_name, tier, root_key_id)
                 VALUES ($1, $2, 'Passkey Test', 'shared', 'test')",
            )
            .bind(tenant)
            .bind(format!("pk-{tenant}"))
            .execute(setup.conn())
            .await
            .unwrap();
            setup.commit().await.unwrap();
            let state = ApiKeyState {
                manager: ApiKeyManager::with_pool(pool.clone()),
                token_manager: TokenManager::new(SECRET.as_bytes()),
                signing_keys: None,
                mfa_pool: Some(pool.clone()),
                crypto: None,
                challenges: crate::mfa::ChallengeStore::new(),
                passkeys: enabled
                    .then(|| Passkeys::new("vault.example.com", ORIGIN, "WSLVault").unwrap()),
            };
            Some(Self {
                pool,
                state,
                tenant,
            })
        }

        async fn key(&self, name: &str) -> (Uuid, String) {
            let created = self
                .state
                .manager
                .create_key(
                    ApiKeyCreateRequest {
                        name: name.into(),
                        tenant_id: self.tenant.to_string(),
                        policies: Some(vec!["read".into()]),
                        path_prefixes: None,
                        expires_in_seconds: None,
                        rate_limit_per_minute: None,
                        is_superuser: false,
                        mfa_required: false,
                    },
                    "op",
                )
                .await
                .unwrap();
            (created.id, created.key)
        }

        async fn call(
            &self,
            method: &str,
            uri: &str,
            token: Option<&str>,
            body: Option<serde_json::Value>,
        ) -> (StatusCode, serde_json::Value) {
            let app = router(
                self.state.clone(),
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
            let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
            (status, json)
        }

        /// Sign in with the API key alone (it has no second factor yet).
        async fn session(&self, api_key: &str) -> String {
            let (status, body) = self
                .call(
                    "POST",
                    "/v1/auth/api-key",
                    None,
                    Some(serde_json::json!({ "api_key": api_key })),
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
            label: &str,
        ) -> (serde_json::Value, serde_json::Value) {
            let (status, body) = self
                .call("POST", "/v1/auth/passkeys/registration", Some(token), None)
                .await;
            assert_eq!(status, StatusCode::OK, "{body}");
            let mut options: CreationChallengeResponse =
                serde_json::from_value(body["options"].clone()).unwrap();
            let selection = options.public_key.authenticator_selection.as_mut().unwrap();
            assert_eq!(
                selection.resident_key,
                Some(ResidentKeyRequirement::Required)
            );
            // The software authenticator cannot store a credential; a
            // platform passkey always does.
            selection.require_resident_key = false;
            selection.resident_key = None;
            let user_handle = serde_json::json!(base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(&options.public_key.user.id));
            let credential = authenticator
                .do_registration(Url::parse(ORIGIN).unwrap(), options)
                .unwrap();
            let id = serde_json::to_value(&credential.id).unwrap();
            let (status, body) = self
                .call(
                    "POST",
                    "/v1/auth/passkeys",
                    Some(token),
                    Some(serde_json::json!({
                        "challenge": body["challenge"],
                        "label": label,
                        "credential": credential,
                    })),
                )
                .await;
            assert_eq!(status, StatusCode::CREATED, "{body}");
            (id, user_handle)
        }

        async fn cleanup(self) {
            let mut c = self.pool.begin_cross_tenant("test cleanup").await.unwrap();
            for sql in [
                "DELETE FROM shared.api_keys WHERE tenant_id = $1",
                "DELETE FROM system.tenants WHERE id = $1",
            ] {
                sqlx::query(sql)
                    .bind(self.tenant)
                    .execute(c.conn())
                    .await
                    .unwrap();
            }
            c.commit().await.unwrap();
        }
    }

    fn assertion(
        authenticator: &mut SoftPasskey,
        options: &serde_json::Value,
    ) -> serde_json::Value {
        let options: RequestChallengeResponse = serde_json::from_value(options.clone()).unwrap();
        let credential = authenticator
            .do_authentication(Url::parse(ORIGIN).unwrap(), options)
            .unwrap();
        serde_json::to_value(credential).unwrap()
    }

    /// The same session token, issued `secs` earlier.
    fn aged(token: &str, secs: i64) -> String {
        let payload = token.split('.').nth(1).unwrap();
        let mut claims: serde_json::Value = serde_json::from_slice(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(payload)
                .unwrap(),
        )
        .unwrap();
        claims["iat"] = (claims["iat"].as_i64().unwrap() - secs).into();
        jsonwebtoken::encode(
            &jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256),
            &claims,
            &jsonwebtoken::EncodingKey::from_secret(SECRET.as_bytes()),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn a_passkey_is_registered_and_then_required() {
        let Some(h) = Harness::new(true).await else {
            return;
        };
        let (key_id, api_key) = h.key("laptop").await;
        let token = h.session(&api_key).await;

        // Adding one needs a recent sign-in.
        let (status, body) = h
            .call(
                "POST",
                "/v1/auth/passkeys/registration",
                Some(&aged(&token, 600)),
                None,
            )
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        assert_eq!(body["code"], "reauth_required");

        let mut laptop = SoftPasskey::new(true);
        let (laptop_id, _) = h.register(&mut laptop, &token, "Laptop").await;

        // The key now needs a second factor, and the passkey is offered.
        let (status, body) = h
            .call(
                "POST",
                "/v1/auth/api-key",
                None,
                Some(serde_json::json!({ "api_key": api_key })),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["mfa_required"], true);
        assert_eq!(body["methods"], serde_json::json!(["passkey"]));
        let allowed = &body["passkey"]["publicKey"]["allowCredentials"];
        assert_eq!(allowed.as_array().unwrap().len(), 1);
        assert_eq!(allowed[0]["id"], laptop_id);

        let challenge = body["challenge"].clone();
        let credential = assertion(&mut laptop, &body["passkey"]);
        let finish = serde_json::json!({ "challenge": challenge, "credential": credential });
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

        // A signature that does not verify is refused, and spends the login.
        let (_, body) = h
            .call(
                "POST",
                "/v1/auth/api-key",
                None,
                Some(serde_json::json!({ "api_key": api_key })),
            )
            .await;
        let mut forged = assertion(&mut laptop, &body["passkey"]);
        forged["response"]["signature"] = serde_json::json!("MEUCIQDvAAAA");
        let (status, refused) = h
            .call(
                "POST",
                "/v1/auth/mfa/passkey",
                None,
                Some(serde_json::json!({ "challenge": body["challenge"], "credential": forged })),
            )
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{refused}");
        assert_eq!(refused["code"], "passkey_not_accepted");
        let (status, _) = h
            .call(
                "POST",
                "/v1/auth/mfa/totp",
                None,
                Some(serde_json::json!({ "challenge": body["challenge"], "code": "123456" })),
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "the challenge is spent");

        // The API key alone cannot add an authenticator app beside it.
        let (status, body) = h
            .call(
                "POST",
                "/v1/auth/mfa/totp/enroll",
                None,
                Some(serde_json::json!({ "api_key": api_key })),
            )
            .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(body["code"], "passkey_enrolled");

        let (status, body) = h
            .call("GET", "/v1/auth/mfa/totp/status", Some(&token), None)
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["passkeys"], 1);
        assert_eq!(body["passkeys_enabled"], true);

        // A second one, then sign in with it and nothing else.
        let mut phone = SoftPasskey::new(true);
        let (phone_id, user_handle) = h.register(&mut phone, &token, "Phone").await;
        let (status, body) = h
            .call("POST", "/v1/auth/passkey/challenge", None, None)
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(body["options"].get("mediation").is_none());
        let mut options = body["options"].clone();
        // A platform passkey finds itself; the software one must be told.
        options["publicKey"]["allowCredentials"] =
            serde_json::json!([{ "type": "public-key", "id": phone_id }]);
        let mut credential = assertion(&mut phone, &options);
        credential["response"]["userHandle"] = user_handle.clone();
        let (status, body) = h
            .call(
                "POST",
                "/v1/auth/passkey",
                None,
                Some(
                    serde_json::json!({ "challenge": body["challenge"], "credential": credential }),
                ),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["tenant_id"], h.tenant.to_string());

        // A handle that is not the passkey's finds nothing.
        let (_, body) = h
            .call("POST", "/v1/auth/passkey/challenge", None, None)
            .await;
        let mut options = body["options"].clone();
        options["publicKey"]["allowCredentials"] =
            serde_json::json!([{ "type": "public-key", "id": phone_id }]);
        let mut credential = assertion(&mut phone, &options);
        credential["response"]["userHandle"] = serde_json::json!(
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(Uuid::new_v4().as_bytes())
        );
        let (status, _) = h
            .call(
                "POST",
                "/v1/auth/passkey",
                None,
                Some(
                    serde_json::json!({ "challenge": body["challenge"], "credential": credential }),
                ),
            )
            .await;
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
                Some(serde_json::json!({ "label": "Work laptop" })),
            )
            .await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{body}");

        let (status, body) = h
            .call(
                "DELETE",
                &format!("/v1/auth/passkeys/{laptop_hex}"),
                Some(&aged(&token, 600)),
                None,
            )
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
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
                    Some(serde_json::json!({ "label": "x" })),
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
        let mut row = webauthn_store::list(scope.conn(), key_id)
            .await
            .unwrap()
            .remove(0);
        drop(scope);
        let (other, _) = h.key("other").await;
        row.api_key_id = other;
        let mut scope = h.pool.begin_tenant(&TenantId(h.tenant)).await.unwrap();
        let refused = webauthn_store::add(scope.conn(), &row).await;
        assert!(
            matches!(refused, Err(wslvault_core::VaultError::ValidationError { ref field, .. }) if field == "passkey"),
            "{refused:?}"
        );
        drop(scope);

        h.cleanup().await;
    }

    /// A flood of sign-in starts, which need no credential, leaves room for
    /// a login's second factor.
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
        assert!(passkeys.start_second_factor("login", &[pk]).await.is_some());
    }

    #[tokio::test]
    async fn switched_off_the_routes_are_not_there() {
        let Some(h) = Harness::new(false).await else {
            return;
        };
        let (_, api_key) = h.key("laptop").await;
        let token = h.session(&api_key).await;
        for (method, uri) in [
            ("GET", "/v1/auth/passkeys"),
            ("POST", "/v1/auth/passkeys/registration"),
            ("POST", "/v1/auth/passkey/challenge"),
        ] {
            let (status, body) = h.call(method, uri, Some(&token), None).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{uri}: {body}");
        }
        let (status, body) = h
            .call("GET", "/v1/auth/mfa/totp/status", Some(&token), None)
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["passkeys_enabled"], false);
        h.cleanup().await;
    }
}
