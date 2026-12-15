//! SCIM 2.0 Group endpoint handlers (RFC 7644 §3).
//!
//! Provides the five standard SCIM group operations backed by a pluggable
//! [`ScimStore`] (in-memory or PostgreSQL) that is shared via `ScimState`.
//!
//! Group `displayName` values map directly to wslvault policy names.  When
//! a user is added to a group, the matching policy is appended to their
//! `PrincipalRecord`; when a user is removed the policy is withdrawn.

use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    Json,
};
use chrono::Utc;
use tracing::{error, info, warn};
use uuid::Uuid;

use super::{
    schemas::{
        PatchOpType, ScimError, ScimGroup, ScimListParams, ScimListResponse, ScimMemberRef,
        ScimMeta, SCHEMA_GROUP,
    },
    ScimState,
};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Builds an absolute location URI for a group resource.
fn group_location(id: &str) -> String {
    format!("/scim/v2/Groups/{id}")
}

/// Builds a populated `ScimMeta` for a group.
fn group_meta(id: &str, created: &str, last_modified: &str) -> ScimMeta {
    ScimMeta {
        resource_type: "Group".to_string(),
        created: created.to_string(),
        last_modified: last_modified.to_string(),
        location: group_location(id),
        version: None,
    }
}

/// Returns a 404 SCIM error response.
fn not_found(id: &str) -> impl IntoResponse {
    (
        StatusCode::NOT_FOUND,
        Json(ScimError::new(404, format!("Group '{id}' not found"))),
    )
}

/// Returns a 409 SCIM error response for uniqueness conflicts.
fn conflict(detail: impl Into<String>) -> impl IntoResponse {
    (
        StatusCode::CONFLICT,
        Json(ScimError::new(409, detail).with_type("uniqueness")),
    )
}

/// Returns a 400 SCIM error response.
fn bad_request(detail: impl Into<String>) -> impl IntoResponse {
    (StatusCode::BAD_REQUEST, Json(ScimError::new(400, detail)))
}

/// Returns a 500 SCIM error response.
fn internal_error(detail: impl Into<String>) -> impl IntoResponse {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(ScimError::new(500, detail)),
    )
}

/// Parses a basic SCIM filter of the form `displayName eq "value"`.
///
/// Returns `Some(value)` when the filter targets `displayName`; `None`
/// otherwise.  Unsupported filter expressions result in an unfiltered list.
fn parse_display_name_filter(filter: &str) -> Option<String> {
    let parts: Vec<&str> = filter.trim().splitn(3, ' ').collect();
    if parts.len() == 3
        && parts[0].eq_ignore_ascii_case("displayName")
        && parts[1].eq_ignore_ascii_case("eq")
    {
        return Some(parts[2].trim().trim_matches('"').to_string());
    }
    None
}

/// Adds a policy to a user's `PrincipalRecord` in the principal store.
///
/// Idempotent: a policy already present is left alone. A member with no
/// principal is skipped (nothing to grant to). `Err` means the store could not
/// be read or written; the handler must then fail the request so the IdP
/// retries, instead of believing access moved when it did not.
/// Tenant SCIM-provisioned principals are created under (see `create_user`).
const SCIM_TENANT: &str = "scim";

fn add_policy_to_principal(
    state: &ScimState,
    user_id: &str,
    policy_name: &str,
) -> Result<(), String> {
    // SCIM users are stored under the "scim" tenant by create_user, so the
    // record is located by scanning that tenant.
    let records = match state.principals.list_principals(SCIM_TENANT) {
        Ok(r) => r,
        Err(e) => {
            warn!(error = %e, "could not list principals during policy sync");
            return Err(e.to_string());
        }
    };

    let Some(record) = records.into_iter().find(|r| r.id == user_id) else {
        warn!(
            user_id = %user_id,
            "SCIM: group member has no matching principal; not granting"
        );
        return Ok(());
    };

    if record.policies.iter().any(|p| p == policy_name) {
        return Ok(()); // Already granted — group sync is idempotent.
    }

    let mut merged = record.policies.clone();
    merged.push(policy_name.to_string());

    match state
        .principals
        .update_policies(SCIM_TENANT, user_id, merged)
    {
        Ok(()) => {
            info!(
                user_id = %user_id,
                policy = %policy_name,
                "SCIM: policy granted to principal"
            );
            Ok(())
        }
        Err(e) => {
            error!(
                user_id = %user_id,
                policy = %policy_name,
                error = %e,
                "SCIM: FAILED to grant policy; failing the request so the IdP retries"
            );
            Err(e.to_string())
        }
    }
}

/// Removes a policy from a user's `PrincipalRecord`. `Err` as for
/// [`add_policy_to_principal`]; this is the direction where a swallowed
/// failure leaves a deprovisioned user with access.
fn remove_policy_from_principal(
    state: &ScimState,
    user_id: &str,
    policy_name: &str,
) -> Result<(), String> {
    let records = match state.principals.list_principals(SCIM_TENANT) {
        Ok(r) => r,
        Err(e) => {
            warn!(error = %e, "could not list principals during policy removal");
            return Err(e.to_string());
        }
    };

    let Some(record) = records.into_iter().find(|r| r.id == user_id) else {
        // Nothing to revoke from. Not an error: the user may already be gone.
        return Ok(());
    };

    if !record.policies.iter().any(|p| p == policy_name) {
        return Ok(()); // Already revoked.
    }

    let remaining: Vec<String> = record
        .policies
        .iter()
        .filter(|p| p.as_str() != policy_name)
        .cloned()
        .collect();

    match state
        .principals
        .update_policies(SCIM_TENANT, user_id, remaining)
    {
        Ok(()) => {
            info!(
                user_id = %user_id,
                policy = %policy_name,
                "SCIM: policy revoked from principal"
            );
            Ok(())
        }
        Err(e) => {
            error!(
                user_id = %user_id,
                policy = %policy_name,
                error = %e,
                "SCIM: FAILED to revoke policy; failing the request so the IdP retries"
            );
            Err(e.to_string())
        }
    }
}

/// Response for a principal-store failure during group sync. 500 makes the
/// IdP retry; the group change is not saved, so the retry redoes all of it.
fn sync_failed(detail: String) -> axum::response::Response {
    internal_error(format!("could not update member policies: {detail}")).into_response()
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

/// `POST /scim/v2/Groups` — provision a new SCIM group.
///
/// Returns 201 Created with a `Location` header.  The group's `displayName`
/// is treated as a wslvault policy name.
pub async fn create_group(
    State(state): State<ScimState>,
    Json(mut body): Json<ScimGroup>,
) -> impl IntoResponse {
    if body.display_name.trim().is_empty() {
        return bad_request("displayName must not be empty").into_response();
    }

    // Enforce uniqueness of displayName (maps to a policy name).
    match state
        .store
        .group_exists_by_display_name(&body.display_name)
        .await
    {
        Ok(true) => {
            return conflict(format!(
                "Group with displayName '{}' already exists",
                body.display_name
            ))
            .into_response();
        }
        Ok(false) => {}
        Err(e) => {
            warn!(error = %e, "SCIM store error checking group uniqueness");
            return internal_error("group store unavailable").into_response();
        }
    }

    let group_id = Uuid::now_v7().to_string();
    let now = Utc::now().to_rfc3339();

    body.id = Some(group_id.clone());
    body.schemas = vec![SCHEMA_GROUP.to_string()];
    body.meta = Some(group_meta(&group_id, &now, &now));

    // Sync initial members to principal store.
    for member in &body.members {
        if let Err(e) = add_policy_to_principal(&state, &member.value, &body.display_name) {
            return sync_failed(e);
        }
    }

    if let Err(e) = state.store.insert_group(&body).await {
        warn!(error = %e, "SCIM store error inserting group");
        return internal_error("group store unavailable").into_response();
    }

    info!(group_id = %group_id, display_name = %body.display_name, "SCIM group created");

    let mut headers = HeaderMap::new();
    if let Ok(location) = group_location(&group_id).parse() {
        headers.insert("Location", location);
    }

    (StatusCode::CREATED, headers, Json(body)).into_response()
}

/// `GET /scim/v2/Groups/:id` — retrieve a single group.
///
/// Returns 200 OK or a 404 SCIM error.
pub async fn get_group(
    State(state): State<ScimState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    match state.store.get_group(&id).await {
        Ok(Some(group)) => (StatusCode::OK, Json(group)).into_response(),
        Ok(None) => not_found(&id).into_response(),
        Err(e) => {
            warn!(error = %e, "SCIM store error getting group");
            internal_error("group store unavailable").into_response()
        }
    }
}

/// `GET /scim/v2/Groups` — list groups with optional filter and pagination.
pub async fn list_groups(
    State(state): State<ScimState>,
    Query(params): Query<ScimListParams>,
) -> impl IntoResponse {
    let filter_display_name = params.filter.as_deref().and_then(parse_display_name_filter);

    let start_index = params.start_index.unwrap_or(1).max(1);
    let page_size = params.count.unwrap_or(100);
    let offset = start_index.saturating_sub(1);

    match state
        .store
        .list_groups(filter_display_name.as_deref(), offset, page_size)
        .await
    {
        Ok((page, total)) => (
            StatusCode::OK,
            Json(ScimListResponse::new(page, total, start_index)),
        )
            .into_response(),
        Err(e) => {
            warn!(error = %e, "SCIM store error listing groups");
            internal_error("group store unavailable").into_response()
        }
    }
}

/// `PUT /scim/v2/Groups/:id` — fully replace a group resource.
///
/// Syncs member policy assignments: members in the new list receive the group
/// policy; members removed from the list lose it.
pub async fn replace_group(
    State(state): State<ScimState>,
    Path(id): Path<String>,
    Json(mut body): Json<ScimGroup>,
) -> impl IntoResponse {
    if body.display_name.trim().is_empty() {
        return bad_request("displayName must not be empty").into_response();
    }

    let existing = match state.store.get_group(&id).await {
        Ok(Some(g)) => g,
        Ok(None) => return not_found(&id).into_response(),
        Err(e) => {
            warn!(error = %e, "SCIM store error getting group for replace");
            return internal_error("group store unavailable").into_response();
        }
    };

    // Revoke the old grant from every old member, then grant the new one to
    // every new member. Both steps are idempotent, so this covers member
    // changes and a rename alike. Diffing members under the NEW name alone
    // left a renamed group's members holding the old policy for good.
    for member in &existing.members {
        if let Err(e) = remove_policy_from_principal(&state, &member.value, &existing.display_name)
        {
            return sync_failed(e);
        }
    }
    for member in &body.members {
        if let Err(e) = add_policy_to_principal(&state, &member.value, &body.display_name) {
            return sync_failed(e);
        }
    }

    // Preserve server-assigned ID, timestamps.
    body.id = Some(id.clone());
    body.schemas = vec![SCHEMA_GROUP.to_string()];

    let created_ts = existing
        .meta
        .as_ref()
        .map(|m| m.created.clone())
        .unwrap_or_else(|| Utc::now().to_rfc3339());

    body.meta = Some(group_meta(&id, &created_ts, &Utc::now().to_rfc3339()));

    if let Err(e) = state.store.update_group(&body).await {
        warn!(error = %e, "SCIM store error replacing group");
        return internal_error("group store unavailable").into_response();
    }

    info!(group_id = %id, "SCIM group replaced");
    (StatusCode::OK, Json(body)).into_response()
}

/// `PATCH /scim/v2/Groups/:id` — apply patch operations to a group.
///
/// Supports `add members` / `remove members` and `replace displayName`.
/// Member additions/removals are synced to the principal store immediately.
pub async fn update_group(
    State(state): State<ScimState>,
    Path(id): Path<String>,
    Json(patch): Json<super::schemas::ScimPatchOp>,
) -> impl IntoResponse {
    let mut group = match state.store.get_group(&id).await {
        Ok(Some(g)) => g,
        Ok(None) => return not_found(&id).into_response(),
        Err(e) => {
            warn!(error = %e, "SCIM store error getting group for patch");
            return internal_error("group store unavailable").into_response();
        }
    };

    let original_name = group.display_name.clone();

    for op in patch.operations {
        match (op.op, op.path.as_deref(), op.value) {
            // Add member(s) to the group.
            (PatchOpType::Add, Some("members"), Some(val)) => {
                let policy_name = group.display_name.clone();
                if let Ok(new_members) = serde_json::from_value::<Vec<ScimMemberRef>>(val) {
                    for member in new_members {
                        if let Err(e) = add_policy_to_principal(&state, &member.value, &policy_name)
                        {
                            return sync_failed(e);
                        }
                        if !group.members.iter().any(|m| m.value == member.value) {
                            group.members.push(member);
                        }
                    }
                }
            }
            // Remove member(s) from the group.
            (PatchOpType::Remove, Some("members"), val) => {
                let policy_name = group.display_name.clone();
                if let Some(serde_json::Value::Array(items)) = val {
                    // Value is an array of {value: "<user_id>"} objects.
                    let ids_to_remove: Vec<String> = items
                        .iter()
                        .filter_map(|v| v.get("value")?.as_str().map(|s| s.to_string()))
                        .collect();
                    for user_id in &ids_to_remove {
                        if let Err(e) = remove_policy_from_principal(&state, user_id, &policy_name)
                        {
                            return sync_failed(e);
                        }
                    }
                    group.members.retain(|m| !ids_to_remove.contains(&m.value));
                } else {
                    // No value — remove all members.
                    for member in &group.members {
                        if let Err(e) =
                            remove_policy_from_principal(&state, &member.value, &group.display_name)
                        {
                            return sync_failed(e);
                        }
                    }
                    group.members.clear();
                }
            }
            // Replace the displayName (policy name).
            (
                PatchOpType::Replace,
                Some("displayName"),
                Some(serde_json::Value::String(new_name)),
            ) => {
                if !new_name.trim().is_empty() {
                    group.display_name = new_name;
                }
            }
            // Generic replace on the whole group object.
            (PatchOpType::Replace, None, Some(serde_json::Value::Object(map))) => {
                if let Some(serde_json::Value::String(dn)) = map.get("displayName") {
                    if !dn.trim().is_empty() {
                        group.display_name = dn.clone();
                    }
                }
            }
            _ => {
                // Unknown operation/path — ignored for forward compatibility.
            }
        }
    }

    // A rename moves the grant: members lose the old policy name and get the
    // new one. Without this they kept the old policy after the rename.
    if group.display_name != original_name {
        for member in &group.members {
            if let Err(e) = remove_policy_from_principal(&state, &member.value, &original_name)
                .and_then(|()| add_policy_to_principal(&state, &member.value, &group.display_name))
            {
                return sync_failed(e);
            }
        }
    }

    // Update lastModified.
    if let Some(meta) = group.meta.as_mut() {
        meta.last_modified = Utc::now().to_rfc3339();
    }

    if let Err(e) = state.store.update_group(&group).await {
        warn!(error = %e, "SCIM store error patching group");
        return internal_error("group store unavailable").into_response();
    }

    info!(group_id = %id, "SCIM group patched");
    (StatusCode::OK, Json(group)).into_response()
}

/// `DELETE /scim/v2/Groups/:id` — deprovision a group.
///
/// Removes the group's policy from all member principals, then deletes the
/// group record.  Returns 204 No Content on success.
pub async fn delete_group(
    State(state): State<ScimState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    // Revoke first, delete second. Deleting first meant a failed revoke could
    // never be retried: the IdP's retry found no group (404) and stopped.
    let group = match state.store.get_group(&id).await {
        Ok(Some(g)) => g,
        Ok(None) => return not_found(&id).into_response(),
        Err(e) => {
            warn!(error = %e, "SCIM store error getting group for delete");
            return internal_error("group store unavailable").into_response();
        }
    };

    for member in &group.members {
        if let Err(e) = remove_policy_from_principal(&state, &member.value, &group.display_name) {
            return sync_failed(e);
        }
    }

    let deleted_group = match state.store.delete_group(&id).await {
        Ok(Some(g)) => g,
        Ok(None) => return not_found(&id).into_response(),
        Err(e) => {
            warn!(error = %e, "SCIM store error deleting group");
            return internal_error("group store unavailable").into_response();
        }
    };

    info!(group_id = %id, display_name = %deleted_group.display_name, "SCIM group deleted");
    StatusCode::NO_CONTENT.into_response()
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_display_name_filter_eq() {
        let result = parse_display_name_filter(r#"displayName eq "admins""#);
        assert_eq!(result, Some("admins".to_string()));
    }

    #[test]
    fn parse_display_name_filter_non_display_name_returns_none() {
        let result = parse_display_name_filter(r#"id eq "123""#);
        assert_eq!(result, None);
    }

    #[test]
    fn parse_display_name_filter_empty_returns_none() {
        let result = parse_display_name_filter("");
        assert_eq!(result, None);
    }

    // ── Group → policy sync actually mutates ─────────────────────────────────
    //
    // These pin the defect where `add_policy_to_principal` and
    // `remove_policy_from_principal` located the record, logged
    // "(pending store API)" and changed nothing — so an IdP adding or removing
    // a user from a group was told it succeeded while access never moved.

    use crate::store::{PrincipalRecord, PrincipalStore};
    use wslvault_core::types::principal::AuthMethod;

    fn state_with_user(policies: &[&str]) -> (ScimState, String) {
        let principals = PrincipalStore::new();
        let id = "user-1".to_string();
        principals
            .create_principal(PrincipalRecord {
                id: id.clone(),
                tenant_id: SCIM_TENANT.to_string(),
                display_name: "Ada".into(),
                auth_method: AuthMethod::Oidc {
                    provider: "test-idp".into(),
                    subject: "ada".into(),
                },
                policies: policies.iter().map(|s| s.to_string()).collect(),
                created_at: chrono::Utc::now(),
            })
            .expect("seed principal");
        (ScimState::new(principals), id)
    }

    fn policies_of(state: &ScimState, id: &str) -> Vec<String> {
        state
            .principals
            .list_principals(SCIM_TENANT)
            .expect("list")
            .into_iter()
            .find(|r| r.id == id)
            .expect("principal exists")
            .policies
    }

    #[test]
    fn adding_a_group_member_grants_the_policy() {
        let (state, id) = state_with_user(&["default"]);
        add_policy_to_principal(&state, &id, "engineering").unwrap();
        let got = policies_of(&state, &id);
        assert!(
            got.contains(&"engineering".to_string()),
            "group membership must actually grant the policy, got {got:?}"
        );
        assert!(
            got.contains(&"default".to_string()),
            "existing policies kept"
        );
    }

    #[test]
    fn removing_a_group_member_revokes_the_policy() {
        let (state, id) = state_with_user(&["default", "engineering"]);
        remove_policy_from_principal(&state, &id, "engineering").unwrap();
        let got = policies_of(&state, &id);
        assert!(
            !got.contains(&"engineering".to_string()),
            "deprovisioning must actually revoke, got {got:?}"
        );
        assert!(
            got.contains(&"default".to_string()),
            "other policies untouched"
        );
    }

    #[test]
    fn group_sync_is_idempotent() {
        let (state, id) = state_with_user(&["engineering"]);
        add_policy_to_principal(&state, &id, "engineering").unwrap();
        assert_eq!(
            policies_of(&state, &id),
            vec!["engineering"],
            "no duplicate"
        );

        remove_policy_from_principal(&state, &id, "engineering").unwrap();
        remove_policy_from_principal(&state, &id, "engineering").unwrap();
        assert!(policies_of(&state, &id).is_empty());
    }

    #[test]
    fn a_member_with_no_principal_is_not_silently_ignored_as_success() {
        let (state, _) = state_with_user(&[]);
        // Must not panic, and must not invent a record.
        add_policy_to_principal(&state, "nobody", "engineering").unwrap();
        assert!(state
            .principals
            .list_principals(SCIM_TENANT)
            .unwrap()
            .iter()
            .all(|r| r.id != "nobody"));
    }

    fn group(name: &str, members: &[&str]) -> ScimGroup {
        serde_json::from_value(serde_json::json!({
            "schemas": [SCHEMA_GROUP],
            "displayName": name,
            "members": members.iter().map(|m| serde_json::json!({ "value": m })).collect::<Vec<_>>(),
        }))
        .unwrap()
    }

    async fn only_group_id(state: &ScimState) -> String {
        let (groups, _) = state.store.list_groups(None, 0, 10).await.unwrap();
        groups[0].id.clone().unwrap()
    }

    /// Renaming a group moves its grant. Members used to keep the old
    /// policy after a rename, and never got the new one.
    #[tokio::test]
    async fn renaming_a_group_by_patch_moves_its_policy() {
        let (state, id) = state_with_user(&["default"]);
        let created = create_group(State(state.clone()), Json(group("admins", &[&id])))
            .await
            .into_response();
        assert_eq!(created.status(), StatusCode::CREATED);
        assert!(policies_of(&state, &id).contains(&"admins".to_string()));

        let patch: super::super::schemas::ScimPatchOp = serde_json::from_value(serde_json::json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{ "op": "replace", "path": "displayName", "value": "readers" }],
        }))
        .unwrap();
        let gid = only_group_id(&state).await;
        let patched = update_group(State(state.clone()), Path(gid), Json(patch))
            .await
            .into_response();
        assert_eq!(patched.status(), StatusCode::OK);

        let got = policies_of(&state, &id);
        assert!(
            !got.contains(&"admins".to_string()),
            "old grant kept: {got:?}"
        );
        assert!(
            got.contains(&"readers".to_string()),
            "new grant missing: {got:?}"
        );
        assert!(got.contains(&"default".to_string()));
    }

    #[tokio::test]
    async fn renaming_a_group_by_put_moves_its_policy() {
        let (state, id) = state_with_user(&[]);
        let created = create_group(State(state.clone()), Json(group("admins", &[&id])))
            .await
            .into_response();
        assert_eq!(created.status(), StatusCode::CREATED);
        let gid = only_group_id(&state).await;

        let replaced = replace_group(
            State(state.clone()),
            Path(gid),
            Json(group("readers", &[&id])),
        )
        .await
        .into_response();
        assert_eq!(replaced.status(), StatusCode::OK);
        assert_eq!(policies_of(&state, &id), vec!["readers"]);
    }

    /// Deleting a group revokes from its members.
    #[tokio::test]
    async fn deleting_a_group_revokes_its_policy() {
        let (state, id) = state_with_user(&[]);
        let created = create_group(State(state.clone()), Json(group("admins", &[&id])))
            .await
            .into_response();
        assert_eq!(created.status(), StatusCode::CREATED);
        let gid = only_group_id(&state).await;

        let deleted = delete_group(State(state.clone()), Path(gid))
            .await
            .into_response();
        assert_eq!(deleted.status(), StatusCode::NO_CONTENT);
        assert!(policies_of(&state, &id).is_empty());
    }
}
