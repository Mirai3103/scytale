-- name: InsertAuditEvent :exec
INSERT INTO audit_log (
    id, occurred_at, event_type, outcome, scope, organization_id, project_id,
    request_id, actor_kind, actor_id, actor_name, target_id, target_name,
    environment_name, folder_path, client_ip, user_agent, credential_type,
    repeat_count, collapsed_minute, payload
) VALUES (
    $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21
);
