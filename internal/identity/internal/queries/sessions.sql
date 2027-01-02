-- name: InsertUserSession :exec
INSERT INTO user_sessions (id, user_id, token_hash, client_type, created_at, last_seen_at, expires_at)
VALUES ($1, $2, $3, $4, $5, $6, $7);

-- name: GetUserSessionByTokenHash :one
SELECT s.id,
       s.user_id,
       s.client_type,
       s.created_at,
       s.last_seen_at,
       s.expires_at,
       u.email,
       u.name,
       u.is_instance_admin
FROM user_sessions s
JOIN users u ON u.id = s.user_id
WHERE s.token_hash = $1
  AND s.client_type = 'web';

-- name: TouchUserSession :execrows
UPDATE user_sessions
SET last_seen_at = $2
WHERE id = $1
  AND last_seen_at <= sqlc.arg(threshold)::timestamptz;

-- name: DeleteUserSession :execrows
DELETE FROM user_sessions
WHERE id = $1;

-- name: DeleteExpiredUserSessions :execrows
DELETE FROM user_sessions
WHERE expires_at <= $1
   OR (client_type = 'web' AND last_seen_at <= $2);
