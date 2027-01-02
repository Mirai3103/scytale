-- name: ListDistinctKEKIDs :many
SELECT DISTINCT kek_id
FROM deks
ORDER BY kek_id;

-- name: GetDEKByPurpose :one
SELECT id, purpose, kek_id, dek_version, wrapped_dek, created_at
FROM deks
WHERE purpose = $1;

-- name: InsertDEK :exec
INSERT INTO deks (id, purpose, kek_id, dek_version, wrapped_dek)
VALUES ($1, $2, $3, $4, $5);
