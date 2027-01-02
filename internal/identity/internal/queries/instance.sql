-- name: InstanceInitialized :one
SELECT (initialized_at IS NOT NULL)::boolean AS initialized
FROM instance;

-- name: ClaimInstance :one
UPDATE instance
SET initialized_at = now()
WHERE initialized_at IS NULL
RETURNING id;
