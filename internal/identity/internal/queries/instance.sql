-- name: InstanceInitialized :one
SELECT (initialized_at IS NOT NULL)::boolean AS initialized
FROM instance;
