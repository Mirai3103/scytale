-- name: InstanceInitialized :one
SELECT (initialized_at IS NOT NULL)::boolean AS initialized
FROM instance;

-- name: ClaimInstance :one
WITH claimed AS (
    UPDATE instance
    SET initialized_at = now()
    WHERE initialized_at IS NULL
    RETURNING id
)
SELECT EXISTS (SELECT 1 FROM instance) AS instance_exists,
       EXISTS (SELECT 1 FROM claimed) AS claimed;
