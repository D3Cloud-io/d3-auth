-- AUTH-ADR-011: registration keys. An owner-issued credential that registers apps from a manifest.
CREATE TABLE "registration_key" (
    "id" UUID NOT NULL,
    "name" TEXT NOT NULL,
    "lookup" TEXT NOT NULL,
    "secret_hash" TEXT NOT NULL,
    "allowed_hosts" TEXT[],
    "created_by_id" UUID,
    "created_at" TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "expires_at" TIMESTAMPTZ,
    "last_used_at" TIMESTAMPTZ,
    "revoked_at" TIMESTAMPTZ,

    CONSTRAINT "registration_key_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX "registration_key_lookup_key" ON "registration_key"("lookup");

ALTER TABLE "registration_key" ADD CONSTRAINT "registration_key_created_by_id_fkey" FOREIGN KEY ("created_by_id") REFERENCES "user"("id") ON DELETE SET NULL ON UPDATE CASCADE;

ALTER TABLE "app" ADD COLUMN "registered_by_key_id" UUID;

ALTER TABLE "app" ADD CONSTRAINT "app_registered_by_key_id_fkey" FOREIGN KEY ("registered_by_key_id") REFERENCES "registration_key"("id") ON DELETE SET NULL ON UPDATE CASCADE;
