using AuthCenter.Data;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

namespace AuthCenter.Migrations;

[DbContext(typeof(AuthCenterDbContext))]
[Migration("20261216000000_VirtualGroups")]
public sealed class VirtualGroups : Migration
{
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.Sql("""
            ALTER TABLE "group"
                ADD COLUMN is_virtual boolean NOT NULL DEFAULT false,
                ADD COLUMN virtual_parent_id integer CONSTRAINT fk_group_group_virtual_parent_id REFERENCES "group"(id) ON DELETE RESTRICT,
                ADD COLUMN virtual_parent_chain text,
                ADD CONSTRAINT ck_group_virtual_chain CHECK (
                    (is_virtual AND virtual_parent_id IS NOT NULL AND virtual_parent_chain IS NOT NULL
                     AND parent_id = 0 AND parent_chain = '' AND cardinality(default_roles) = 0)
                    OR (NOT is_virtual AND virtual_parent_id IS NULL AND virtual_parent_chain IS NULL));
            DROP INDEX ix_group_name;
            CREATE UNIQUE INDEX ix_group_name ON "group"(name) WHERE NOT is_virtual;
            CREATE UNIQUE INDEX ix_group_virtual_parent_id_name ON "group"(virtual_parent_id, name) WHERE is_virtual;

            ALTER TABLE application ADD COLUMN virtual_group_ids integer[] NOT NULL DEFAULT '{}'::integer[];
            ALTER TABLE "user" ADD COLUMN virtual_group_ids integer[] NOT NULL DEFAULT '{}'::integer[];
            CREATE INDEX ix_user_virtual_group_ids ON "user" USING gin (virtual_group_ids);
            """);
    }

    protected override void Down(MigrationBuilder migrationBuilder)
    {
        // PostgreSQL drops the dependent indexes and constraints with their columns.
        migrationBuilder.DropColumn("virtual_group_ids", "user");
        migrationBuilder.DropColumn("virtual_group_ids", "application");
        migrationBuilder.Sql("""
            DELETE FROM "group" WHERE is_virtual;
            DROP INDEX ix_group_name;
            ALTER TABLE "group" DROP COLUMN virtual_parent_id, DROP COLUMN virtual_parent_chain, DROP COLUMN is_virtual;
            CREATE UNIQUE INDEX ix_group_name ON "group"(name);
            """);
    }
}
