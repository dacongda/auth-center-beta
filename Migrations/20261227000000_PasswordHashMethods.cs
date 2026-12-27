using AuthCenter.Data;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

namespace AuthCenter.Migrations;

[DbContext(typeof(AuthCenterDbContext))]
[Migration("20261227000000_PasswordHashMethods")]
public sealed class PasswordHashMethods : Migration
{
    protected override void Up(MigrationBuilder migrationBuilder) => migrationBuilder.Sql("""
        ALTER TABLE "group" ADD COLUMN password_hash_method text NOT NULL DEFAULT 'bcrypt';
        ALTER TABLE "user" ADD COLUMN password_hash_method text NOT NULL DEFAULT 'bcrypt',
                           ADD COLUMN password_salt text;
        """);

    protected override void Down(MigrationBuilder migrationBuilder) => migrationBuilder.Sql("""
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM "user" WHERE password_hash_method <> 'bcrypt' AND password IS NOT NULL) THEN
                RAISE EXCEPTION 'Reset non-bcrypt passwords with bcrypt before rolling back password hash support';
            END IF;
        END $$;
        ALTER TABLE "user" DROP COLUMN password_salt, DROP COLUMN password_hash_method;
        ALTER TABLE "group" DROP COLUMN password_hash_method;
        """);
}
