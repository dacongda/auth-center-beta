using AuthCenter.Data;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

namespace AuthCenter.Migrations;

[DbContext(typeof(AuthCenterDbContext))]
[Migration("20261225000000_SystemSettings")]
public sealed class SystemSettings : Migration
{
    protected override void Up(MigrationBuilder migrationBuilder) => migrationBuilder.Sql("""
        CREATE TABLE system_settings (
            id integer NOT NULL CONSTRAINT pk_system_settings PRIMARY KEY,
            default_login_group_id integer NULL
                CONSTRAINT fk_system_settings_group_default_login_group_id
                REFERENCES "group"(id) ON DELETE SET NULL,
            updated_at timestamp with time zone NOT NULL,
            updated_by text NULL,
            CONSTRAINT ck_system_settings_singleton CHECK (id = 1)
        );
        CREATE INDEX ix_system_settings_default_login_group_id ON system_settings(default_login_group_id);
        """);

    protected override void Down(MigrationBuilder migrationBuilder) => migrationBuilder.DropTable("system_settings");
}
