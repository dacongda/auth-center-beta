using AuthCenter.Data;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

namespace AuthCenter.Migrations;

[DbContext(typeof(AuthCenterDbContext))]
[Migration("20261226000000_DefaultLoginUserChoice")]
public sealed class DefaultLoginUserChoice : Migration
{
    protected override void Up(MigrationBuilder migrationBuilder) =>
        migrationBuilder.Sql("ALTER TABLE system_settings ADD COLUMN allow_user_choice boolean NOT NULL DEFAULT false;");

    protected override void Down(MigrationBuilder migrationBuilder) =>
        migrationBuilder.Sql("ALTER TABLE system_settings DROP COLUMN allow_user_choice;");
}
