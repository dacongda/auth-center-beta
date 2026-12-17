using AuthCenter.Data;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

namespace AuthCenter.Migrations;

[DbContext(typeof(AuthCenterDbContext))]
[Migration("20261217000000_GroupPasswordPolicy")]
public sealed class GroupPasswordPolicy : Migration
{
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AddColumn<bool>("require_initial_password_change", "group", nullable: false, defaultValue: true);
        migrationBuilder.AddColumn<int>("password_min_length", "group", nullable: false, defaultValue: 12);
        migrationBuilder.AddColumn<bool>("password_is_initial", "user", nullable: false, defaultValue: false);
    }

    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropColumn("password_is_initial", "user");
        migrationBuilder.DropColumn("password_min_length", "group");
        migrationBuilder.DropColumn("require_initial_password_change", "group");
    }
}
