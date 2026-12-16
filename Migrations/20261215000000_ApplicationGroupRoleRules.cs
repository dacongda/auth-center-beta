using AuthCenter.Data;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

namespace AuthCenter.Migrations;

[DbContext(typeof(AuthCenterDbContext))]
[Migration("20261215000000_ApplicationGroupRoleRules")]
public sealed class ApplicationGroupRoleRules : Migration
{
    protected override void Up(MigrationBuilder migrationBuilder) =>
        migrationBuilder.AddColumn<string>(
            name: "group_role_rules", table: "application", type: "jsonb",
            nullable: false, defaultValueSql: "'[]'::jsonb");

    protected override void Down(MigrationBuilder migrationBuilder) =>
        migrationBuilder.DropColumn(name: "group_role_rules", table: "application");
}
