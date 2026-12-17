using AuthCenter.Data;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

namespace AuthCenter.Migrations;

[DbContext(typeof(AuthCenterDbContext))]
[Migration("20261217000200_GroupPasswordCharacterRules")]
public sealed class GroupPasswordCharacterRules : Migration
{
    protected override void Up(MigrationBuilder migrationBuilder) =>
        migrationBuilder.AddColumn<string[]>("password_required_characters", "group", type: "text[]", nullable: false,
            defaultValueSql: "ARRAY['uppercase','lowercase','digit','special']::text[]");

    protected override void Down(MigrationBuilder migrationBuilder) =>
        migrationBuilder.DropColumn("password_required_characters", "group");
}
