using AuthCenter.Data;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

namespace AuthCenter.Migrations;

[DbContext(typeof(AuthCenterDbContext))]
[Migration("20261219000000_FeatureChanges")]
public sealed class FeatureChanges : Migration
{
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.CreateTable("feature_changes", table => new
        {
            key = table.Column<string>(nullable: false),
            version = table.Column<int>(nullable: false),
            enabled = table.Column<bool>(nullable: false),
            actor_id = table.Column<string>(nullable: false),
            totp_step = table.Column<long>(nullable: false),
            reason = table.Column<string>(maxLength: 200, nullable: false),
            changed_at = table.Column<DateTime>(nullable: false)
        }, constraints: table => table.PrimaryKey("pk_feature_changes", x => new { x.key, x.version }));
        migrationBuilder.CreateIndex("ix_feature_changes_actor_id_totp_step", "feature_changes",
            new[] { "actor_id", "totp_step" }, unique: true);
    }

    protected override void Down(MigrationBuilder migrationBuilder) => migrationBuilder.DropTable("feature_changes");
}
