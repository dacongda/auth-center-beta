using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace AuthCenter.Migrations;

/// <summary>Give every existing and newly-created account its own credential generation.</summary>
public partial class AccountSecurityStamp : Migration
{
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AddColumn<string>(
            name: "security_stamp",
            table: "user",
            type: "text",
            nullable: false,
            defaultValueSql: "replace(gen_random_uuid()::text, '-', '')");

        // Old versions deleted only the user row. Do not let legacy orphan credentials attach to a future account.
        migrationBuilder.Sql("""
            DELETE FROM "web_authn_credential" AS credential
            WHERE NOT EXISTS (SELECT 1 FROM "user" AS account WHERE account."id" = credential."user_id");
            DELETE FROM "user_thirdpart_infos" AS binding
            WHERE NOT EXISTS (SELECT 1 FROM "user" AS account WHERE account."id" = binding."user_id");
            DELETE FROM "user_sessions" AS session
            WHERE NOT EXISTS (SELECT 1 FROM "user" AS account WHERE account."id" = session."user_id");
            """);
    }

    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropColumn(name: "security_stamp", table: "user");
    }
}
