using System;
using Microsoft.EntityFrameworkCore.Migrations;
using Npgsql.EntityFrameworkCore.PostgreSQL.Metadata;

#nullable disable

namespace AuthCenter.Migrations;

public partial class UserSshKeys : Migration
{
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AddColumn<bool>(
            name: "allow_bulk_ssh_keys", table: "group", type: "boolean", nullable: false, defaultValue: false);

        migrationBuilder.CreateTable(
            name: "user_ssh_keys",
            columns: table => new
            {
                id = table.Column<int>(type: "integer", nullable: false)
                    .Annotation("Npgsql:ValueGenerationStrategy", NpgsqlValueGenerationStrategy.IdentityByDefaultColumn),
                user_id = table.Column<string>(type: "text", nullable: false),
                public_key = table.Column<string>(type: "text", nullable: false),
                fingerprint = table.Column<string>(type: "text", nullable: false),
                created_at = table.Column<DateTime>(type: "timestamp with time zone", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("pk_user_ssh_keys", x => x.id);
                table.ForeignKey(
                    name: "fk_user_ssh_keys_user_user_id", column: x => x.user_id,
                    principalTable: "user", principalColumn: "id", onDelete: ReferentialAction.Cascade);
            });

        migrationBuilder.CreateIndex(
            name: "ix_user_ssh_keys_user_id_fingerprint", table: "user_ssh_keys",
            columns: new[] { "user_id", "fingerprint" }, unique: true);
    }

    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropTable(name: "user_ssh_keys");
        migrationBuilder.DropColumn(name: "allow_bulk_ssh_keys", table: "group");
    }
}
