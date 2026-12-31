using AuthCenter.Data;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

namespace AuthCenter.Migrations;

[DbContext(typeof(AuthCenterDbContext))]
[Migration("20261229000000_OperationLogs")]
public sealed class OperationLogs : Migration
{
    protected override void Up(MigrationBuilder migrationBuilder) => migrationBuilder.Sql("""
        CREATE TABLE operation_logs (
            id uuid NOT NULL CONSTRAINT pk_operation_logs PRIMARY KEY,
            occurred_at timestamp with time zone NOT NULL,
            user_id text NULL,
            organization_id integer NULL,
            operation text NOT NULL,
            target_id text NULL,
            method text NOT NULL,
            ip_address text NULL,
            outcome text NOT NULL,
            status_code integer NOT NULL,
            trace_id text NOT NULL
        );
        CREATE INDEX ix_operation_logs_occurred_at_id ON operation_logs(occurred_at, id);
        CREATE INDEX ix_operation_logs_user_id_occurred_at_id ON operation_logs(user_id, occurred_at, id);
        CREATE INDEX ix_operation_logs_organization_id_occurred_at_id ON operation_logs(organization_id, occurred_at, id);
        """);

    protected override void Down(MigrationBuilder migrationBuilder) => migrationBuilder.DropTable("operation_logs");
}
