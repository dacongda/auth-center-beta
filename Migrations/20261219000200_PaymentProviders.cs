using AuthCenter.Data;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

namespace AuthCenter.Migrations;

[DbContext(typeof(AuthCenterDbContext))]
[Migration("20261219000200_PaymentProviders")]
public sealed class PaymentProviders : Migration
{
    protected override void Up(MigrationBuilder migrationBuilder) => migrationBuilder.Sql("""
        CREATE UNIQUE INDEX ix_provider_sub_type ON provider(sub_type) WHERE type = 'Payment';
        INSERT INTO provider (name, display_name, type, sub_type, created_at)
        SELECT 'payment_' || lower(channel) || '_' || left(callback_id::text, 8), channel, 'Payment', channel, now()
        FROM payment_bindings ON CONFLICT (sub_type) WHERE type = 'Payment' DO NOTHING;
        """);

    protected override void Down(MigrationBuilder migrationBuilder) => migrationBuilder.DropIndex("ix_provider_sub_type", "provider");
}
