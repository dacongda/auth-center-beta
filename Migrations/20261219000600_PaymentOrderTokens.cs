using AuthCenter.Data;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

namespace AuthCenter.Migrations;

[DbContext(typeof(AuthCenterDbContext))]
[Migration("20261219000600_PaymentOrderTokens")]
public sealed class PaymentOrderTokens : Migration
{
    protected override void Up(MigrationBuilder migrationBuilder) => migrationBuilder.Sql("""
        INSERT INTO payment_tickets (ticket_hash, order_no, application_id, expires_at, created_at)
        SELECT ticket_hash, order_no, application_id, ticket_expires_at, updated_at
        FROM payment_orders WHERE ticket_hash IS NOT NULL AND ticket_expires_at > CURRENT_TIMESTAMP
        ON CONFLICT (ticket_hash) DO NOTHING;

        ALTER TABLE payment_orders
            ALTER COLUMN provider_redirect_url TYPE text,
            ADD COLUMN buyer_id character varying(128) NULL,
            ADD COLUMN checkout_token text NULL,
            ADD COLUMN ticket_token text NULL,
            DROP COLUMN ticket_hash,
            DROP COLUMN ticket_expires_at;

        UPDATE payment_orders o SET product_public_id = p.public_id
        FROM payment_products p WHERE o.product_public_id IS NULL
            AND o.product_id = p.id AND o.application_id = p.application_id;
        """);

    protected override void Down(MigrationBuilder migrationBuilder) => migrationBuilder.Sql("""
        ALTER TABLE payment_orders
            ALTER COLUMN provider_redirect_url TYPE character varying(2000),
            DROP COLUMN buyer_id,
            DROP COLUMN checkout_token,
            DROP COLUMN ticket_token,
            ADD COLUMN ticket_hash character varying(128) NULL,
            ADD COLUMN ticket_expires_at timestamp with time zone NULL;

        UPDATE payment_orders o SET ticket_hash = t.ticket_hash, ticket_expires_at = t.expires_at
        FROM (
            SELECT DISTINCT ON (order_no) order_no, application_id, ticket_hash, expires_at
            FROM payment_tickets WHERE expires_at > CURRENT_TIMESTAMP
            ORDER BY order_no, expires_at DESC, ticket_hash
        ) t WHERE o.order_no = t.order_no AND o.application_id = t.application_id;
        CREATE UNIQUE INDEX ix_payment_orders_ticket_hash ON payment_orders(ticket_hash);
        """);
}
