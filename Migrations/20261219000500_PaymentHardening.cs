using AuthCenter.Data;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

namespace AuthCenter.Migrations;

[DbContext(typeof(AuthCenterDbContext))]
[Migration("20261219000500_PaymentHardening")]
public sealed class PaymentHardening : Migration
{
    protected override void Up(MigrationBuilder migrationBuilder) => migrationBuilder.Sql("""
        ALTER TABLE payment_bindings ADD COLUMN is_active boolean NOT NULL DEFAULT TRUE, ADD COLUMN disabled_at timestamp with time zone NULL;
        ALTER TABLE payment_bindings DROP CONSTRAINT fk_payment_bindings_application_application_id;
        ALTER TABLE payment_bindings ADD CONSTRAINT fk_payment_bindings_application_application_id
            FOREIGN KEY (application_id) REFERENCES application(id) ON DELETE RESTRICT;
        ALTER TABLE payment_orders ADD COLUMN product_public_id character varying(64) NULL;
        WITH ranked AS (
            SELECT order_no, row_number() OVER (PARTITION BY application_id, app_order_no ORDER BY created_at, order_no) AS rn
            FROM payment_orders WHERE app_order_no IS NOT NULL
        )
        UPDATE payment_orders o SET app_order_no = NULL FROM ranked r
        WHERE o.order_no = r.order_no AND r.rn > 1;
        UPDATE payment_orders o SET product_public_id = p.public_id
        FROM payment_products p WHERE o.product_id = p.id AND o.product_public_id IS NULL;
        DROP INDEX ix_payment_orders_application_id_app_order_no;
        CREATE UNIQUE INDEX ux_payment_orders_application_id_app_order_no
            ON payment_orders(application_id, app_order_no) WHERE app_order_no IS NOT NULL;
        CREATE INDEX ix_payment_orders_status_updated_at ON payment_orders(status, updated_at);
        CREATE INDEX ix_payment_orders_created_at ON payment_orders(created_at);
        CREATE TABLE payment_tickets (
            ticket_hash character varying(128) NOT NULL CONSTRAINT pk_payment_tickets PRIMARY KEY,
            order_no character varying(64) NOT NULL,
            application_id integer NOT NULL,
            expires_at timestamp with time zone NOT NULL,
            created_at timestamp with time zone NOT NULL
        );
        CREATE INDEX ix_payment_tickets_order_no ON payment_tickets(order_no);
        """);

    protected override void Down(MigrationBuilder migrationBuilder) => migrationBuilder.Sql("""
        DROP TABLE payment_tickets;
        DROP INDEX ix_payment_orders_created_at;
        DROP INDEX ix_payment_orders_status_updated_at;
        DROP INDEX ux_payment_orders_application_id_app_order_no;
        CREATE INDEX ix_payment_orders_application_id_app_order_no ON payment_orders(application_id, app_order_no);
        ALTER TABLE payment_orders DROP COLUMN product_public_id;
        ALTER TABLE payment_bindings DROP CONSTRAINT fk_payment_bindings_application_application_id;
        ALTER TABLE payment_bindings ADD CONSTRAINT fk_payment_bindings_application_application_id
            FOREIGN KEY (application_id) REFERENCES application(id) ON DELETE CASCADE;
        ALTER TABLE payment_bindings DROP COLUMN is_active, DROP COLUMN disabled_at;
        """);
}
