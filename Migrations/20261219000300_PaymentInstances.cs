using AuthCenter.Data;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

namespace AuthCenter.Migrations;

[DbContext(typeof(AuthCenterDbContext))]
[Migration("20261219000300_PaymentInstances")]
public sealed class PaymentInstances : Migration
{
    protected override void Up(MigrationBuilder migrationBuilder) => migrationBuilder.Sql("""
        ALTER TABLE provider ADD COLUMN payment_instance uuid, ADD COLUMN payment_settings text, ADD COLUMN payment_merchant text;
        UPDATE provider SET payment_instance = gen_random_uuid() WHERE type = 'Payment';
        ALTER TABLE payment_bindings ADD COLUMN provider_id integer;
        UPDATE payment_bindings b SET provider_id = p.id FROM provider p WHERE p.type = 'Payment' AND p.sub_type = b.channel;
        ALTER TABLE payment_events ADD COLUMN provider_id integer;
        UPDATE payment_events e SET provider_id = b.provider_id FROM payment_bindings b
            WHERE e.channel = b.channel AND e.application_id = b.application_id;
        ALTER TABLE payment_bindings DROP COLUMN channel, ADD CONSTRAINT pk_payment_bindings PRIMARY KEY (provider_id),
            ADD CONSTRAINT fk_payment_bindings_provider_provider_id FOREIGN KEY (provider_id) REFERENCES provider(id) ON DELETE RESTRICT;
        CREATE UNIQUE INDEX ix_payment_bindings_callback_id ON payment_bindings(callback_id);
        DROP INDEX ix_provider_sub_type;
        """);

    protected override void Down(MigrationBuilder migrationBuilder) => migrationBuilder.Sql("""
        CREATE UNIQUE INDEX ix_provider_sub_type ON provider(sub_type) WHERE type = 'Payment';
        ALTER TABLE payment_bindings ADD COLUMN channel text;
        UPDATE payment_bindings b SET channel = p.sub_type FROM provider p WHERE b.provider_id = p.id;
        ALTER TABLE payment_bindings DROP COLUMN provider_id, ADD CONSTRAINT pk_payment_bindings PRIMARY KEY (channel);
        DROP INDEX ix_payment_bindings_callback_id;
        ALTER TABLE payment_events DROP COLUMN provider_id;
        ALTER TABLE provider DROP COLUMN payment_instance, DROP COLUMN payment_settings, DROP COLUMN payment_merchant;
        """);
}
