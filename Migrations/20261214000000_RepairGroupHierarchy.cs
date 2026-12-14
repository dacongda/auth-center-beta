using AuthCenter.Data;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

namespace AuthCenter.Migrations;

[DbContext(typeof(AuthCenterDbContext))]
[Migration("20261214000000_RepairGroupHierarchy")]
public sealed class RepairGroupHierarchy : Migration
{
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        // A single-parent cycle cannot be reached from a real root. Never keep its old tenant ID.
        // An invalid legacy name makes the path ambiguous, but does not change actual membership.
        migrationBuilder.Sql("""
            WITH RECURSIVE nodes AS (
                SELECT id, parent_id,
                       CASE WHEN name ~ '[^[:space:]]' AND strpos(name, '/') = 0 AND strpos(name, chr(92)) = 0
                            THEN name END AS segment
                FROM "group" WHERE id > 0
            ), paths(id, top_id, parent_chain) AS (
                SELECT id, 0, segment FROM nodes WHERE parent_id = 0
                UNION ALL
                SELECT c.id, CASE WHEN p.top_id = 0 THEN p.id ELSE p.top_id END,
                       p.parent_chain || '/' || c.segment
                FROM nodes c JOIN paths p ON c.parent_id = p.id
            )
            UPDATE "group" AS g
               SET top_id = p.top_id, parent_chain = COALESCE(p.parent_chain, '')
              FROM "group" AS original LEFT JOIN paths p ON p.id = original.id
             WHERE g.id = original.id AND (g.top_id IS DISTINCT FROM p.top_id
                 OR g.parent_chain IS DISTINCT FROM COALESCE(p.parent_chain, ''));
            """);
    }

    protected override void Down(MigrationBuilder migrationBuilder)
    {
        // Data only: the previous, inconsistent cache values cannot be reconstructed.
    }
}
