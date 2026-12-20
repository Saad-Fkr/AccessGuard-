using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

namespace AccessGuard.Data.Migrations;

[DbContext(typeof(AppDbContext))]
[Migration("20261220163000_AddExternalAlerts")]
public sealed class AddExternalAlerts : Migration
{
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.CreateTable("ExternalAlerts", columns: t => new
        {
            Id = t.Column<long>(type: "INTEGER", nullable: false).Annotation("Sqlite:Autoincrement", true),
            AuditEventId = t.Column<long>(type: "INTEGER", nullable: false),
            Source = t.Column<string>(type: "TEXT", nullable: false),
            ExternalIncidentId = t.Column<string>(type: "TEXT", nullable: false),
            Detector = t.Column<string>(type: "TEXT", nullable: false),
            Severity = t.Column<string>(type: "TEXT", nullable: false),
            SourceIp = t.Column<string>(type: "TEXT", nullable: false),
            DestinationIp = t.Column<string>(type: "TEXT", nullable: false),
            FirstSeenUtc = t.Column<DateTime>(type: "TEXT", nullable: false),
            LastSeenUtc = t.Column<DateTime>(type: "TEXT", nullable: false),
            IngestedAtUtc = t.Column<DateTime>(type: "TEXT", nullable: false),
            AlertCount = t.Column<int>(type: "INTEGER", nullable: false),
            MaxRequestsPerWindow = t.Column<int>(type: "INTEGER", nullable: true),
            MaxDistinctPortsPerWindow = t.Column<int>(type: "INTEGER", nullable: true),
            Confidence = t.Column<double>(type: "REAL", nullable: true),
            Summary = t.Column<string>(type: "TEXT", nullable: false),
            DeduplicationKey = t.Column<string>(type: "TEXT", nullable: false)
        }, constraints: c =>
        {
            c.PrimaryKey("PK_ExternalAlerts", x => x.Id);
            c.ForeignKey("FK_ExternalAlerts_AuditEvents_AuditEventId", x => x.AuditEventId, "AuditEvents", "Id", onDelete: ReferentialAction.Restrict);
        });
        migrationBuilder.CreateIndex("IX_ExternalAlerts_AuditEventId", "ExternalAlerts", "AuditEventId", unique: true);
        migrationBuilder.CreateIndex("IX_ExternalAlerts_SourceIp", "ExternalAlerts", "SourceIp");
        migrationBuilder.CreateIndex("IX_ExternalAlerts_DeduplicationKey", "ExternalAlerts", "DeduplicationKey", unique: true);
    }

    protected override void Down(MigrationBuilder migrationBuilder) => migrationBuilder.DropTable("ExternalAlerts");
}
