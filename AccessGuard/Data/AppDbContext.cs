using Microsoft.AspNetCore.DataProtection.EntityFrameworkCore;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;
namespace AccessGuard.Data;

public class AppUser : IdentityUser {
    public string FullName { get; set; } = "";
    public bool IsActive { get; set; } = true;
}
public class RolePermission {
    public string Role { get; set; } = "";
    public string Permission { get; set; } = "";
}
public class AuditEvent {
    public long Id { get; set; }
    public DateTime Time { get; set; } = DateTime.UtcNow;
    public string ActorId { get; set; } = "";
    public string Actor { get; set; } = "";
    public string Action { get; set; } = "";
    public string Resource { get; set; } = "";
    public string Result { get; set; } = "";
    public string Ip { get; set; } = "";
    public string TargetId { get; set; } = "";
    public string SearchText { get; set; } = "";
    public DateTime? IncidentWindowStart { get; set; }
}
public class IncidentReview {
    public long Id { get; set; }
    public long AlertId { get; set; }
    public DateTime Time { get; set; } = DateTime.UtcNow;
    public string Actor { get; set; } = "";
    public string Status { get; set; } = "nouveau";
    public string Severity { get; set; } = "moyenne";
    public string? OwnerId { get; set; }
    public string? Owner { get; set; }
    public string Note { get; set; } = "";
}
public class ExternalAlert {
    public long Id { get; set; }
    public long AuditEventId { get; set; }
    public string Source { get; set; } = "DARKTRACE-LAB";
    public string ExternalIncidentId { get; set; } = "";
    public string Detector { get; set; } = "";
    public string Severity { get; set; } = "elevee";
    public string SourceIp { get; set; } = "";
    public string DestinationIp { get; set; } = "";
    public DateTime FirstSeenUtc { get; set; }
    public DateTime LastSeenUtc { get; set; }
    public DateTime IngestedAtUtc { get; set; } = DateTime.UtcNow;
    public int AlertCount { get; set; } = 1;
    public int? MaxRequestsPerWindow { get; set; }
    public int? MaxDistinctPortsPerWindow { get; set; }
    public double? Confidence { get; set; }
    public string Summary { get; set; } = "";
    public string DeduplicationKey { get; set; } = "";
}
public class AppDbContext(DbContextOptions<AppDbContext> options) : IdentityDbContext<AppUser>(options), IDataProtectionKeyContext {
    public DbSet<DataProtectionKey> DataProtectionKeys => Set<DataProtectionKey>();
    public DbSet<RolePermission> RolePermissions => Set<RolePermission>();
    public DbSet<AuditEvent> AuditEvents => Set<AuditEvent>();
    public DbSet<IncidentReview> IncidentReviews => Set<IncidentReview>();
    public DbSet<ExternalAlert> ExternalAlerts => Set<ExternalAlert>();
    protected override void OnModelCreating(ModelBuilder b) {
        base.OnModelCreating(b);
        if(!Database.IsNpgsql()) b.Ignore<DataProtectionKey>();
        b.Entity<AppUser>().Property(x=>x.FullName).HasMaxLength(80);
        b.Entity<RolePermission>().HasKey(x=>new{x.Role,x.Permission});
        b.Entity<AuditEvent>().HasIndex(x=>x.Time);
        b.Entity<AuditEvent>().HasIndex(x=>x.ActorId);
        b.Entity<IncidentReview>().HasIndex(x=>new{x.AlertId,x.Id});
        b.Entity<IncidentReview>().HasOne<AuditEvent>().WithMany().HasForeignKey(x=>x.AlertId).OnDelete(DeleteBehavior.Restrict);
        b.Entity<ExternalAlert>().HasIndex(x=>x.AuditEventId).IsUnique();
        b.Entity<ExternalAlert>().HasIndex(x=>x.SourceIp);
        b.Entity<ExternalAlert>().HasIndex(x=>x.DeduplicationKey).IsUnique();
        b.Entity<ExternalAlert>().HasOne<AuditEvent>().WithMany().HasForeignKey(x=>x.AuditEventId).OnDelete(DeleteBehavior.Restrict);
    }
    public override Task<int> SaveChangesAsync(CancellationToken token=default) {
        if(ChangeTracker.Entries().Any(e=>(e.Entity is AuditEvent or IncidentReview or ExternalAlert) && (e.State is EntityState.Modified or EntityState.Deleted)))
            throw new InvalidOperationException("Le journal est en ajout seul.");
        foreach(var e in ChangeTracker.Entries<AuditEvent>().Where(e=>e.State==EntityState.Added)) e.Entity.SearchText=AccessGuard.Security.SearchText.Normalize(e.Entity.Actor+" "+e.Entity.Action+" "+e.Entity.Resource);
        return base.SaveChangesAsync(token);
    }
}
