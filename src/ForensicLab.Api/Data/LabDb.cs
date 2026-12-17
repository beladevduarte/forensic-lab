using ForensicLab.Api.Domain;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage.ValueConversion;

namespace ForensicLab.Api.Data;

public class LabDb(DbContextOptions<LabDb> options) : DbContext(options)
{
    public DbSet<Case> Cases => Set<Case>();
    public DbSet<Evidence> Evidence => Set<Evidence>();
    public DbSet<CustodyEvent> Custody => Set<CustodyEvent>();
    public DbSet<TimelineEvent> Timeline => Set<TimelineEvent>();
    public DbSet<Finding> Findings => Set<Finding>();

    protected override void ConfigureConventions(ModelConfigurationBuilder b)
    {
        b.Properties<DateTime>().HaveConversion<UtcConverter>();
        b.Properties<DateTime?>().HaveConversion<NullableUtcConverter>();
    }

    protected override void OnModelCreating(ModelBuilder m)
    {
        m.Entity<Case>().HasIndex(c => c.Number).IsUnique();
        m.Entity<Case>().Property(c => c.Status).HasConversion<string>();

        m.Entity<Evidence>().HasIndex(e => new { e.CaseId, e.Label }).IsUnique();
        m.Entity<Evidence>().HasIndex(e => e.Sha256);
        m.Entity<Evidence>().Property(e => e.Kind).HasConversion<string>();
        m.Entity<Evidence>().Property(e => e.LastVerification).HasConversion<string>();

        m.Entity<CustodyEvent>().ToTable("CustodyEvents");
        m.Entity<CustodyEvent>().HasIndex(c => new { c.CaseId, c.Seq }).IsUnique();

        m.Entity<TimelineEvent>().ToTable("TimelineEvents");
        m.Entity<TimelineEvent>().HasIndex(t => new { t.CaseId, t.Timestamp });
        m.Entity<Finding>().ToTable("Findings");
    }

    /// <summary>
    /// Cria o banco e as travas que não dependem do código: a cadeia de custódia só aceita
    /// inclusão e os hashes de uma evidência registrada não mudam, nem por SQL direto.
    /// </summary>
    public void Initialize()
    {
        Database.EnsureCreated();
        Database.ExecuteSqlRaw("""
            CREATE TRIGGER IF NOT EXISTS custody_no_update BEFORE UPDATE ON CustodyEvents
            BEGIN SELECT RAISE(ABORT, 'cadeia de custódia aceita apenas inclusão'); END;
            """);
        Database.ExecuteSqlRaw("""
            CREATE TRIGGER IF NOT EXISTS custody_no_delete BEFORE DELETE ON CustodyEvents
            BEGIN SELECT RAISE(ABORT, 'cadeia de custódia aceita apenas inclusão'); END;
            """);
        Database.ExecuteSqlRaw("""
            CREATE TRIGGER IF NOT EXISTS evidence_hash_frozen BEFORE UPDATE OF Md5, Sha1, Sha256, Size, StoredPath ON Evidence
            BEGIN SELECT RAISE(ABORT, 'hash de evidência registrada não pode mudar'); END;
            """);
        Database.ExecuteSqlRaw("""
            CREATE TRIGGER IF NOT EXISTS evidence_no_delete BEFORE DELETE ON Evidence
            BEGIN SELECT RAISE(ABORT, 'evidência registrada não pode ser apagada'); END;
            """);
    }
}

internal class UtcConverter() : ValueConverter<DateTime, DateTime>(
    v => v.Kind == DateTimeKind.Utc ? v : v.ToUniversalTime(),
    v => DateTime.SpecifyKind(v, DateTimeKind.Utc));

internal class NullableUtcConverter() : ValueConverter<DateTime?, DateTime?>(
    v => v == null ? v : v.Value.Kind == DateTimeKind.Utc ? v : v.Value.ToUniversalTime(),
    v => v == null ? v : DateTime.SpecifyKind(v.Value, DateTimeKind.Utc));
