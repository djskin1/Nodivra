using Microsoft.EntityFrameworkCore;
using Nodivra.Infrastructure.Entities;

namespace Nodivra.Infrastructure.Data;

public sealed class NodivraDbContext : DbContext
{
    public NodivraDbContext(
        DbContextOptions<NodivraDbContext> options)
        : base(options)
    {
    }

    // ==================================================
    // DEVICES
    // ==================================================

    public DbSet<DeviceRecord> Devices =>
        Set<DeviceRecord>();

    // ==================================================
    // ROLES AND PERMISSIONS
    // ==================================================

    public DbSet<RoleRecord> Roles =>
        Set<RoleRecord>();

    public DbSet<PermissionRecord> Permissions =>
        Set<PermissionRecord>();

    public DbSet<RolePermissionRecord> RolePermissions =>
        Set<RolePermissionRecord>();

    // ==================================================
    // USERS
    // ==================================================

    public DbSet<NodivraUserRecord> Users =>
        Set<NodivraUserRecord>();

    public DbSet<NodivraUserRoleRecord> UserRoles =>
        Set<NodivraUserRoleRecord>();

    // ==================================================
    // MFA
    // ==================================================

    public DbSet<UserMfaRecord> UserMfa =>
        Set<UserMfaRecord>();

    public DbSet<UserMfaRecoveryCodeRecord> MfaRecoveryCodes =>
        Set<UserMfaRecoveryCodeRecord>();

    public DbSet<UserMfaLoginChallengeRecord> MfaLoginChallenges =>
        Set<UserMfaLoginChallengeRecord>();

    // ==================================================
    // PASSKEYS
    // ==================================================

    public DbSet<NodivraPasskeyRecord> UserPasskeys =>
        Set<NodivraPasskeyRecord>();

    // ==================================================
    // DATABASE MODEL CONFIGURATION
    // ==================================================

    protected override void OnModelCreating(
        ModelBuilder modelBuilder)
    {
        base.OnModelCreating(modelBuilder);

        // ==============================================
        // DEVICES - BESTAANDE CONFIGURATIE
        // ==============================================

        modelBuilder.Entity<DeviceRecord>(entity =>
        {
            entity.ToTable("Devices");

            entity.HasKey(x => x.Id);

            entity.Property(x => x.ComputerName)
                .HasMaxLength(255)
                .IsRequired();

            entity.HasIndex(x => x.ComputerName);

            entity.Property(x => x.OperatingSystem)
                .HasMaxLength(255);

            entity.Property(x => x.AgentVersion)
                .HasMaxLength(50);

            entity.Property(x => x.InventoryJson)
                .HasColumnType("nvarchar(max)")
                .IsRequired();
        });

        // ==============================================
        // PASSKEYS - NIEUWE CONFIGURATIE
        // ==============================================

        modelBuilder.Entity<NodivraPasskeyRecord>(entity =>
        {
            entity.ToTable("UserPasskeys");

            entity.HasKey(x => x.Id);

            entity.Property(x => x.CredentialId)
                .HasMaxLength(1024)
                .IsRequired();

            entity.HasIndex(x => x.CredentialId)
                .IsUnique();

            entity.Property(x => x.PublicKey)
                .HasColumnType("varbinary(max)")
                .IsRequired();

            entity.Property(x => x.UserHandle)
                .HasMaxLength(16)
                .IsRequired();

            entity.Property(x => x.Name)
                .HasMaxLength(100)
                .IsRequired();

            entity.HasIndex(x => x.UserId);

            entity.HasOne(x => x.User)
                .WithMany()
                .HasForeignKey(x => x.UserId)
                .OnDelete(DeleteBehavior.Cascade);
        });
    }

    // ====================================================
    // Security
    // ====================================================
    public DbSet<SecurityAuditEventRecord> SecurityAuditEvents => Set<SecurityAuditEventRecord>();
}
