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

    // ==============================================
    // DEVICES
    // ==============================================

    public DbSet<DeviceRecord> Devices =>
        Set<DeviceRecord>();

    public DbSet<NodivraAgentCredentialRecord> AgentCredentials =>
        Set<NodivraAgentCredentialRecord>();

    // ==============================================
    // ROLES AND PERMISSIONS
    // ==============================================

    public DbSet<RoleRecord> Roles =>
        Set<RoleRecord>();

    public DbSet<PermissionRecord> Permissions =>
        Set<PermissionRecord>();

    public DbSet<RolePermissionRecord> RolePermissions =>
        Set<RolePermissionRecord>();

    // ==============================================
    // USERS
    // ==============================================

    public DbSet<NodivraUserRecord> Users =>
        Set<NodivraUserRecord>();

    public DbSet<NodivraUserRoleRecord> UserRoles =>
        Set<NodivraUserRoleRecord>();

    // ==============================================
    // MFA
    // ==============================================

    public DbSet<UserMfaRecord> UserMfa =>
        Set<UserMfaRecord>();

    public DbSet<UserMfaRecoveryCodeRecord> MfaRecoveryCodes =>
        Set<UserMfaRecoveryCodeRecord>();

    public DbSet<UserMfaLoginChallengeRecord> MfaLoginChallenges =>
        Set<UserMfaLoginChallengeRecord>();

    // ==============================================
    // DATABASE MODEL CONFIGURATION
    // ==============================================

    protected override void OnModelCreating(
        ModelBuilder modelBuilder)
    {
        base.OnModelCreating(modelBuilder);

        modelBuilder.Entity<DeviceRecord>(entity =>
        {
            entity.ToTable("Devices");

            entity.HasKey(x => x.Id);

            entity.Property(x => x.ComputerName)
                .HasMaxLength(255)
                .IsRequired();

            entity.HasIndex(x => x.ComputerName);

            entity.HasIndex(x => x.AgentId)
                .IsUnique()
                .HasFilter("[AgentId] IS NOT NULL");

            entity.Property(x => x.OperatingSystem)
                .HasMaxLength(255);

            entity.Property(x => x.AgentVersion)
                .HasMaxLength(50);

            entity.Property(x => x.InventoryJson)
                .HasColumnType("nvarchar(max)")
                .IsRequired();

            // Deze property bestaat al in jouw model
            // maar is geen databasekolom.
            entity.Ignore(x => x.Devices);
        });

        modelBuilder.Entity<NodivraAgentCredentialRecord>(
            entity =>
            {
                entity.ToTable("AgentCredentials", "dbo");

                entity.HasKey(x => x.Id);

                entity.Property(x => x.Name)
                    .HasMaxLength(100)
                    .IsRequired();

                entity.Property(x => x.TokenHash)
                    .HasMaxLength(64)
                    .IsRequired();

                entity.HasIndex(x => x.TokenHash)
                    .IsUnique();
            });
    }
}