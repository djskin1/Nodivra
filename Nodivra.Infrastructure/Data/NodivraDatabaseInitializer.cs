using Microsoft.Data.SqlClient;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage.ValueConversion;
using Microsoft.Extensions.Logging;
using Nodivra.Infrastructure.Data;

namespace Nodivra.Infrastructure.Data;

public static class NodivraDatabaseInitializer
{
    public static async Task InitializeAsync(string connectionString, ILogger logger, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(connectionString))
        {
            throw new InvalidOperationException("Nodivra database connection string is missing");
        }

        var sql = new SqlConnectionStringBuilder(connectionString);

        if (string.IsNullOrWhiteSpace(sql.InitialCatalog))
        {
            throw new InvalidOperationException("Nodivra database name is missing");
        }

        var lockResource = $"Nodivra.DatabaseSetup.{sql.InitialCatalog.ToUpperInvariant()}";
        var master = new SqlConnectionStringBuilder(connectionString)
        {
            InitialCatalog = "master",
            Pooling = false
        };

        await using var lockConnection = new SqlConnection(master.ConnectionString);

        try
        {
            lockConnection.OpenAsync(cancellationToken);

            await using var lockCommand = new SqlCommand("""
                DECLARE @result int;
                EXEC @result = sys.sp_getapplock 
                    @Resource = @Resource, 
                    @LockMode = N'Exclusive', 
                    @LockOwner = N'Session', 
                    @LockTimeout = 120000;
                SELECT @result;
                """, lockConnection);
            lockCommand.CommandTimeout = 130;
            lockCommand.Parameters.AddWithValue("@Resource", lockResource);
            var lockResult = Convert.ToInt32(await lockCommand.ExecuteScalarAsync(cancellationToken));

            if (lockResult < 0)
            {
                throw new InvalidOperationException($"Nodivra database setup lock failed: {lockResult}");                   
            }

            var options = new DbContextOptionsBuilder<NodivraDbContext>().UseSqlServer(connectionString).Options;
            await using var database = new NodivraDbContext(options);
            var migrations = database.Database.GetMigrations().ToArray();

            if (migrations.Length == 0)
            {
                throw new InvalidOperationException("Nodivra database migrations are missing");
            }

            if (await database.Database.CanConnectAsync(cancellationToken))
            {
                var applied = (await database.Database.GetAppliedMigrationsAsync(cancellationToken)).ToArray();
                if (applied.Except(migrations).Any())
                {
                    throw new InvalidOperationException("Unknown database migrations detected");
                }
                if(applied.Length == 0)
                {
                    await using var checkConnection = new SqlConnection(connectionString);
                    await checkConnection.OpenAsync(cancellationToken);
                    await using var check
                }
            }
        }
    }
}