using Microsoft.Data.SqlClient;

namespace Nodivra.Infrastructure.Data;

public static class NodivraProductionDatabasePolicy
{
    public static string Validate(
        string? connectionString)
    {
        if (string.IsNullOrWhiteSpace(connectionString))
        {
            throw new InvalidOperationException(
                "NODIVRA SQL | Production database " +
                "configuration is missing.");
        }

        var sql =
            new SqlConnectionStringBuilder(
                connectionString);

        // ==============================================
        // DATABASE TARGET
        // ==============================================

        if (string.IsNullOrWhiteSpace(sql.DataSource) ||
            string.IsNullOrWhiteSpace(sql.InitialCatalog))
        {
            throw new InvalidOperationException(
                "NODIVRA SQL | Server and database " +
                "must be configured.");
        }

        string[] systemDatabases =
        [
            "master",
            "model",
            "msdb",
            "tempdb"
        ];

        if (systemDatabases.Contains(
                sql.InitialCatalog,
                StringComparer.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException(
                "NODIVRA SQL | A dedicated Nodivra " +
                "database is required.");
        }

        // ==============================================
        // WINDOWS INTEGRATED SECURITY
        // ==============================================

        if (!sql.IntegratedSecurity ||
            !string.IsNullOrWhiteSpace(sql.UserID) ||
            !string.IsNullOrWhiteSpace(sql.Password))
        {
            throw new InvalidOperationException(
                "NODIVRA SQL | Production requires " +
                "Windows integrated authentication.");
        }

        // ==============================================
        // ENCRYPTED DATABASE CONNECTION
        // ==============================================

        if (!SqlConnectionEncryptOption.Mandatory
                .Equals(sql.Encrypt) &&

            !SqlConnectionEncryptOption.Strict
                .Equals(sql.Encrypt))
        {
            throw new InvalidOperationException(
                "NODIVRA SQL | Production database " +
                "encryption is required.");
        }

        if (sql.TrustServerCertificate)
        {
            throw new InvalidOperationException(
                "NODIVRA SQL | Unvalidated database " +
                "certificates are not permitted.");
        }

        if (!string.IsNullOrWhiteSpace(
                sql.AttachDBFilename))
        {
            throw new InvalidOperationException(
                "NODIVRA SQL | Attached database files " +
                "are not permitted.");
        }

        if (sql.PersistSecurityInfo)
        {
            throw new InvalidOperationException(
                "NODIVRA SQL | PersistSecurityInfo " +
                "must be disabled.");
        }

        return sql.ConnectionString;
    }
}
