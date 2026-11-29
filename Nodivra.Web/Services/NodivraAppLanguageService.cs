
using System.Data;
using Microsoft.EntityFrameworkCore;
using Nodivra.Infrastructure.Data;

namespace Nodivra.Web.Services;

public sealed class NodivraAppLanguageService
{
    private readonly NodivraDbContext _database;

    public NodivraAppLanguageService(
        NodivraDbContext database)
    {
        _database = database;
    }

    // ==============================================
    // SUPPORTED LANGUAGES
    // ==============================================

    public static bool IsSupported(string? language)
    {
        return language is "nl-NL" or "en-US";
    }

    // ==============================================
    // GET DEFAULT APPLICATION LANGUAGE
    // ==============================================

    public async Task<string> GetDefaultAsync(
        CancellationToken cancellationToken = default)
    {
        var connection =
            _database.Database.GetDbConnection();

        var openedHere =
            connection.State != ConnectionState.Open;

        if (openedHere)
        {
            await connection.OpenAsync(
                cancellationToken);
        }

        try
        {
            await using var command =
                connection.CreateCommand();

            command.CommandText = """
                SELECT [DefaultLanguage]
                FROM [dbo].[NodivraAppSettings]
                WHERE [Id] = 1;
                """;

            var value = await command.ExecuteScalarAsync(
                cancellationToken);

            var language = value?.ToString();

            if (!IsSupported(language))
            {
                throw new InvalidOperationException(
                    "NODIVRA default language is missing or invalid.");
            }

            return language!;
        }
        finally
        {
            if (openedHere)
            {
                await connection.CloseAsync();
            }
        }
    }

    // ==============================================
    // SAVE DEFAULT APPLICATION LANGUAGE
    //
    // Authorization is verified by the calling
    // server-side administration page.
    // ==============================================

    public async Task SetDefaultAsync(
        string language,
        CancellationToken cancellationToken = default)
    {
        if (!IsSupported(language))
        {
            throw new ArgumentException(
                "Unsupported application language.",
                nameof(language));
        }

        var connection =
            _database.Database.GetDbConnection();

        var openedHere =
            connection.State != ConnectionState.Open;

        if (openedHere)
        {
            await connection.OpenAsync(
                cancellationToken);
        }

        try
        {
            await using var command =
                connection.CreateCommand();

            command.CommandText = """
                UPDATE [dbo].[NodivraAppSettings]
                SET
                    [DefaultLanguage] = @language,
                    [UpdatedUtc] = SYSDATETIMEOFFSET()
                WHERE [Id] = 1;
                """;

            var parameter = command.CreateParameter();

            parameter.ParameterName = "@language";
            parameter.Value = language;

            command.Parameters.Add(parameter);

            var affected =
                await command.ExecuteNonQueryAsync(
                    cancellationToken);

            if (affected != 1)
            {
                throw new InvalidOperationException(
                    "NODIVRA default language could not be saved.");
            }
        }
        finally
        {
            if (openedHere)
            {
                await connection.CloseAsync();
            }
        }
    }
}
