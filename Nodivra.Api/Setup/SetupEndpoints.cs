using System.Net;
using Microsoft.AspNetCore.Authorization;
using Microsoft.Data.SqlClient;

namespace Nodivra.Api.Setup;

public static class SetupEndpoints
{
    public static IEndpointRouteBuilder MapSetupEndpoints(
        this IEndpointRouteBuilder app)
    {
        // Setup mag zonder gebruikers-JWT.
        // De endpoints zijn uitsluitend in Development
        // geregistreerd en voeren eigen controles uit.
        var group = app.MapGroup("/api/setup")
            .AllowAnonymous();

        group.MapGet("/status", GetStatusAsync);

        group.MapPost("/initialize", InitializeAsync);

        return app;
    }

    private static bool IsLocalRequest(HttpContext context)
    {
        var remoteIp =
            context.Connection.RemoteIpAddress;

        if (remoteIp?.IsIPv4MappedToIPv6 == true)
        {
            remoteIp = remoteIp.MapToIPv4();
        }

        return remoteIp is not null &&
               IPAddress.IsLoopback(remoteIp);
    }

    private static async Task<IResult> GetStatusAsync(
        HttpContext context,
        SetupDatabaseService service,
        CancellationToken cancellationToken)
    {
        if (!IsLocalRequest(context))
        {
            return Results.NotFound();
        }

        var status = await service.GetStatusAsync(
            cancellationToken);

        return Results.Ok(status);
    }

    private static async Task<IResult> InitializeAsync(
        HttpContext context,
        SetupBootstrapGuard guard,
        SetupDatabaseService service,
        ILogger<SetupDatabaseService> logger,
        CancellationToken cancellationToken)
    {
        if (!IsLocalRequest(context))
        {
            return Results.NotFound();
        }

        if (!guard.IsConfigured)
        {
            return Results.Problem(
                "Bootstrap token is not configured.",
                statusCode: 503);
        }

        var suppliedToken =
            context.Request.Headers[
                "X-Nodivra-Setup-Token"].ToString();

        if (!guard.IsValid(suppliedToken))
        {
            return Results.Unauthorized();
        }

        try
        {
            await service.InitializeAsync(
                cancellationToken);

            var status = await service.GetStatusAsync(
                cancellationToken);

            return Results.Ok(status);
        }
        catch (Exception ex)
            when (ex is SqlException ||
                  ex is InvalidOperationException)
        {
            logger.LogError(
                ex,
                "NODIVRA database setup failed.");

            return Results.Problem(
                "Database setup failed. Check API logs.",
                statusCode: 503);
        }
    }
}