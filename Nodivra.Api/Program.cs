using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;
using Nodivra.Api.Security;
using Nodivra.Api.Setup;
using Nodivra.Infrastructure.Data;
using Nodivra.Infrastructure.Entities;
using Nodivra.Infrastructure.Security;
using Nodivra.Shared;

var builder = WebApplication.CreateBuilder(args);

// ======================================================
// DATABASE CONFIGURATION (bestaande omgeving)
// ======================================================

if (builder.Environment.IsDevelopment() &&
    Environment.MachineName.Equals(
        "DJSKIN-PC", StringComparison.OrdinalIgnoreCase))
{
    builder.Configuration["ConnectionStrings:NodivraDatabase"] =
        @"Server=DJSKIN-PC\SQLEXPRESS;Database=Nodivra;Integrated Security=True;TrustServerCertificate=True;";
}

var connectionString =
    builder.Configuration.GetConnectionString("NodivraDatabase");

var configKey = "ConnectionStrings:NodivraDatabase";

var configSource =
    ((IConfigurationRoot)builder.Configuration).Providers
    .Reverse()
    .FirstOrDefault(provider => provider.TryGet(configKey, out _));

Console.WriteLine($"NODIVRA SQL CONFIGURATIEBRON | {configSource}");

if (!string.IsNullOrWhiteSpace(connectionString))
{
    var sql = new Microsoft.Data.SqlClient.SqlConnectionStringBuilder(
        connectionString);

    Console.WriteLine(
        "NODIVRA SQL CHECK | " +
        $"Server: {sql.DataSource} | " +
        $"Database: {sql.InitialCatalog} | " +
        $"Windows Auth: {sql.IntegratedSecurity} | " +
        $"Windows User: {System.Security.Principal.WindowsIdentity.GetCurrent().Name}");

    builder.Services.AddDbContext<NodivraDbContext>(
        options => options.UseSqlServer(connectionString));
}
else
{
    Console.WriteLine("NODIVRA SQL CHECK | Connectionstring ontbreekt");
}

// ======================================================
// BESTAANDE SERVICES
// ======================================================

builder.Services.AddSingleton<SetupBootstrapGuard>();
builder.Services.AddScoped<SetupDatabaseService>();
builder.Services.AddScoped<NodivraPermissionChecker>();
builder.Services.AddControllers();
builder.Services.AddOpenApi();

builder.Services.AddScoped<
    Nodivra.Infrastructure.Users.NodivraUserDirectoryRepository>();
builder.Services.AddScoped<
    Nodivra.Infrastructure.Users.NodivraUserMutationRepository>();
builder.Services.AddScoped<
    Nodivra.Infrastructure.Users.NodivraProfileRepository>();

// ======================================================
// AUTHENTICATIE: GEBRUIKERS (JWT) EN AGENTS (EIGEN TOKEN)
// ======================================================

var configuredJwtKey = builder.Configuration["Security:ApiJwtSigningKey"];

if (string.IsNullOrWhiteSpace(configuredJwtKey))
{
    throw new InvalidOperationException(
        "NODIVRA API signing key is missing.");
}

var jwtKeyBytes = Convert.FromBase64String(configuredJwtKey);

if (jwtKeyBytes.Length < 32)
{
    throw new InvalidOperationException(
        "NODIVRA API signing key is too short.");
}
