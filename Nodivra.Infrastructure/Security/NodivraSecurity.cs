
using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.EntityFrameworkCore;
using Nodivra.Infrastructure.Data;
using Nodivra.Infrastructure.Entities;

namespace Nodivra.Infrastructure.Security;

// ======================================================
// NODIVRA SYSTEM ROLES
// ======================================================

public static class NodivraRoles
{
    public const string Administrator = "Administrator";

    public const string Technician = "Technician";

    public const string Auditor = "Auditor";

    public static readonly string[] All =
    [
        Administrator,
        Technician,
        Auditor
    ];
}

// ======================================================
// NODIVRA PERMISSIONS
// ======================================================

public static class NodivraPermissions
{
    // ==================================================
    // DASHBOARD
    // ==================================================

    public const string DashboardView =
        "dashboard.view";

    // ==================================================
    // DEVICES
    // ==================================================

    public const string DevicesView =
        "devices.view";

    public const string DevicesCreate =
        "devices.create";

    public const string DevicesManage =
        "devices.manage";

    public const string AgentSecurityPage =
    "pages.devices.agentsecurity.view";

    public const string DevicesDelete =
        "devices.delete";

    public const string AgentVersionsManage =
        "agentversions.manage";

    public const string InventoryView =
        "inventory.view";

    public const string EventLogsView =
        "eventlogs.view";

    // ==================================================
    // REPORTS
    // ==================================================

    public const string ReportsView =
        "reports.view";

    public const string ReportsCreate =
        "reports.create";

    public const string ReportsManage =
        "reports.manage";

    public const string ReportsExport =
        "reports.export";

    public const string ReportsSchedule =
        "reports.schedule";

    // ==================================================
    // LOCATIONS
    // ==================================================

    public const string LocationsView =
        "locations.view";

    public const string LocationsManage =
        "locations.manage";

    public const string DepartmentsView =
        "departments.view";

    public const string DepartmentsCreate =
        "departments.create";

    public const string DepartmentsManage =
        "departments.manage";

    public const string RoomsView =
        "rooms.view";

    public const string RoomsManage =
        "rooms.manage";

    // ==================================================
    // MONITORING
    // ==================================================

    public const string MonitoringView =
        "monitoring.view";

    public const string MonitoringAlertsManage =
        "monitoring.alerts.manage";

    public const string MonitoringRulesManage =
        "monitoring.rules.manage";

    public const string MonitoringServicesManage =
        "monitoring.services.manage";

    // ==================================================
    // PATCH MANAGEMENT
    // ==================================================

    public const string PatchesView =
        "patches.view";

    public const string PatchesManage =
        "patches.manage";

    // ==================================================
    // SOFTWARE MANAGEMENT
    // ==================================================

    public const string SoftwareView =
        "software.view";

    public const string SoftwareManage =
        "software.manage";

    // ==================================================
    // REMOTE ACCESS
    // ==================================================

    public const string RemoteAccess =
        "remote.access";

    public const string RemoteSessionsView =
        "remote.sessions.view";

    public const string RemoteHistoryView =
        "remote.history.view";

    // ==================================================
    // AUTOMATION
    // ==================================================

    public const string AutomationManage =
        "automation.manage";

    public const string AutomationExecute =
        "automation.execute";

    public const string JiraManage =
        "jira.manage";

    public const string AlertRulesManage =
        "alertrules.manage";

    // ==================================================
    // ADMINISTRATION
    // ==================================================

    public const string UsersManage =
        "users.manage";

    public const string RolesManage =
        "roles.manage";

    public const string SettingsManage =
        "settings.manage";

    public const string Microsoft365Manage =
        "m365.manage";

    public const string SecurityAuditView =
        "security.audit.view";

    public const string SystemVersionsView =
        "systemversions.view";

    // ==================================================
    // COMPLETE PAGE CATALOG
    //
    // Section = Main menu
    // Page    = Subpage
    // Code    = Required permission
    //
    // These are permission identifiers,
    // not application URL routes.
    // ==================================================

    public static readonly (
        string Section,
        string Page,
        string Code
    )[] Pages =
    [
        // ==============================================
        // DASHBOARD
        // ==============================================

        (
            "Dashboard",
            "Dashboard",
            "pages.dashboard.view"
        ),

        // ==============================================
        // DEVICES
        // ==============================================

        (
            "Devices",
            "Alle apparaten",
            "pages.devices.all.view"
        ),

        (
            "Devices",
            "Apparaten per afdeling",
            "pages.devices.department.view"
        ),

        (
            "Devices",
            "Apparaten per gebruiker",
            "pages.devices.user.view"
        ),

        (
            "Devices",
            "Nieuwe apparaten",
            "pages.devices.new.view"
        ),

        (
            "Devices",
            "Agentversies",
            "pages.devices.agentversions.view"
        ),

        (
            "Devices",
            "Apparaatdetails",
            "pages.devices.details.view"
        ),

        (
            "Devices",
            "Agent-beveiliging",
            AgentSecurityPage
        ),

        // ==============================================
        // REPORTS
        // ==============================================

        (
            "Reports",
            "Alle rapporten",
            "pages.reports.all.view"
        ),

        (
            "Reports",
            "Geplande rapporten",
            "pages.reports.scheduled.view"
        ),

        (
            "Reports",
            "Auditrapporten",
            "pages.reports.audit.view"
        ),

        (
            "Reports",
            "Exportgeschiedenis",
            "pages.reports.exports.view"
        ),

        // ==============================================
        // LOCATIONS
        // ==============================================

        (
            "Locations",
            "Alle locaties",
            "pages.locations.all.view"
        ),

        (
            "Locations",
            "Afdelingen",
            "pages.locations.departments.view"
        ),

        (
            "Locations",
            "Alle afdelingen",
            "pages.locations.departments.all.view"
        ),

        (
            "Locations",
            "Afdeling aanmaken",
            "pages.locations.departments.new.view"
        ),

        (
            "Locations",
            "Kamers",
            "pages.locations.rooms.view"
        ),

        // ==============================================
        // MONITORING
        // ==============================================

        (
            "Monitoring",
            "Waarschuwingen",
            "pages.monitoring.alerts.view"
        ),

        (
            "Monitoring",
            "Prestaties",
            "pages.monitoring.performance.view"
        ),

        (
            "Monitoring",
            "Processen en services",
            "pages.monitoring.services.view"
        ),

        (
            "Monitoring",
            "Monitoringsregels",
            "pages.monitoring.rules.view"
        ),

        // ==============================================
        // PATCH AND SOFTWARE MANAGEMENT
        // ==============================================

        (
            "PatchSoftware",
            "Windows-updates",
            "pages.patch.windowsupdates.view"
        ),

        (
            "PatchSoftware",
            "Geïnstalleerde applicaties",
            "pages.patch.applications.view"
        ),

        (
            "PatchSoftware",
            "Software-updates",
            "pages.patch.softwareupdates.view"
        ),

        // ==============================================
        // REMOTE ACCESS
        // ==============================================

        (
            "RemoteAccess",
            "Remote sessies",
            "pages.remote.sessions.view"
        ),

        (
            "RemoteAccess",
            "Sessiegeschiedenis",
            "pages.remote.history.view"
        ),

        // ==============================================
        // AUTOMATION
        // ==============================================

        (
            "Automation",
            "Scripts en taken",
            "pages.automation.scripts.view"
        ),

        (
            "Automation",
            "Jira-integratie",
            "pages.automation.jira.view"
        ),

        (
            "Automation",
            "Waarschuwingsregels",
            "pages.automation.alertrules.view"
        ),

        // ==============================================
        // ADMINISTRATION
        // ==============================================

        (
            "Administration",
            "Microsoft 365 instellen",
            "pages.admin.microsoft365.view"
        ),

        (
            "Administration",
            "Alle gebruikers",
            "pages.admin.users.view"
        ),

        (
            "Administration",
            "Rollen en rechten",
            "pages.admin.roles.view"
        ),

        (
            "Administration",
            "Lokale gebruiker aanmaken",
            "pages.admin.createuser.view"
        ),

        (
            "Administration",
            "Standaardtaal",
            "pages.admin.language.view"
        ),

        (
            "Administration",
            "Beveiliging en audit",
            "pages.admin.securityaudit.view"
        ),

        (
            "Administration",
            "Systeemversies",
            "pages.admin.systemversions.view"
        ),

        // ==============================================
        // SETUP / INSTALLER
        // ==============================================

        (
            "Setup",
            "Database-installatie",
            "pages.setup.database.view"
        )
    ];

    // ==================================================
    // ALL ACTION PERMISSIONS
    // ==================================================

    private static readonly string[] Actions =
    [
        DashboardView,

        DevicesView,
        DevicesCreate,
        DevicesManage,
        DevicesDelete,
        AgentVersionsManage,
        InventoryView,
        EventLogsView,

        ReportsView,
        ReportsCreate,
        ReportsManage,
        ReportsExport,
        ReportsSchedule,

        LocationsView,
        LocationsManage,
        DepartmentsView,
        DepartmentsCreate,
        DepartmentsManage,
        RoomsView,
        RoomsManage,

        MonitoringView,
        MonitoringAlertsManage,
        MonitoringRulesManage,
        MonitoringServicesManage,

        PatchesView,
        PatchesManage,

        SoftwareView,
        SoftwareManage,

        RemoteAccess,
        RemoteSessionsView,
        RemoteHistoryView,

        AutomationManage,
        AutomationExecute,
        JiraManage,
        AlertRulesManage,

        UsersManage,
        RolesManage,
        SettingsManage,
        Microsoft365Manage,
        SecurityAuditView,
        SystemVersionsView
    ];

    // ==================================================
    // ADMINISTRATOR
    //
    // All current permissions and all pages.
    //
    // The permission checker also recognizes the
    // Administrator role as a global administrator,
    // including permissions introduced in the future.
    // ==================================================

    public static readonly string[] All =
    [
        .. Actions,
        .. Pages.Select(page => page.Code)
    ];

    // ==================================================
    // TECHNICIAN
    //
    // Dashboard
    // Devices / inventory / Event Logs
    // Locations (read-only)
    // Monitoring (read-only)
    // Patch management
    // Software management
    // Remote access
    //
    // No reports, automation or administration.
    //
    // Department creation is reserved for Administrator.
    // ==================================================

    public static readonly string[] Technician =
    [
        // Dashboard

        DashboardView,

        // Devices

        DevicesView,
        DevicesCreate,
        DevicesManage,
        DevicesDelete,
        AgentVersionsManage,

        InventoryView,
        EventLogsView,

        // Locations

        LocationsView,
        DepartmentsView,
        RoomsView,

        // Monitoring

        MonitoringView,

        // Patch and software management

        PatchesView,
        PatchesManage,

        SoftwareView,
        SoftwareManage,

        // Remote access

        RemoteAccess,
        RemoteSessionsView,
        RemoteHistoryView,

        // Page access

        .. Pages
            .Where(page =>
                page.Section is
                    "Dashboard" or
                    "Devices" or
                    "Locations" or
                    "Monitoring" or
                    "PatchSoftware" or
                    "RemoteAccess")
            .Where(page =>
                page.Code !=
                    "pages.locations.departments.new.view" &&
                page.Code != AgentSecurityPage)
            .Select(page => page.Code)
    ];

    // ==================================================
    // AUDITOR
    //
    // Monitoring: read-only
    // Reports: view and create
    //
    // No device management, no remote access,
    // no patch management and no administration.
    // ==================================================

    public static readonly string[] Auditor =
    [
        MonitoringView,

        ReportsView,
        ReportsCreate,

        .. Pages
            .Where(page =>
                page.Section is
                    "Monitoring" or
                    "Reports")
            .Select(page => page.Code)
    ];

    // ==================================================
    // GET PAGE PERMISSION
    // ==================================================

    public static string? GetPagePermission(
        string section,
        string page)
    {
        foreach (var item in Pages)
        {
            if (string.Equals(
                    item.Section,
                    section,
                    StringComparison.OrdinalIgnoreCase)
                &&
                string.Equals(
                    item.Page,
                    page,
                    StringComparison.OrdinalIgnoreCase))
            {
                return item.Code;
            }
        }

        return null;
    }
}

// ======================================================
// DEFAULT ROLE AND PERMISSION INITIALIZATION
// ======================================================

public static class NodivraSecuritySeeder
{
    public static async Task SeedAsync(
        NodivraDbContext database,
        CancellationToken cancellationToken = default)
    {
        await using var transaction =
            await database.Database.BeginTransactionAsync(
                cancellationToken);

        // ==============================================
        // LOAD EXISTING ROLES
        // ==============================================

        var existingRoles = await database
            .Set<RoleRecord>()
            .ToListAsync(cancellationToken);

        var roles = existingRoles.ToDictionary(
            role => role.Name,
            StringComparer.OrdinalIgnoreCase);

        // ==============================================
        // CREATE THE THREE SYSTEM ROLES
        // ==============================================

        foreach (var roleName in NodivraRoles.All)
        {
            if (roles.TryGetValue(
                roleName,
                out var existingRole))
            {
                existingRole.IsSystem = true;
                continue;
            }

            var newRole = new RoleRecord
            {
                Name = roleName,
                IsSystem = true
            };

            database.Set<RoleRecord>().Add(newRole);

            roles.Add(roleName, newRole);
        }

        // ==============================================
        // LOAD EXISTING PERMISSIONS
        // ==============================================

        var existingPermissions = await database
            .Set<PermissionRecord>()
            .ToListAsync(cancellationToken);

        var permissions = existingPermissions.ToDictionary(
            permission => permission.Code,
            StringComparer.OrdinalIgnoreCase);

        // ==============================================
        // CREATE MISSING PERMISSIONS
        // ==============================================

        foreach (var permissionCode in
                 NodivraPermissions.All.Distinct(
                     StringComparer.OrdinalIgnoreCase))
        {
            if (permissions.ContainsKey(permissionCode))
                continue;

            var newPermission = new PermissionRecord
            {
                Code = permissionCode
            };

            database.Set<PermissionRecord>()
                .Add(newPermission);

            permissions.Add(
                permissionCode,
                newPermission);
        }

        await database.SaveChangesAsync(
            cancellationToken);

        // ==============================================
        // LOAD ROLE-PERMISSION LINKS
        // ==============================================

        var currentLinks = await database
            .Set<RolePermissionRecord>()
            .ToListAsync(cancellationToken);

        // ==============================================
        // ADMINISTRATOR
        //
        // All known permissions, including permissions
        // that may already exist in SQL Server.
        // ==============================================

        SynchronizeRole(
            database,
            currentLinks,
            roles[NodivraRoles.Administrator],
            permissions.Values.Select(
                permission => permission.Id));

        // ==============================================
        // TECHNICIAN
        // ==============================================

        SynchronizeRole(
            database,
            currentLinks,
            roles[NodivraRoles.Technician],
            NodivraPermissions.Technician
                .Select(code => permissions[code].Id));

        // ==============================================
        // AUDITOR
        // ==============================================

        SynchronizeRole(
            database,
            currentLinks,
            roles[NodivraRoles.Auditor],
            NodivraPermissions.Auditor
                .Select(code => permissions[code].Id));

        // ==============================================
        // SAVE AND COMMIT
        // ==============================================

        await database.SaveChangesAsync(
            cancellationToken);

        await transaction.CommitAsync(
            cancellationToken);
    }

    // ==================================================
    // SYNCHRONIZE ONE SYSTEM ROLE
    // ==================================================

    private static void SynchronizeRole(
        NodivraDbContext database,
        List<RolePermissionRecord> currentLinks,
        RoleRecord role,
        IEnumerable<Guid> permissionIds)
    {
        var desiredIds = permissionIds.ToHashSet();

        var roleLinks = currentLinks
            .Where(link => link.RoleId == role.Id)
            .ToList();

        // Remove permissions that no longer belong
        // to this predefined system role.

        foreach (var link in roleLinks)
        {
            if (desiredIds.Contains(link.PermissionId))
                continue;

            database.Set<RolePermissionRecord>()
                .Remove(link);
        }

        // Add permissions that are still missing.

        var existingIds = roleLinks
            .Select(link => link.PermissionId)
            .ToHashSet();

        foreach (var permissionId in desiredIds)
        {
            if (existingIds.Contains(permissionId))
                continue;

            database.Set<RolePermissionRecord>().Add(
                new RolePermissionRecord
                {
                    RoleId = role.Id,
                    PermissionId = permissionId
                });
        }
    }
}

// ======================================================
// NODIVRA PERMISSION CHECKER
// ======================================================

public sealed class NodivraPermissionChecker
{
    private readonly NodivraDbContext _database;

    public NodivraPermissionChecker(
        NodivraDbContext database)
    {
        _database = database;
    }

    // ==================================================
    // CHECK PERMISSION
    //
    // roleIds must come from a trusted authenticated
    // user session, never from client-submitted IDs.
    // ==================================================

    public async Task<bool> HasPermissionAsync(
        IEnumerable<Guid> roleIds,
        string permissionCode,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(permissionCode))
            return false;

        var ids = roleIds
            .Distinct()
            .ToArray();

        if (ids.Length == 0)
            return false;

        // ==============================================
        // ADMINISTRATOR HAS EVERY PERMISSION
        // ==============================================

        var isAdministrator = await _database
            .Set<RoleRecord>()
            .AsNoTracking()
            .AnyAsync(
                role =>
                    ids.Contains(role.Id) &&
                    role.Name == NodivraRoles.Administrator,
                cancellationToken);

        if (isAdministrator)
            return true;

        // ==============================================
        // CHECK DATABASE PERMISSIONS FOR OTHER ROLES
        // ==============================================

        return await _database
            .Set<RolePermissionRecord>()
            .AsNoTracking()
            .AnyAsync(
                link =>
                    ids.Contains(link.RoleId) &&
                    link.Permission.Code == permissionCode,
                cancellationToken);
    }
}