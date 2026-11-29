
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace Nodivra.Api.Controllers;

[ApiController]
[Authorize(Policy = "pages.admin.systemversions.view")]
[Route("api/system/version")]
public sealed class NodivraVersionController : ControllerBase
{
    [HttpGet]
    public IActionResult Get()
    {
        var assembly = typeof(NodivraVersionController).Assembly;

        var version = assembly.GetName().Version;

        return Ok(new
        {
            Component = "api",

            Version = version is null
                ? "unknown"
                : $"{version.Major}.{version.Minor}." +
                  $"{Math.Max(0, version.Build)}"
        });
    }
}
