// Author: Andrey Gritskiv
// Controller: Protected Vault Resources & Role-Based Access Control

using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using SafeVault.Api.Models;
using SafeVault.Api.Security;

namespace SafeVault.Api.Controllers;

[ApiController]
[Route("api/[controller]")]
[Authorize]
public class VaultController : ControllerBase
{
    [HttpPost("notes")]
    public IActionResult AddSecureNote([FromBody] VaultNoteRequest request)
    {
        // Sanitize user input before storing or reflecting
        string cleanContent = InputSanitizer.SanitizeForHtml(request.Content);

        return Ok(new
        {
            owner = User.Identity?.Name,
            sanitizedNote = cleanContent,
            timestamp = DateTime.UtcNow
        });
    }

    [HttpGet("admin-audit")]
    [Authorize(Roles = "Admin")]
    public IActionResult GetAdminAuditLogs()
    {
        return Ok(new
        {
            accessedBy = User.Identity?.Name,
            status = "Confidential security audit logs accessible only to Admin role."
        });
    }
}
