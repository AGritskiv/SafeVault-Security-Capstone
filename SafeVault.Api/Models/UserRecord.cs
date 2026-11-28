// Author: Andrey Gritskiv
// Project: SafeVault Security Capstone

using System.ComponentModel.DataAnnotations;

namespace SafeVault.Api.Models;

public class UserRecord
{
    public int Id { get; set; }
    public string Username { get; set; } = string.Empty;
    public string Email { get; set; } = string.Empty;
    public string PasswordHash { get; set; } = string.Empty;
    public string Role { get; set; } = "User"; // Roles: User, Admin
}

public record RegisterRequest(
    [Required, StringLength(50, MinimumLength = 3)] string Username,
    [Required, EmailAddress] string Email,
    [Required, MinLength(8)] string Password,
    string? Role = "User"
);

public record LoginRequest(
    [Required] string Username,
    [Required] string Password
);

public record VaultNoteRequest(
    [Required, StringLength(500)] string Content
);
