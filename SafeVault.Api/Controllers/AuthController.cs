// Author: Andrey Gritskiv
// Controller: Authentication & JWT Token Issuance

using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;
using Microsoft.AspNetCore.Mvc;
using Microsoft.IdentityModel.Tokens;
using SafeVault.Api.Data;
using SafeVault.Api.Models;
using SafeVault.Api.Security;

namespace SafeVault.Api.Controllers;

[ApiController]
[Route("api/[controller]")]
public class AuthController : ControllerBase
{
    private readonly VaultRepository _repository;
    private readonly PasswordService _passwordService;
    private readonly IConfiguration _config;

    public AuthController(VaultRepository repository, PasswordService passwordService, IConfiguration config)
    {
        _repository = repository;
        _passwordService = passwordService;
        _config = config;
    }

    [HttpPost("register")]
    public IActionResult Register([FromBody] RegisterRequest request)
    {
        if (!InputSanitizer.IsValidUsername(request.Username))
        {
            return BadRequest(new { message = "Invalid username format. Use 3-50 alphanumeric characters." });
        }

        string assignedRole = request.Role == "Admin" ? "Admin" : "User";

        var newUser = new UserRecord
        {
            Username = request.Username,
            Email = InputSanitizer.SanitizeForHtml(request.Email),
            PasswordHash = _passwordService.HashPassword(request.Password),
            Role = assignedRole
        };

        bool created = _repository.CreateUser(newUser);
        if (!created)
        {
            return Conflict(new { message = "Username already exists." });
        }

        return Ok(new { message = "User registered securely.", role = assignedRole });
    }

    [HttpPost("login")]
    public IActionResult Login([FromBody] LoginRequest request)
    {
        if (!InputSanitizer.IsValidUsername(request.Username))
        {
            return Unauthorized(new { message = "Invalid credentials." });
        }

        var user = _repository.GetUserByUsername(request.Username);
        if (user == null || !_passwordService.VerifyPassword(request.Password, user.PasswordHash))
        {
            return Unauthorized(new { message = "Invalid credentials." });
        }

        var token = GenerateJwtToken(user);
        return Ok(new { token, role = user.Role });
    }

    private string GenerateJwtToken(UserRecord user)
    {
        var keyString = _config["Jwt:Key"] ?? "SafeVault_SuperSecretKey_AndreyGritskiv_2026!";
        var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(keyString));
        var creds = new SigningCredentials(key, SecurityAlgorithms.HmacSha256);

        var claims = new[]
        {
            new Claim(ClaimTypes.Name, user.Username),
            new Claim(ClaimTypes.Role, user.Role)
        };

        var token = new JwtSecurityToken(
            issuer: "SafeVaultAuth",
            audience: "SafeVaultClients",
            claims: claims,
            expires: DateTime.UtcNow.AddHours(2),
            signingCredentials: creds
        );

        return new JwtSecurityTokenHandler().WriteToken(token);
    }
}
