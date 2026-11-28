// Author: Andrey Gritskiv
// Test Suite: Automated Security & Vulnerability Verification

using NUnit.Framework;
using SafeVault.Api.Data;
using SafeVault.Api.Models;
using SafeVault.Api.Security;

namespace SafeVault.Tests;

[TestFixture]
public class SecurityVerificationTests
{
    private VaultRepository _repository = null!;
    private PasswordService _passwordService = null!;
    private string _testDbPath = null!;

    [SetUp]
    public void Setup()
    {
        _testDbPath = $"Data Source=test_vault_{Guid.NewGuid()}.db";
        _repository = new VaultRepository(_testDbPath);
        _passwordService = new PasswordService();
    }

    [Test]
    public void TestForSQLInjection_InUsernameLookup_ReturnsNullSafely()
    {
        // Arrange: Create a legitimate admin user
        _repository.CreateUser(new UserRecord
        {
            Username = "andrey_admin",
            Email = "andrey@safevault.local",
            PasswordHash = _passwordService.HashPassword("StrongPass123!"),
            Role = "Admin"
        });

        // Act: Attempt classic SQL injection payload
        string maliciousPayload = "admin' OR '1'='1'; DROP TABLE Users; --";
        var result = _repository.GetUserByUsername(maliciousPayload);

        // Assert: Injection must fail and legitimate user must remain intact
        Assert.That(result, Is.Null, "SQL Injection payload should not bypass authentication.");
        Assert.That(_repository.GetUserByUsername("andrey_admin"), Is.Not.Null, "Users table should not be dropped.");
    }

    [Test]
    public void TestForXSS_MaliciousScriptTag_IsStrippedAndEncoded()
    {
        // Arrange
        string xssPayload = "Hello <script>alert('XSS_Attack');</script><img src=x onerror=stealCookies()>";

        // Act
        string sanitized = InputSanitizer.SanitizeForHtml(xssPayload);

        // Assert
        Assert.That(sanitized, Does.Not.Contain("<script>"));
        Assert.That(sanitized, Does.Not.Contain("<img"));
        Assert.That(sanitized, Does.Contain("&lt;img"));
    }

    [Test]
    public void TestInputValidation_RejectsInvalidCharacters()
    {
        Assert.That(InputSanitizer.IsValidUsername("andrey.gritskiv"), Is.True);
        Assert.That(InputSanitizer.IsValidUsername("user';--"), Is.False);
        Assert.That(InputSanitizer.IsValidUsername("<script>"), Is.False);
    }

    [Test]
    public void TestPasswordHashing_VerifiesCorrectlyAndRejectsWrongPassword()
    {
        string raw = "MySecureVault#2026";
        string hash = _passwordService.HashPassword(raw);

        Assert.That(hash, Is.Not.EqualTo(raw));
        Assert.That(_passwordService.VerifyPassword(raw, hash), Is.True);
        Assert.That(_passwordService.VerifyPassword("WrongPassword", hash), Is.False);
    }
}
