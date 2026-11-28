// Author: Andrey Gritskiv
// Security Module: Credential Hashing

namespace SafeVault.Api.Security;

public class PasswordService
{
    public string HashPassword(string plainPassword)
    {
        return BCrypt.Net.BCrypt.HashPassword(plainPassword, workFactor: 11);
    }

    public bool VerifyPassword(string plainPassword, string storedHash)
    {
        if (string.IsNullOrWhiteSpace(plainPassword) || string.IsNullOrWhiteSpace(storedHash))
            return false;

        return BCrypt.Net.BCrypt.Verify(plainPassword, storedHash);
    }
}
