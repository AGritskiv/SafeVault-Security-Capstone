// Author: Andrey Gritskiv
// Security Module: Input Validation & XSS Mitigation

using System.Net;
using System.Text.RegularExpressions;

namespace SafeVault.Api.Security;

public static class InputSanitizer
{
    // Allow only alphanumeric characters, underscores, and dots for usernames
    private static readonly Regex UsernamePattern = new(@"^[a-zA-Z0-9_.]{3,50}$", RegexOptions.Compiled);

    public static bool IsValidUsername(string? username)
    {
        if (string.IsNullOrWhiteSpace(username)) return false;
        return UsernamePattern.IsMatch(username);
    }

    public static string SanitizeForHtml(string? rawInput)
    {
        if (string.IsNullOrWhiteSpace(rawInput))
            return string.Empty;

        // Strip potential script tags before encoding
        string noScripts = Regex.Replace(rawInput, @"<script[^>]*>[\s\S]*?</script>", string.Empty, RegexOptions.IgnoreCase);
        
        // Encode remaining HTML characters to prevent DOM/Reflected XSS
        return WebUtility.HtmlEncode(noScripts.Trim());
    }
}
