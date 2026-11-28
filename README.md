# SafeVault — Full-Stack Application Security Capstone
**Author:** Andrey Gritskiv

## Overview
SafeVault is a hardened ASP.NET Core Web API designed to securely manage user credentials and sensitive vault records. The project implements defense-in-depth practices against common OWASP Top 10 vulnerabilities.

## Security Vulnerabilities Identified & Fixes Applied

1. **SQL Injection (SQLi)**
   - **Vulnerability:** Dynamic string concatenation in database queries allowed attackers to manipulate SQL logic (e.g., `' OR '1'='1`).
   - **Fix:** Replaced all raw SQL string interpolation in `VaultRepository.cs` with strictly parameterized `SqliteCommand` parameters (`$username`, `$email`, etc.) and enforced strict allow-list regex validation on usernames.

2. **Cross-Site Scripting (XSS)**
   - **Vulnerability:** Unsanitized user input in profile fields and vault notes could execute malicious JavaScript when rendered in client browsers.
   - **Fix:** Implemented `InputSanitizer.cs` to strip `<script>` blocks and HTML-encode special characters via `WebUtility.HtmlEncode` prior to storage or output.

3. **Broken Authentication & Weak Credential Storage**
   - **Vulnerability:** Plaintext or weakly hashed passwords expose user accounts during database leaks.
   - **Fix:** Integrated `BCrypt.Net-Next` (work factor 11) in `PasswordService.cs` for salted adaptive password hashing, paired with signed JWT Bearer tokens.

4. **Broken Access Control (Privilege Escalation)**
   - **Vulnerability:** Unauthenticated or standard users could access administrative endpoints.
   - **Fix:** Enforced Role-Based Access Control (RBAC) using `[Authorize]` and `[Authorize(Roles = "Admin")]` attributes in `VaultController.cs`.

## How Microsoft Copilot Assisted in Development & Debugging
- **Secure Code Generation:** Copilot suggested regex allow-listing patterns for username validation and boilerplate setup for `JwtBearer` token validation parameters.
- **Debugging & Refactoring:** During security reviews, Copilot helped identify edge cases where HTML tags without `<script>` (such as `<img onerror=...>`) could bypass basic string replacement, leading to the addition of `WebUtility.HtmlEncode`.
- **Test Automation:** Copilot accelerated writing NUnit test cases simulating SQL injection payloads and verifying that database integrity remains intact after malicious queries.

## Running the Project & Security Tests
```bash
dotnet build
dotnet test
```