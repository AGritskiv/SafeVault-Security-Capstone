// Author: Andrey Gritskiv
// Data Access Layer: Parameterized SQLite Queries (SQLi Prevention)

using Microsoft.Data.Sqlite;
using SafeVault.Api.Models;

namespace SafeVault.Api.Data;

public class VaultRepository
{
    private readonly string _connectionString;

    public VaultRepository(string connectionString = "Data Source=safevault.db")
    {
        _connectionString = connectionString;
        InitializeDatabase();
    }

    private void InitializeDatabase()
    {
        using var connection = new SqliteConnection(_connectionString);
        connection.Open();

        var command = connection.CreateCommand();
        command.CommandText = @"
            CREATE TABLE IF NOT EXISTS Users (
                Id INTEGER PRIMARY KEY AUTOINCREMENT,
                Username TEXT NOT NULL UNIQUE,
                Email TEXT NOT NULL,
                PasswordHash TEXT NOT NULL,
                Role TEXT NOT NULL
            );";
        command.ExecuteNonQuery();
    }

    public bool CreateUser(UserRecord user)
    {
        using var connection = new SqliteConnection(_connectionString);
        connection.Open();

        // Parameterized query prevents SQL Injection
        var command = connection.CreateCommand();
        command.CommandText = @"
            INSERT INTO Users (Username, Email, PasswordHash, Role)
            VALUES ($username, $email, $passwordHash, $role);";

        command.Parameters.AddWithValue("$username", user.Username);
        command.Parameters.AddWithValue("$email", user.Email);
        command.Parameters.AddWithValue("$passwordHash", user.PasswordHash);
        command.Parameters.AddWithValue("$role", user.Role);

        try
        {
            return command.ExecuteNonQuery() > 0;
        }
        catch (SqliteException)
        {
            return false;
        }
    }

    public UserRecord? GetUserByUsername(string username)
    {
        using var connection = new SqliteConnection(_connectionString);
        connection.Open();

        var command = connection.CreateCommand();
        command.CommandText = @"
            SELECT Id, Username, Email, PasswordHash, Role
            FROM Users
            WHERE Username = $username;";

        command.Parameters.AddWithValue("$username", username);

        using var reader = command.ExecuteReader();
        if (!reader.Read()) return null;

        return new UserRecord
        {
            Id = reader.GetInt32(0),
            Username = reader.GetString(1),
            Email = reader.GetString(2),
            PasswordHash = reader.GetString(3),
            Role = reader.GetString(4)
        };
    }
}
