using Microsoft.AspNetCore.WebUtilities;
using Npgsql;

namespace AccessGuard.Data;

public static class DatabaseConfig
{
    public static (bool UsePostgres, string ConnectionString) Resolve(IConfiguration config, string dataPath)
    {
        var raw = config.GetConnectionString("Default");
        if (string.IsNullOrWhiteSpace(raw))
            raw = config["DATABASE_URL"];

        if (string.IsNullOrWhiteSpace(raw))
            return (false, $"Data Source={Path.Combine(dataPath, "accessguard.db")}");

        var trimmed = raw.Trim();
        if (trimmed.StartsWith("postgres://", StringComparison.OrdinalIgnoreCase)
            || trimmed.StartsWith("postgresql://", StringComparison.OrdinalIgnoreCase))
        {
            var uri = new Uri(trimmed);
            var builder = new NpgsqlConnectionStringBuilder
            {
                Host = uri.Host,
                Port = uri.Port > 0 ? uri.Port : 5432,
                Database = uri.AbsolutePath.TrimStart('/'),
                SslMode = SslMode.Require
            };

            if (!string.IsNullOrEmpty(uri.UserInfo))
            {
                var sep = uri.UserInfo.IndexOf(':');
                if (sep >= 0)
                {
                    builder.Username = Uri.UnescapeDataString(uri.UserInfo[..sep]);
                    builder.Password = Uri.UnescapeDataString(uri.UserInfo[(sep + 1)..]);
                }
                else
                {
                    builder.Username = Uri.UnescapeDataString(uri.UserInfo);
                }
            }

            if (!string.IsNullOrEmpty(uri.Query))
            {
                var query = QueryHelpers.ParseQuery(uri.Query);
                if (query.TryGetValue("sslmode", out var sslModeValue)
                    && Enum.TryParse<SslMode>(sslModeValue.ToString(), ignoreCase: true, out var sslMode))
                {
                    builder.SslMode = sslMode;
                }
            }

            return (true, builder.ConnectionString);
        }

        if (trimmed.Contains("Host=", StringComparison.OrdinalIgnoreCase))
            return (true, trimmed);

        return (false, trimmed);
    }
}
