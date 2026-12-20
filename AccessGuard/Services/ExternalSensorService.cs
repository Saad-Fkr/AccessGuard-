using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using AccessGuard.Data;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace AccessGuard.Services;

public sealed class ExternalSensorOptions
{
    public string ApiKey { get; set; } = "";
    public string DefaultSource { get; set; } = "DARKTRACE-LAB";
    public int MaxBatchSize { get; set; } = 100;
    public int CorrelationLookbackHours { get; set; } = 168;
    public string DarktraceLabPath { get; set; } = "";
    public int MlTimeoutSeconds { get; set; } = 30;
}

public sealed class ExternalSensorService(AppDbContext db, IOptions<ExternalSensorOptions> options)
{
    public const string SensorResource = "Capteur NDR";
    public const string ActionPrefix = "Alerte NDR · ";
    public const string SensorKeyHeader = "X-Sensor-Key";

    private static readonly Regex DetectorPattern = new(@"^[A-Z0-9_\-. ]{1,64}$", RegexOptions.Compiled);
    private readonly ExternalSensorOptions settings = options.Value;

    public bool IsEnabled => !string.IsNullOrWhiteSpace(settings.ApiKey);

    public int MaxBatchSize => settings.MaxBatchSize;

    public bool ValidateKey(string? providedKey)
    {
        if (!IsEnabled || string.IsNullOrWhiteSpace(providedKey)) return false;
        var providedHash = SHA256.HashData(Encoding.UTF8.GetBytes(providedKey.Trim()));
        var expectedHash = SHA256.HashData(Encoding.UTF8.GetBytes(settings.ApiKey.Trim()));
        return CryptographicOperations.FixedTimeEquals(providedHash, expectedHash);
    }

    public bool TryParsePayload(JsonElement payload, out string? batchSource, out List<ExternalAlertInput> items, out string? error)
    {
        batchSource = null;
        items = [];
        error = null;

        JsonElement array;
        if (payload.ValueKind == JsonValueKind.Array)
        {
            array = payload;
        }
        else if (payload.ValueKind == JsonValueKind.Object)
        {
            batchSource = ReadString(payload, "source");
            if (!TryGetPropertyIgnoreCase(payload, "incidents", out array)
                && !TryGetPropertyIgnoreCase(payload, "alerts", out array))
            {
                error = "Le JSON doit contenir un tableau 'incidents' ou 'alerts'.";
                return false;
            }
            if (array.ValueKind != JsonValueKind.Array)
            {
                error = "La propriété 'incidents' ou 'alerts' doit être un tableau JSON.";
                return false;
            }
        }
        else
        {
            error = "Le corps JSON doit être un tableau d’incidents ou un objet contenant 'incidents'.";
            return false;
        }

        if (array.GetArrayLength() == 0)
        {
            error = "Aucun incident fourni dans la requête.";
            return false;
        }

        if (array.GetArrayLength() > settings.MaxBatchSize)
        {
            error = $"Le lot dépasse la limite autorisée de {settings.MaxBatchSize} incidents.";
            return false;
        }

        foreach (var element in array.EnumerateArray())
        {
            if (element.ValueKind != JsonValueKind.Object)
            {
                error = "Chaque incident doit être un objet JSON valide.";
                return false;
            }

            items.Add(new ExternalAlertInput(
                Source: ReadString(element, "source"),
                IncidentId: ReadString(element, "incident_id", "incidentId", "id"),
                Detector: ReadString(element, "detector", "type"),
                Severity: ReadString(element, "severity"),
                SourceIp: ReadString(element, "source_ip", "sourceIp", "ip"),
                DestinationIp: ReadString(element, "destination_ip", "destinationIp"),
                FirstSeen: ReadString(element, "first_seen", "firstSeen", "timestamp"),
                LastSeen: ReadString(element, "last_seen", "lastSeen", "timestamp"),
                AlertCount: ReadInt(element, "alert_count", "alertCount"),
                MaxRequestsPerWindow: ReadInt(element, "max_requests_per_window", "maxRequestsPerWindow", "requests_per_window"),
                MaxDistinctPortsPerWindow: ReadInt(element, "max_distinct_ports_per_window", "maxDistinctPortsPerWindow", "distinct_ports_per_window"),
                Confidence: ReadDouble(element, "confidence", "anomaly_score", "anomalyScore"),
                Summary: ReadString(element, "summary", "description")
            ));
        }

        return true;
    }

    public async Task<IngestResult> IngestAsync(string? batchSource, IReadOnlyList<ExternalAlertInput> inputs, CancellationToken ct = default)
    {
        var now = DateTime.UtcNow;
        var lookbackStart = now.AddHours(-settings.CorrelationLookbackHours);
        var defaultSource = SanitizeLabel(string.IsNullOrWhiteSpace(batchSource) ? settings.DefaultSource : batchSource, "DARKTRACE-LAB", 64);

        var normalized = new List<NormalizedAlert>(inputs.Count);
        var errors = new List<string>();
        var batchKeys = new HashSet<string>(StringComparer.Ordinal);
        var skippedDuplicates = 0;

        for (var i = 0; i < inputs.Count; i++)
        {
            var input = inputs[i];
            if (!TryNormalizeIp(input.SourceIp, out var sourceIp))
            {
                errors.Add($"Incident #{i + 1} : adresse IP source invalide ou manquante.");
                continue;
            }

            var destinationIp = "";
            if (!string.IsNullOrWhiteSpace(input.DestinationIp))
            {
                if (!TryNormalizeIp(input.DestinationIp, out destinationIp))
                {
                    errors.Add($"Incident #{i + 1} : adresse IP destination invalide.");
                    continue;
                }
            }

            var rawDetector = (input.Detector ?? "").Trim().ToUpperInvariant();
            if (rawDetector.Length == 0 || !DetectorPattern.IsMatch(rawDetector))
            {
                errors.Add($"Incident #{i + 1} : nom de détecteur invalide.");
                continue;
            }

            var source = SanitizeLabel(string.IsNullOrWhiteSpace(input.Source) ? defaultSource : input.Source, defaultSource, 64);
            var externalId = SanitizeLabel(input.IncidentId, "", 80);
            var severity = NormalizeSeverity(input.Severity);

            var firstSeenUtc = ParseUtc(input.FirstSeen, now);
            var lastSeenUtc = ParseUtc(input.LastSeen, firstSeenUtc);
            if (lastSeenUtc < firstSeenUtc) lastSeenUtc = firstSeenUtc;

            var alertCount = Math.Max(1, input.AlertCount ?? 1);
            var maxRequests = input.MaxRequestsPerWindow is >= 0 ? input.MaxRequestsPerWindow : null;
            var maxPorts = input.MaxDistinctPortsPerWindow is >= 0 ? input.MaxDistinctPortsPerWindow : null;
            double? confidence = input.Confidence is { } c && double.IsFinite(c) ? Math.Clamp(c, 0d, 1d) : null;

            var summary = BuildSummary(input.Summary, rawDetector, maxPorts, maxRequests, confidence, alertCount);
            var dedupRaw = $"{source}|{externalId}|{rawDetector}|{sourceIp}|{firstSeenUtc:O}|{(externalId.Length == 0 ? destinationIp + "|" + lastSeenUtc.ToString("O") : "")}";
            var dedupKey = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(dedupRaw))).ToLowerInvariant();

            if (!batchKeys.Add(dedupKey))
            {
                skippedDuplicates++;
                continue;
            }

            normalized.Add(new NormalizedAlert(source, externalId, rawDetector, severity, sourceIp, destinationIp,
                firstSeenUtc, lastSeenUtc, alertCount, maxRequests, maxPorts, confidence, summary, dedupKey));
        }

        if (normalized.Count == 0)
            return new IngestResult(0, skippedDuplicates, 0, errors.Count, errors, []);

        var ingested = new List<IngestedAlertDto>();
        var correlatedCount = 0;

        await using var tx = await db.Database.BeginTransactionAsync(ct);
        var keys = normalized.Select(n => n.DeduplicationKey).ToList();
        var existingKeys = (await db.ExternalAlerts.AsNoTracking()
            .Where(e => keys.Contains(e.DeduplicationKey))
            .Select(e => e.DeduplicationKey)
            .ToListAsync(ct)).ToHashSet(StringComparer.Ordinal);

        foreach (var item in normalized)
        {
            if (existingKeys.Contains(item.DeduplicationKey))
            {
                skippedDuplicates++;
                continue;
            }

            var correlatedFailures = await db.AuditEvents.AsNoTracking()
                .Where(e => e.Resource == BruteForceProtection.AuthResource
                    && e.Ip == item.SourceIp
                    && e.Time >= lookbackStart
                    && (e.Result == "Échec" || e.Result == "Bloqué"))
                .CountAsync(ct);

            var effectiveSeverity = item.Severity;
            if (correlatedFailures > 0 && ShouldEscalate(item.Severity, item.Detector))
                effectiveSeverity = "critique";

            var auditEvent = new AuditEvent
            {
                Time = now,
                ActorId = "",
                Actor = item.Source,
                Action = ActionPrefix + item.Detector,
                Resource = SensorResource,
                Result = "Alerte",
                Ip = item.SourceIp,
                TargetId = item.ExternalIncidentId,
                IncidentWindowStart = item.FirstSeenUtc
            };
            db.AuditEvents.Add(auditEvent);
            await db.SaveChangesAsync(ct);

            db.ExternalAlerts.Add(new ExternalAlert
            {
                AuditEventId = auditEvent.Id,
                Source = item.Source,
                ExternalIncidentId = item.ExternalIncidentId,
                Detector = item.Detector,
                Severity = effectiveSeverity,
                SourceIp = item.SourceIp,
                DestinationIp = item.DestinationIp,
                FirstSeenUtc = item.FirstSeenUtc,
                LastSeenUtc = item.LastSeenUtc,
                IngestedAtUtc = now,
                AlertCount = item.AlertCount,
                MaxRequestsPerWindow = item.MaxRequestsPerWindow,
                MaxDistinctPortsPerWindow = item.MaxDistinctPortsPerWindow,
                Confidence = item.Confidence,
                Summary = item.Summary,
                DeduplicationKey = item.DeduplicationKey
            });

            if (correlatedFailures > 0 || effectiveSeverity != "elevee")
            {
                var note = correlatedFailures > 0
                    ? $"Corrélation multi-couches : {correlatedFailures} échec(s)/blocage(s) d’authentification observé(s) sur cette IP dans AccessGuard."
                    : $"Alerte ingérée depuis {item.Source} ({item.Detector}).";
                db.IncidentReviews.Add(new IncidentReview
                {
                    AlertId = auditEvent.Id,
                    Time = now,
                    Actor = item.Source,
                    Status = "nouveau",
                    Severity = effectiveSeverity,
                    Note = note
                });
            }

            await db.SaveChangesAsync(ct);

            if (correlatedFailures > 0) correlatedCount++;
            ingested.Add(new IngestedAlertDto(
                auditEvent.Id,
                item.ExternalIncidentId,
                item.Source,
                item.Detector,
                effectiveSeverity,
                item.SourceIp,
                correlatedFailures));
        }

        await tx.CommitAsync(ct);

        return new IngestResult(ingested.Count, skippedDuplicates, correlatedCount, errors.Count, errors, ingested);
    }

    public async Task<SensorSummary> GetSummaryAsync(CancellationToken ct = default)
    {
        var lookbackStart = DateTime.UtcNow.AddHours(-settings.CorrelationLookbackHours);
        var totalAlerts = await db.ExternalAlerts.AsNoTracking().CountAsync(ct);
        var sourcesRaw = await db.ExternalAlerts.AsNoTracking()
            .GroupBy(e => e.Source)
            .Select(g => new { Source = g.Key, Count = g.Count(), LastIngestedAtUtc = g.Max(x => x.IngestedAtUtc) })
            .ToListAsync(ct);
        var sources = sourcesRaw
            .OrderByDescending(x => x.LastIngestedAtUtc)
            .ToList();

        var detectorsRaw = await db.ExternalAlerts.AsNoTracking()
            .GroupBy(e => e.Detector)
            .Select(g => new { Detector = g.Key, Count = g.Count() })
            .ToListAsync(ct);
        var detectors = detectorsRaw
            .OrderByDescending(x => x.Count)
            .ThenBy(x => x.Detector)
            .Select(x => new DetectorCount(x.Detector, x.Count))
            .ToList();

        var authFailureCounts = await db.AuditEvents.AsNoTracking()
            .Where(e => e.Resource == BruteForceProtection.AuthResource
                && e.Ip != ""
                && e.Time >= lookbackStart
                && (e.Result == "Échec" || e.Result == "Bloqué"))
            .GroupBy(e => e.Ip)
            .Select(g => new { Ip = g.Key, Count = g.Count() })
            .ToDictionaryAsync(x => x.Ip, x => x.Count, ct);

        var allIps = await db.ExternalAlerts.AsNoTracking()
            .Select(e => e.SourceIp)
            .ToListAsync(ct);
        var correlatedTotal = allIps.Count(ip => authFailureCounts.ContainsKey(ip));

        var recentRows = await db.ExternalAlerts.AsNoTracking()
            .OrderByDescending(e => e.Id)
            .Take(15)
            .ToListAsync(ct);

        var recent = recentRows.Select(e => new RecentExternalAlert(
            e.AuditEventId,
            e.Source,
            e.ExternalIncidentId,
            e.Detector,
            e.Severity,
            e.SourceIp,
            e.DestinationIp,
            AsUtc(e.FirstSeenUtc),
            AsUtc(e.LastSeenUtc),
            AsUtc(e.IngestedAtUtc),
            e.AlertCount,
            e.MaxRequestsPerWindow,
            e.MaxDistinctPortsPerWindow,
            e.Confidence,
            e.Summary,
            authFailureCounts.GetValueOrDefault(e.SourceIp, 0)
        )).ToArray();

        return new SensorSummary(
            IsEnabled,
            totalAlerts,
            correlatedTotal,
            sources.Select(s => new SourceStat(s.Source, s.Count, AsUtc(s.LastIngestedAtUtc))).ToArray(),
            detectors.ToArray(),
            recent);
    }

    private static bool ShouldEscalate(string severity, string detector) =>
        severity is "elevee" or "critique"
        || detector.Contains("SCAN", StringComparison.Ordinal)
        || detector.Contains("DDOS", StringComparison.Ordinal)
        || detector.Contains("FLOOD", StringComparison.Ordinal)
        || detector.Contains("ML", StringComparison.Ordinal);

    private static string NormalizeSeverity(string? raw) => (raw ?? "").Trim().ToUpperInvariant() switch
    {
        "LOW" or "FAIBLE" => "faible",
        "MEDIUM" or "MOYENNE" => "moyenne",
        "HIGH" or "ELEVEE" or "ÉLEVÉE" => "elevee",
        "CRITICAL" or "CRITIQUE" => "critique",
        _ => "elevee"
    };

    private static string BuildSummary(string? provided, string detector, int? maxPorts, int? maxRequests, double? confidence, int alertCount)
    {
        var cleaned = SanitizeLabel(provided, "", 500);
        if (cleaned.Length > 0) return cleaned;

        var parts = new List<string>();
        if (maxPorts is not null) parts.Add($"{maxPorts} ports distincts observés");
        if (maxRequests is not null) parts.Add($"{maxRequests} requêtes GET / fenêtre");
        if (confidence is not null) parts.Add($"Score ML {Math.Round(confidence.Value * 100):0}%");
        if (parts.Count == 0) parts.Add($"Détection {detector} ({alertCount} alerte(s) regroupée(s))");
        return string.Join(" · ", parts);
    }

    private static bool TryNormalizeIp(string? raw, out string normalized)
    {
        normalized = "";
        if (string.IsNullOrWhiteSpace(raw)) return false;
        if (!IPAddress.TryParse(raw.Trim(), out var ip)) return false;
        normalized = ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4().ToString() : ip.ToString();
        return true;
    }

    private static DateTime ParseUtc(string? raw, DateTime fallback)
    {
        if (string.IsNullOrWhiteSpace(raw)) return fallback;
        if (DateTimeOffset.TryParse(raw.Trim(), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var dto))
            return dto.UtcDateTime;
        return fallback;
    }

    private static string SanitizeLabel(string? raw, string fallback, int maxLength)
    {
        var value = (raw ?? "").Trim();
        if (value.Length == 0) return fallback;
        return value.Length > maxLength ? value[..maxLength] : value;
    }

    private static bool TryGetPropertyIgnoreCase(JsonElement obj, string name, out JsonElement value)
    {
        if (obj.TryGetProperty(name, out value)) return true;
        foreach (var prop in obj.EnumerateObject())
        {
            if (string.Equals(prop.Name, name, StringComparison.OrdinalIgnoreCase))
            {
                value = prop.Value;
                return true;
            }
        }
        value = default;
        return false;
    }

    private static string? ReadString(JsonElement obj, params string[] names)
    {
        foreach (var name in names)
        {
            if (!TryGetPropertyIgnoreCase(obj, name, out var prop)) continue;
            if (prop.ValueKind == JsonValueKind.String) return prop.GetString();
            if (prop.ValueKind == JsonValueKind.Number) return prop.GetRawText();
        }
        return null;
    }

    private static int? ReadInt(JsonElement obj, params string[] names)
    {
        foreach (var name in names)
        {
            if (!TryGetPropertyIgnoreCase(obj, name, out var prop)) continue;
            if (prop.ValueKind == JsonValueKind.Number && prop.TryGetInt32(out var v)) return v;
            if (prop.ValueKind == JsonValueKind.String && int.TryParse(prop.GetString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var s)) return s;
        }
        return null;
    }

    private static double? ReadDouble(JsonElement obj, params string[] names)
    {
        foreach (var name in names)
        {
            if (!TryGetPropertyIgnoreCase(obj, name, out var prop)) continue;
            if (prop.ValueKind == JsonValueKind.Number && prop.TryGetDouble(out var v)) return v;
            if (prop.ValueKind == JsonValueKind.String && double.TryParse(prop.GetString(), NumberStyles.Float, CultureInfo.InvariantCulture, out var s)) return s;
        }
        return null;
    }

    private static DateTimeOffset AsUtc(DateTime time) => new(DateTime.SpecifyKind(time, DateTimeKind.Utc));

    private sealed record NormalizedAlert(
        string Source, string ExternalIncidentId, string Detector, string Severity,
        string SourceIp, string DestinationIp, DateTime FirstSeenUtc, DateTime LastSeenUtc,
        int AlertCount, int? MaxRequestsPerWindow, int? MaxDistinctPortsPerWindow,
        double? Confidence, string Summary, string DeduplicationKey);

    public sealed record ExternalAlertInput(
        string? Source, string? IncidentId, string? Detector, string? Severity,
        string? SourceIp, string? DestinationIp, string? FirstSeen, string? LastSeen,
        int? AlertCount, int? MaxRequestsPerWindow, int? MaxDistinctPortsPerWindow,
        double? Confidence, string? Summary);

    public sealed record IngestedAlertDto(
        long AuditEventId, string ExternalIncidentId, string Source, string Detector,
        string Severity, string SourceIp, int CorrelatedAuthFailures);

    public sealed record IngestResult(
        int Ingested, int SkippedDuplicates, int Correlated, int Invalid,
        IReadOnlyList<string> Errors, IReadOnlyList<IngestedAlertDto> Alerts);

    public sealed record SourceStat(string Source, int Count, DateTimeOffset LastIngestedAtUtc);
    public sealed record DetectorCount(string Detector, int Count);
    public sealed record RecentExternalAlert(
        long AuditEventId, string Source, string ExternalIncidentId, string Detector,
        string Severity, string SourceIp, string DestinationIp, DateTimeOffset FirstSeenUtc,
        DateTimeOffset LastSeenUtc, DateTimeOffset IngestedAtUtc, int AlertCount,
        int? MaxRequestsPerWindow, int? MaxDistinctPortsPerWindow, double? Confidence,
        string Summary, int CorrelatedAuthFailures);

    public sealed record SensorSummary(
        bool Enabled, int TotalAlerts, int CorrelatedCount, SourceStat[] Sources,
        DetectorCount[] Detectors, RecentExternalAlert[] Recent, DarktraceLabStatus? DarktraceLab = null);

    public sealed record DarktraceLabStatus(
        bool Configured,
        bool Available,
        bool IncidentsFileFound,
        DateTimeOffset? IncidentsLastModifiedUtc,
        bool MlReady,
        string[] ModelsDetected);
}
