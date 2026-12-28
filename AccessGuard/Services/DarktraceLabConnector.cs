using System.Diagnostics;
using System.Globalization;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Options;

namespace AccessGuard.Services;

/// <summary>
/// Read-only connector to an external DARKTRACE-LAB directory.
/// Never creates, modifies, or deletes any file inside DarktraceLabPath.
/// </summary>
public sealed class DarktraceLabConnector(
    IOptions<ExternalSensorOptions> options,
    IWebHostEnvironment env,
    ExternalSensorService sensor)
{
    private readonly ExternalSensorOptions settings = options.Value;

    public ExternalSensorService.DarktraceLabStatus GetStatus()
    {
        var root = ResolveLabRoot();
        if (root.Length == 0)
            return new(false, false, false, null, false, []);

        if (!Directory.Exists(root))
            return new(true, false, false, null, false, []);

        var incidentsPath = Path.Combine(root, "alerts", "incidents.json");
        var incidentsFound = File.Exists(incidentsPath);
        DateTimeOffset? modifiedUtc = incidentsFound
            ? new DateTimeOffset(File.GetLastWriteTimeUtc(incidentsPath), TimeSpan.Zero)
            : null;

        var modelsDir = Path.Combine(root, "models");
        var models = Directory.Exists(modelsDir)
            ? Directory.EnumerateFiles(modelsDir, "*.pkl", SearchOption.TopDirectoryOnly)
                .Select(Path.GetFileName)
                .Where(name => !string.IsNullOrEmpty(name))
                .Cast<string>()
                .OrderBy(name => name, StringComparer.OrdinalIgnoreCase)
                .ToArray()
            : [];

        var hasMlModel = models.Any(m =>
            string.Equals(m, "random_forest_multiclass.pkl", StringComparison.OrdinalIgnoreCase)
            || string.Equals(m, "isolation_forest_v2.pkl", StringComparison.OrdinalIgnoreCase));
        var pythonExe = ResolvePythonExecutable(root);
        var bridgeScript = ResolveBridgeScriptPath();
        var mlReady = hasMlModel && pythonExe is not null && bridgeScript is not null;

        return new(true, true, incidentsFound, modifiedUtc, mlReady, models);
    }

    public async Task<SyncOutcome> SyncIncidentsAsync(CancellationToken ct = default)
    {
        var root = ResolveLabRoot();
        if (root.Length == 0)
            return new(false, 400, "Le chemin AccessGuard:ExternalSensors:DarktraceLabPath n’est pas configuré.", null);

        var incidentsPath = Path.Combine(root, "alerts", "incidents.json");
        if (!File.Exists(incidentsPath))
            return new(false, 404, "Fichier alerts/incidents.json introuvable dans DARKTRACE-LAB.", null);

        JsonDocument doc;
        try
        {
            await using var stream = new FileStream(incidentsPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            doc = await JsonDocument.ParseAsync(stream, cancellationToken: ct);
        }
        catch (JsonException)
        {
            return new(false, 400, "Le fichier incidents.json de DARKTRACE-LAB n’est pas un JSON valide.", null);
        }

        using (doc)
        {
            if (!sensor.TryParsePayload(doc.RootElement, out var batchSource, out var items, out var parseError))
                return new(false, 400, parseError ?? "Format d’incidents invalide.", null);

            var result = await sensor.IngestAsync(
                string.IsNullOrWhiteSpace(batchSource) ? "DARKTRACE-LAB" : batchSource,
                items,
                ct);
            return new(true, 200,
                $"Synchronisation terminée : {result.Ingested} ajoutée(s), {result.SkippedDuplicates} doublon(s) ignoré(s), {result.Correlated} corrélée(s).",
                result);
        }
    }

    public async Task<MlRunOutcome> RunMlAnalysisAsync(int sampleSize = 2000, CancellationToken ct = default)
    {
        var root = ResolveLabRoot();
        var status = GetStatus();
        if (!status.MlReady)
            return new(false, 503, "Le pont ML (modèles .pkl + environnement Python DARKTRACE-LAB) n’est pas disponible.", [], 0, null);

        var pythonExe = ResolvePythonExecutable(root)!;
        var bridgeScript = ResolveBridgeScriptPath()!;
        var clampedSample = Math.Clamp(sampleSize, 200, 10000);

        var startInfo = new ProcessStartInfo
        {
            FileName = pythonExe,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
            WorkingDirectory = env.ContentRootPath,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8
        };
        startInfo.ArgumentList.Add(bridgeScript);
        startInfo.ArgumentList.Add("--lab-dir");
        startInfo.ArgumentList.Add(root);
        startInfo.ArgumentList.Add("--sample-size");
        startInfo.ArgumentList.Add(clampedSample.ToString(CultureInfo.InvariantCulture));
        startInfo.Environment["PYTHONDONTWRITEBYTECODE"] = "1";
        startInfo.Environment["PYTHONUTF8"] = "1";
        startInfo.Environment["PYTHONIOENCODING"] = "utf-8";
        startInfo.Environment["OMP_NUM_THREADS"] = "1";
        startInfo.Environment["OPENBLAS_NUM_THREADS"] = "1";
        startInfo.Environment["MKL_NUM_THREADS"] = "1";

        using var process = new Process { StartInfo = startInfo };
        try
        {
            if (!process.Start())
                return new(false, 503, "Impossible de démarrer l’analyse ML Python.", [], 0, null);
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException)
        {
            return new(false, 503, "Exécution du moteur ML impossible.", [], 0, null);
        }

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(TimeSpan.FromSeconds(Math.Clamp(settings.MlTimeoutSeconds, 5, 300)));

        string stdout;
        string stderr;
        try
        {
            var outTask = process.StandardOutput.ReadToEndAsync(timeoutCts.Token);
            var errTask = process.StandardError.ReadToEndAsync(timeoutCts.Token);
            await process.WaitForExitAsync(timeoutCts.Token);
            stdout = await outTask;
            stderr = await errTask;
        }
        catch (OperationCanceledException)
        {
            TryKillTree(process);
            return new(false, 504, "Délai dépassé lors de l’analyse ML DARKTRACE-LAB.", [], 0, null);
        }

        if (process.ExitCode != 0)
        {
            var detail = string.IsNullOrWhiteSpace(stderr) ? $"code {process.ExitCode}" : stderr.Trim();
            if (detail.Length > 240) detail = detail[..240];
            return new(false, 502, $"Échec du moteur ML : {detail}", [], 0, null);
        }

        JsonDocument doc;
        try
        {
            doc = JsonDocument.Parse(stdout);
        }
        catch (JsonException)
        {
            return new(false, 502, "Sortie JSON invalide du pont ML DARKTRACE-LAB.", [], 0, null);
        }

        using (doc)
        {
            var rootEl = doc.RootElement;
            var models = new List<string>();
            if (rootEl.TryGetProperty("models", out var modelsEl) && modelsEl.ValueKind == JsonValueKind.Array)
            {
                foreach (var m in modelsEl.EnumerateArray())
                    if (m.ValueKind == JsonValueKind.String && m.GetString() is { } s)
                        models.Add(s);
            }

            var analyzedFlows = rootEl.TryGetProperty("analyzed_flows", out var afEl) && afEl.TryGetInt32(out var af)
                ? af : 0;

            if (!sensor.TryParsePayload(rootEl, out var batchSource, out var items, out var parseError))
                return new(false, 502, parseError ?? "Aucune alerte ML générée.", models.ToArray(), analyzedFlows, null);

            var result = await sensor.IngestAsync(
                string.IsNullOrWhiteSpace(batchSource) ? "DARKTRACE-LAB" : batchSource,
                items,
                ct);
            return new(true, 200,
                $"Analyse ML terminée ({analyzedFlows} flux) : {result.Ingested} alerte(s) ajoutée(s), {result.SkippedDuplicates} doublon(s) ignoré(s).",
                models.ToArray(),
                analyzedFlows,
                result);
        }
    }

    private string ResolveLabRoot()
    {
        var configured = settings.DarktraceLabPath?.Trim() ?? "";
        if (configured.Length > 0)
            return configured;

        var candidates = new[]
        {
            Path.Combine(env.ContentRootPath, "DarktraceBundle"),
            Path.Combine(AppContext.BaseDirectory, "DarktraceBundle")
        };
        return candidates.FirstOrDefault(Directory.Exists) ?? "";
    }

    private static string? ResolvePythonExecutable(string root)
    {
        var envPython = Environment.GetEnvironmentVariable("ACCESSGUARD_ML_PYTHON")?.Trim();
        var candidates = new[]
        {
            Path.Combine(root, ".venv", "Scripts", "python.exe"),
            Path.Combine(root, ".venv", "bin", "python"),
            string.IsNullOrWhiteSpace(envPython) ? null : envPython,
            "/opt/ml-venv/bin/python",
            "/usr/bin/python3"
        };
        return candidates.FirstOrDefault(path => !string.IsNullOrWhiteSpace(path) && File.Exists(path));
    }

    private string? ResolveBridgeScriptPath()
    {
        var candidates = new[]
        {
            Path.Combine(env.ContentRootPath, "Tools", "darktrace_ml_bridge.py"),
            Path.Combine(AppContext.BaseDirectory, "Tools", "darktrace_ml_bridge.py")
        };
        return candidates.FirstOrDefault(File.Exists);
    }

    private static void TryKillTree(Process process)
    {
        try
        {
            if (!process.HasExited)
                process.Kill(entireProcessTree: true);
        }
        catch
        {
            // Ignore cleanup errors when process already terminated.
        }
    }

    public sealed record SyncOutcome(bool Ok, int StatusCode, string Message, ExternalSensorService.IngestResult? Result);
    public sealed record MlRunOutcome(bool Ok, int StatusCode, string Message, string[] Models, int AnalyzedFlows, ExternalSensorService.IngestResult? Result);
}
