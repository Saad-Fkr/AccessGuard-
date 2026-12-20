using System.Text.Json;
using AccessGuard.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace AccessGuard.Controllers;

[ApiController, Route("api/soc/external-alerts")]
public sealed class ExternalSensorController(
    ExternalSensorService sensor,
    DarktraceLabConnector connector,
    AuditService audit) : ControllerBase
{
    [HttpPost, AllowAnonymous, IgnoreAntiforgeryToken]
    public async Task<IActionResult> Ingest([FromBody] JsonElement payload, CancellationToken ct)
    {
        if (!sensor.IsEnabled)
            return StatusCode(StatusCodes.Status503ServiceUnavailable,
                new { message = "L’ingestion de capteurs externes n’est pas activée." });

        var providedKey = Request.Headers[ExternalSensorService.SensorKeyHeader].FirstOrDefault();
        if (!sensor.ValidateKey(providedKey))
        {
            await audit.WriteAsync("Ingestion capteur refusée", ExternalSensorService.SensorResource, "Refusé",
                actor: "Capteur non autorisé");
            return Unauthorized(new { message = "Clé de capteur invalide ou absente." });
        }

        if (!sensor.TryParsePayload(payload, out var batchSource, out var items, out var parseError))
            return BadRequest(new { message = parseError });

        var result = await sensor.IngestAsync(batchSource, items, ct);
        return Ok(result);
    }

    [HttpGet("summary"), Authorize(Policy = "audit.read")]
    public async Task<IActionResult> Summary(CancellationToken ct)
    {
        var summary = await sensor.GetSummaryAsync(ct);
        return Ok(summary with { DarktraceLab = connector.GetStatus() });
    }

    [HttpPost("sync"), Authorize(Policy = "audit.read", Roles = IncidentWorkflow.Administrator)]
    public async Task<IActionResult> SyncDarktrace(CancellationToken ct)
    {
        var outcome = await connector.SyncIncidentsAsync(ct);
        return outcome.Ok
            ? Ok(new { message = outcome.Message, result = outcome.Result })
            : StatusCode(outcome.StatusCode, new { message = outcome.Message });
    }

    [HttpPost("run-ml"), Authorize(Policy = "audit.read", Roles = IncidentWorkflow.Administrator)]
    public async Task<IActionResult> RunDarktraceMl([FromQuery] int sampleSize = 2000, CancellationToken ct = default)
    {
        var outcome = await connector.RunMlAnalysisAsync(sampleSize, ct);
        return outcome.Ok
            ? Ok(new { message = outcome.Message, models = outcome.Models, analyzedFlows = outcome.AnalyzedFlows, result = outcome.Result })
            : StatusCode(outcome.StatusCode, new { message = outcome.Message });
    }

    [HttpPost("import"), Authorize(Policy = "audit.read", Roles = IncidentWorkflow.Administrator)]
    public async Task<IActionResult> ImportJson([FromBody] JsonElement payload, CancellationToken ct)
    {
        if (!sensor.TryParsePayload(payload, out var batchSource, out var items, out var parseError))
            return BadRequest(new { message = parseError });

        var result = await sensor.IngestAsync(
            string.IsNullOrWhiteSpace(batchSource) ? "DARKTRACE-LAB" : batchSource,
            items,
            ct);
        return Ok(new
        {
            message = $"Import terminé : {result.Ingested} ajoutée(s), {result.SkippedDuplicates} doublon(s) ignoré(s), {result.Correlated} corrélée(s).",
            result
        });
    }
}
