using AccessGuard.Data;
using AccessGuard.Models;
using AccessGuard.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;
namespace AccessGuard.Controllers;
[ApiController,Authorize,Route("api/account")]
public class AccountApiController(
    AppDbContext db,
    UserManager<AppUser> users,
    SignInManager<AppUser> signin,
    AuditService audit,
    PartnerGateway gateway,
    IConfiguration config) : ControllerBase {

    private static string DescribeIdentityError(IdentityError error) => error.Code switch {
        "PasswordMismatch" => "Mot de passe actuel incorrect.",
        "PasswordTooShort" => "Le mot de passe doit contenir au moins 12 caractères.",
        "PasswordRequiresDigit" => "Le mot de passe doit contenir au moins un chiffre.",
        "PasswordRequiresLower" => "Le mot de passe doit contenir au moins une lettre minuscule.",
        "PasswordRequiresUpper" => "Le mot de passe doit contenir au moins une lettre majuscule.",
        "PasswordRequiresNonAlphanumeric" => "Le mot de passe doit contenir au moins un caractère spécial.",
        _ => error.Description
    };

    [HttpGet("overview")]
    public async Task<IActionResult> Overview() {
        var me = (await users.GetUserAsync(User))!;
        var role = (await users.GetRolesAsync(me)).FirstOrDefault() ?? "Employé";
        var recoveryCodesLeft = me.TwoFactorEnabled ? await users.CountRecoveryCodesAsync(me) : 0;

        var checks = new[] {
            new { id = "active", label = "Compte actif", passed = me.IsActive, points = 25, detail = me.IsActive ? "Votre compte est autorisé à se connecter." : "Votre compte est désactivé." },
            new { id = "password", label = "Mot de passe conforme (≥ 12 car.)", passed = true, points = 25, detail = "Politique de complexité appliquée par Identity." },
            new { id = "mfa", label = "Double authentification (2FA)", passed = me.TwoFactorEnabled, points = 35, detail = me.TwoFactorEnabled ? "Google Authenticator protège vos connexions." : "Activez la 2FA pour bloquer les accès non autorisés." },
            new { id = "recovery", label = "Codes de récupération disponibles", passed = me.TwoFactorEnabled && recoveryCodesLeft > 0, points = 15, detail = me.TwoFactorEnabled ? $"{recoveryCodesLeft} code(s) restant(s)." : "Générés lors de l’activation de la 2FA." }
        };
        var securityScore = checks.Where(c => c.passed).Sum(c => c.points);
        var securityLevel = securityScore >= 85 ? "Renforcé" : securityScore >= 50 ? "Moyen" : "À sécuriser";

        var apps = new List<object>();
        foreach (var section in config.GetSection("AccessGuard:Sites").GetChildren()) {
            var site = gateway.Site(section.Key);
            if (site is null || !gateway.Admits(site, me)) continue;
            var launchUrl = new Uri(site.Callback).GetLeftPart(UriPartial.Authority);
            apps.Add(new { id = section.Key, name = site.Name, launchUrl, protocol = "SSO PKCE" });
        }

        var email = me.Email;
        var scopedEvents = db.AuditEvents.AsNoTracking()
            .Where(e => e.ActorId == me.Id || e.TargetId == me.Id || (email != null && e.Actor == email));

        var since7d = DateTime.UtcNow.AddDays(-7);
        var personalAlerts7d = await scopedEvents.CountAsync(e => e.Result != "Succès" && e.Time >= since7d);
        var lastSignIn = await scopedEvents
            .Where(e => e.Action == "Connexion" && e.Result == "Succès")
            .OrderByDescending(e => e.Id)
            .Select(e => (DateTime?)e.Time)
            .FirstOrDefaultAsync();
        var recentRows = await scopedEvents.OrderByDescending(e => e.Id).Take(15).ToListAsync();
        var recentActivity = recentRows.Select(e => {
            var f = IpAddressFormatter.Format(e.Ip);
            return new {
                id = e.Id,
                time = DateTime.SpecifyKind(e.Time, DateTimeKind.Utc),
                action = e.Action,
                resource = e.Resource,
                result = e.Result,
                ip = e.Ip,
                ipDisplay = f.Primary,
                ipDetail = f.Detail
            };
        });

        var currentIp = IpAddressFormatter.Format(audit.ClientIp);
        return Ok(new {
            profile = new { id = me.Id, name = me.FullName, email = me.Email, role, mfa = me.TwoFactorEnabled, recoveryCodesLeft },
            securityScore,
            securityLevel,
            checks,
            currentSession = new {
                ipDisplay = string.IsNullOrEmpty(currentIp.Primary) ? "—" : currentIp.Primary,
                ipDetail = currentIp.Detail,
                scheme = Request.Scheme.ToUpperInvariant(),
                timeoutMinutes = 30,
                lastSignInUtc = lastSignIn.HasValue ? DateTime.SpecifyKind(lastSignIn.Value, DateTimeKind.Utc) : (DateTime?)null
            },
            apps,
            recentActivity,
            personalAlerts7d
        });
    }

    [HttpPost("profile"),EnableRateLimiting("authentication")]
    public async Task<IActionResult> Profile(ProfileRequest r){
        var user=(await users.GetUserAsync(User))!;
        if(!await users.CheckPasswordAsync(user,r.Password))return BadRequest(new{message="Mot de passe actuel incorrect."});
        var email=r.Email.Trim().ToLowerInvariant();var existing=await users.FindByEmailAsync(email);
        if(existing!=null&&existing.Id!=user.Id)return Conflict(new{message="Cette adresse est déjà utilisée."});
        user.FullName=r.Name.Trim();user.Email=email;user.UserName=email;
        var result=await users.UpdateAsync(user);if(!result.Succeeded)return BadRequest(new{message=string.Join(" ",result.Errors.Select(x=>x.Description))});
        await users.UpdateSecurityStampAsync(user);await signin.RefreshSignInAsync(user);await audit.WriteAsync("Modification du profil","Compte",target:user.Id);return Ok(new{message="Profil enregistré."});
    }

    [HttpPost("password"),EnableRateLimiting("authentication")]
    public async Task<IActionResult> ChangePassword(ChangePasswordRequest r) {
        var user = (await users.GetUserAsync(User))!;
        if (r.CurrentPassword == r.NewPassword)
            return BadRequest(new { message = "Le nouveau mot de passe doit être différent de l’actuel." });
        var result = await users.ChangePasswordAsync(user, r.CurrentPassword, r.NewPassword);
        if (!result.Succeeded) {
            if (result.Errors.Any(e => e.Code == "PasswordMismatch"))
                return BadRequest(new { message = "Mot de passe actuel incorrect." });
            return BadRequest(new { message = string.Join(" ", result.Errors.Select(DescribeIdentityError).Distinct()) });
        }
        await signin.RefreshSignInAsync(user);
        await audit.WriteAsync("Changement de mot de passe", "Compte", target: user.Id);
        return Ok(new { message = "Mot de passe mis à jour. Les autres sessions ont été déconnectées." });
    }

    [HttpPost("sessions/revoke"),EnableRateLimiting("authentication")]
    public async Task<IActionResult> RevokeSessions() {
        var user = (await users.GetUserAsync(User))!;
        await users.UpdateSecurityStampAsync(user);
        await signin.RefreshSignInAsync(user);
        await audit.WriteAsync("Révocation des autres sessions", "Compte", target: user.Id);
        return Ok(new { message = "Toutes les autres sessions ont été déconnectées." });
    }

    [HttpPost("twofactor/prepare"),EnableRateLimiting("authentication")]
    public async Task<IActionResult> Prepare(PasswordRequest r){
        var user=(await users.GetUserAsync(User))!;if(!await users.CheckPasswordAsync(user,r.Password))return BadRequest(new{message="Mot de passe actuel incorrect."});
        if(user.TwoFactorEnabled)return Conflict(new{message="La 2FA est déjà activée. Désactivez-la avant de remplacer la clé."});
        // A prepare request reuses a pending key; it never invalidates an enabled authenticator.
        if(await users.GetAuthenticatorKeyAsync(user)==null)await users.ResetAuthenticatorKeyAsync(user);
        var key=await users.GetAuthenticatorKeyAsync(user);
        await signin.RefreshSignInAsync(user);await audit.WriteAsync("Préparation de la 2FA","Compte",target:user.Id);
        return Ok(new{secret=key,uri=$"otpauth://totp/{Uri.EscapeDataString("AccessGuard:"+user.Email)}?secret={key}&issuer=AccessGuard&digits=6&period=30"});
    }
    [HttpPost("twofactor/enable"),EnableRateLimiting("authentication")]
    public async Task<IActionResult> Enable(CodeRequest r){
        var user=(await users.GetUserAsync(User))!;if(user.TwoFactorEnabled)return Conflict(new{message="La 2FA est déjà activée."});
        if(!await users.VerifyTwoFactorTokenAsync(user,users.Options.Tokens.AuthenticatorTokenProvider,r.Code.Replace(" ","").Replace("-","")))return BadRequest(new{message="Code invalide ou expiré."});
        await users.SetTwoFactorEnabledAsync(user,true);var codes=await users.GenerateNewTwoFactorRecoveryCodesAsync(user,10);await users.UpdateSecurityStampAsync(user);await signin.RefreshSignInAsync(user);await audit.WriteAsync("Activation de la 2FA","Compte",target:user.Id);return Ok(new{message="2FA activée.",recoveryCodes=codes});
    }
    [HttpPost("twofactor/disable"),EnableRateLimiting("authentication")]
    public async Task<IActionResult> Disable(SensitiveRequest r){
        var user=(await users.GetUserAsync(User))!;
        if(!await users.CheckPasswordAsync(user,r.Password)||!await users.VerifyTwoFactorTokenAsync(user,users.Options.Tokens.AuthenticatorTokenProvider,r.Code.Replace(" ","")))return BadRequest(new{message="Mot de passe ou code incorrect."});
        await users.SetTwoFactorEnabledAsync(user,false);await users.ResetAuthenticatorKeyAsync(user);await users.GenerateNewTwoFactorRecoveryCodesAsync(user,0);await users.UpdateSecurityStampAsync(user);await signin.RefreshSignInAsync(user);await audit.WriteAsync("Désactivation de la 2FA","Compte",target:user.Id);return Ok(new{message="2FA désactivée."});
    }
}
