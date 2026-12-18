using System.Text.Json;
using RouteProtect.Core;

namespace RouteProtect.Tests;

internal static class RatingCredentialsCases
{
    // No access to the current user's credential store.
    internal static void Run()
    {
        static void Check(bool pass, string reason)
        {
            if (!pass) throw new InvalidOperationException("Rating credentials: " + reason);
        }

        var empty = new RatingCredentials();
        var both = empty.Edited(" demo-user ", " sample-key-one ", " sample-key-two ", false, false);
        Check(empty.Valid && !empty.HasScamalytics && !empty.HasAbuseIpDb, "unconfigured");
        Check(both.Valid && both.HasScamalytics && both.HasAbuseIpDb &&
            both.Edited("", "", "", false, false) == both, "blank fields retain existing keys");
        Check(both.Edited("", "changed", "", false, true) == new RatingCredentials("demo-user", "changed"),
            "rotate one key and remove the other");
        Check(both.Edited("discarded", "discarded", "", true, false) == new RatingCredentials(AbuseIpDbKey: "sample-key-two"),
            "clearing takes precedence");
        Check(!new RatingCredentials("..", "key").Valid && !new RatingCredentials(AbuseIpDbKey: "line\nbreak").Valid &&
            !new RatingCredentials(ScamalyticsKey: "missing-user").Valid, "reject malformed or incomplete credentials");
        try
        {
            both.Edited("different-user", "", "", false, false);
            throw new InvalidOperationException("Existing key was reused for a different account.");
        }
        catch (ArgumentException) { }
        string log = both + JsonSerializer.Serialize(both);
        Check(!log.Contains("sample-key") && !log.Contains("demo-user"), "sensitive values leaked in diagnostics");
    }
}
