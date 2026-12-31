package aurick.opsec.mod.config;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

/**
 * Rigorous input/output checks for the config model, mostly as pure functions:
 * JSON round-trips (rule, settings, whole file), load-time repairs, and the match
 * behaviour of a rule after it has been through a serialization cycle.
 */
public final class IoRoundTripHarness {

    private static int passed = 0;
    private static int failed = 0;

    public static void main(String[] args) throws IOException {
        Path configDir = Path.of(System.getProperty("opsec.test.configDir", "/tmp/opencode/harness/config"));
        Files.createDirectories(configDir);
        Path configFile = configDir.resolve("opsec.json");

        // --- ServerRule JSON round-trip: toJson -> fromJson -> toJson is stable.
        ServerRule rule = new ServerRule(ServerRule.MatchType.EXACT, "a.com,b.io,203.0.113.7,[2001:db8::1]");
        rule.setName("My \"quoted\" §a rule \\ 中文");
        rule.setEnabled(false);
        rule.getSettings().setHudText("§dHUD §ltext");
        rule.getSettings().setReselectRuleOnTransfer(false);
        rule.getSettings().setBlockCookies(false);
        JsonObject ruleJson = rule.toJson();
        ServerRule round = ServerRule.fromJson(ruleJson);
        check("rule round-trip: toJson(fromJson(toJson)) is identical",
                round.toJson().equals(ruleJson));
        check("rule round-trip: matchType, pattern, name, enabled survive",
                round.getMatchType() == ServerRule.MatchType.EXACT
                        && round.getPattern().equals(rule.getPattern())
                        && round.getName().equals(rule.getName())
                        && round.isEnabled() == false);
        check("rule round-trip: nested settings survive",
                round.getSettings().getHudText().equals("§dHUD §ltext")
                        && !round.getSettings().isReselectRuleOnTransfer()
                        && !round.getSettings().isBlockCookies());

        // --- SpoofSettings JSON round-trip with every field at a non-default value.
        SpoofSettings full = new SpoofSettings();
        full.setIsolatePackCache(false);
        full.setBlockLocalPackUrls(false);
        full.setStripModShaders(false);
        full.setTranslationProtection(false);
        full.setFakeDefaultKeybinds(false);
        full.setMeteorFix(false);
        full.setPackStripMode(SpoofSettings.StripMode.ALWAYS_ON);
        full.setShowAlerts(false);
        full.setShowToasts(false);
        full.setLogDetections(false);
        full.setDebugAlerts(true);
        full.setDebugCommand(true);
        full.setSigningMode(SpoofSettings.SigningMode.OFF);
        full.setDisableTelemetry(false);
        full.setHudText("§aHUD");
        full.setReselectRuleOnTransfer(false);
        full.setConfirmTransfer(false);
        full.setBlockCookies(false);
        full.setButtonPosition(12, 34);
        full.setSkippedUpdateVersion("1.2.3");
        full.setTamperWarningDismissed(true);
        full.setAlertHintShown(true);
        full.setWhitelistMode(SpoofSettings.WhitelistMode.CUSTOM);
        full.getWhitelistedMods().add("fabric-api");
        full.getWhitelistedMods().add("sodium");
        JsonObject settingsJson = full.toJson();
        JsonObject settingsAfter = SpoofSettings.fromJson(settingsJson).toJson();
        check("settings round-trip: every field survives toJson -> fromJson -> toJson",
                settingsAfter.equals(settingsJson));

        // --- Match behaviour after a serialization cycle (pure).
        ServerRule exact = ServerRule.fromJson(ruleJsonOf("EXACT",
                "a.com,b.io,203.0.113.7,[2001:db8::1],mc.example.com:25565"));
        check("match: EXACT domain matches typed domain",
                exact.matches("a.com", 25565) && !exact.matches("c.com", 25565));
        check("match: EXACT comma list matches each member",
                exact.matches("b.io", 25565) && exact.matches("203.0.113.7", 25565));
        check("match: EXACT IPv4 matches only the literal",
                exact.matches("203.0.113.7", 25565) && !exact.matches("203.0.113.8", 25565));
        check("match: EXACT bracketed IPv6 matches the literal with or without brackets",
                exact.matches("2001:db8::1", 25565) && exact.matches("[2001:db8::1]", 25565));
        check("match: EXACT host:port checks the port",
                exact.matches("mc.example.com", 25565) && !exact.matches("mc.example.com", 25566));
        check("match: EXACT is case-insensitive",
                exact.matches("A.COM", 25565));

        ServerRule regex = ServerRule.fromJson(ruleJsonOf("REGEX", ".*\\.example\\.com"));
        check("match: REGEX fully matches the typed host",
                regex.matches("play.example.com", 25565) && !regex.matches("play.example.org", 25565));
        ServerRule regexQuantifier = ServerRule.fromJson(ruleJsonOf("REGEX", "a{1,3}"));
        check("match: REGEX with a comma quantifier survives the split and matches",
                regexQuantifier.matches("aa", 25565) && !regexQuantifier.matches("aaaa", 25565));
        ServerRule brokenRegex = ServerRule.fromJson(ruleJsonOf("REGEX", "bad.["));
        check("match: an uncompilable REGEX never matches and does not throw",
                !brokenRegex.matches("anything", 25565));

        ServerRule disabled = ServerRule.fromJson(ruleJsonOf("EXACT", "a.com"));
        disabled.setEnabled(false);
        JsonObject disabledJson = disabled.toJson();
        ServerRule disabledAfter = ServerRule.fromJson(disabledJson);
        check("match: a disabled rule never matches, also after reload",
                !disabledAfter.matches("a.com", 25565));
        check("round-trip: disabled flag survives", !disabledAfter.isEnabled());

        ServerRule any = ServerRule.fromJson(anyJsonWithPatternAndDisabled());
        check("ANY rule: pattern is cleared and enabled is forced on load",
                any.isAnyRule() && any.getPattern().isEmpty() && any.isEnabled());
        check("ANY rule: matches every host", any.matches("whatever.example", 1));

        // --- legacy "IP" match type maps to EXACT (same matching behaviour).
        ServerRule legacyIp = ServerRule.fromJson(ruleJsonOf("IP", "203.0.113.7"));
        check("legacy IP matchType maps to EXACT", legacyIp.getMatchType() == ServerRule.MatchType.EXACT);
        check("legacy IP rule still matches its literal", legacyIp.matches("203.0.113.7", 25565));
        ServerRule unknown = ServerRule.fromJson(ruleJsonOf("WILDCARD", "a.com"));
        check("unknown matchType falls back to EXACT", unknown.getMatchType() == ServerRule.MatchType.EXACT);

        // --- Whole-file round-trip through the real load/save path.
        OpsecConfig config = OpsecConfig.getInstance();
        JsonObject seed = new JsonObject();
        seed.addProperty("version", 3);
        seed.add("settings", settingsJson);
        JsonArray rules = new JsonArray();
        rules.add(ruleJsonOf("EXACT", "a.com,b.io"));
        rules.add(ruleJsonOf("REGEX", ".*\\.example\\.com"));
        JsonObject anyRuleJson = ruleJsonOf("ANY", "");
        anyRuleJson.add("settings", settingsJson);
        rules.add(anyRuleJson);
        seed.add("serverRules", rules);
        write(configFile, seed);

        config.load();
        String firstSave = null;
        config.save();
        String afterLoadSave = Files.readString(configFile);
        config.load();
        config.save();
        String afterSecondSave = Files.readString(configFile);
        check("file round-trip: save after load is idempotent",
                afterLoadSave.equals(afterSecondSave));
        check("file round-trip: rule order and ANY-last are preserved",
                config.getServerRules().size() == 3
                        && config.getServerRules().get(0).getPattern().equals("a.com,b.io")
                        && config.getServerRules().get(1).getPattern().equals(".*\\.example\\.com")
                        && config.getServerRules().get(2).isAnyRule());
        check("file round-trip: the ANY rule's settings are the top-level settings mirror",
                savedSettings(configFile).get("hudText").getAsString().equals("§aHUD"));

        // --- Special characters in the whole-file round trip.
        JsonObject specials = new JsonObject();
        specials.addProperty("version", 3);
        specials.add("settings", new JsonObject());
        JsonArray specialRules = new JsonArray();
        JsonObject specialRule = ruleJsonOf("EXACT", "a.com, b.io");
        specialRule.addProperty("name", "name with \"quotes\" and \\ and \n newline 中文");
        specialRules.add(specialRule);
        specials.add("serverRules", specialRules);
        write(configFile, specials);
        config.load();
        config.save();
        JsonObject savedSpecial = JsonParser.parseString(Files.readString(configFile)).getAsJsonObject()
                .getAsJsonArray("serverRules").get(0).getAsJsonObject();
        check("file round-trip: quotes, backslash, newline and unicode in a rule name survive",
                savedSpecial.get("name").getAsString().equals("name with \"quotes\" and \\ and \n newline 中文"));
        check("file round-trip: comma list with a space is preserved verbatim",
                savedSpecial.get("pattern").getAsString().equals("a.com, b.io"));

        // --- Load repairs: invalid EXACT patterns are dropped, valid neighbours stay.
        JsonObject dirty = new JsonObject();
        dirty.addProperty("version", 3);
        dirty.add("settings", new JsonObject());
        JsonArray dirtyRules = new JsonArray();
        dirtyRules.add(ruleJsonOf("EXACT", "2001:db8::1"));
        dirtyRules.add(ruleJsonOf("EXACT", "bad..host"));
        dirtyRules.add(ruleJsonOf("EXACT", "[2001:db8::1]:25565"));
        dirtyRules.add(ruleJsonOf("REGEX", "bad.["));
        dirtyRules.add(ruleJsonOf("ANY", ""));
        dirty.add("serverRules", dirtyRules);
        write(configFile, dirty);
        config.load();
        List<ServerRule> kept = config.getServerRules();
        check("load: invalid EXACT patterns (bare IPv6, empty label) are dropped",
                kept.size() == 3
                        && kept.get(0).getPattern().equals("[2001:db8::1]:25565")
                        && kept.get(1).getPattern().equals("bad.["));
        check("load: the dropped rules are really absent",
                ruleFor(config, "2001:db8::1") == null && ruleFor(config, "bad..host") == null);
        check("load: ANY rule is still last after dropping",
                kept.get(kept.size() - 1).isAnyRule());

        // --- Unknown fields in JSON are ignored, missing fields fall back to defaults.
        JsonObject sparse = new JsonObject();
        sparse.addProperty("version", 3);
        sparse.add("settings", new JsonObject());
        JsonArray sparseRules = new JsonArray();
        JsonObject sparseRule = new JsonObject();
        sparseRule.addProperty("matchType", "EXACT");
        sparseRule.addProperty("pattern", "a.com");
        sparseRule.addProperty("futureField", "ignored");
        sparseRules.add(sparseRule);
        sparse.add("serverRules", sparseRules);
        write(configFile, sparse);
        config.load();
        ServerRule sparseLoaded = ruleFor(config, "a.com");
        check("load: a rule without enabled/name/settings gets defaults",
                sparseLoaded != null && sparseLoaded.isEnabled()
                        && sparseLoaded.getName().isEmpty()
                        && sparseLoaded.getSettings().isShowAlerts() == new SpoofSettings().isShowAlerts());
        check("load: an unknown field does not break the load",
                sparseLoaded != null && sparseLoaded.matches("a.com", 25565));

        System.out.println();
        System.out.println(passed + " passed, " + failed + " failed");
        if (failed > 0) {
            System.exit(1);
        }
    }

    private static JsonObject ruleJsonOf(String matchType, String pattern) {
        JsonObject json = new JsonObject();
        json.addProperty("matchType", matchType);
        json.addProperty("pattern", pattern);
        json.addProperty("name", "");
        json.addProperty("enabled", true);
        json.add("settings", new JsonObject());
        return json;
    }

    private static JsonObject anyJsonWithPatternAndDisabled() {
        JsonObject json = new JsonObject();
        json.addProperty("matchType", "ANY");
        json.addProperty("pattern", "should-be-cleared");
        json.addProperty("enabled", false);
        json.add("settings", new JsonObject());
        return json;
    }

    private static void write(Path file, JsonObject json) throws IOException {
        Files.writeString(file, json.toString());
    }

    private static JsonObject savedSettings(Path file) throws IOException {
        return JsonParser.parseString(Files.readString(file)).getAsJsonObject().getAsJsonObject("settings");
    }

    private static ServerRule ruleFor(OpsecConfig config, String pattern) {
        for (ServerRule r : config.getServerRules()) {
            if (pattern.equals(r.getPattern())) {
                return r;
            }
        }
        return null;
    }

    private static void check(String what, boolean ok) {
        if (ok) {
            passed++;
            System.out.println("  ok   " + what);
        } else {
            failed++;
            System.out.println("  FAIL " + what);
        }
    }
}
