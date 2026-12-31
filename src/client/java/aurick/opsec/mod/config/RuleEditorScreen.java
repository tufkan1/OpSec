package aurick.opsec.mod.config;

import aurick.opsec.mod.lang.OpsecLang;
import aurick.opsec.mod.lang.OpsecStrings;
import aurick.opsec.mod.tracking.ModRegistry;
import dev.isxander.yacl3.api.ConfigCategory;
import dev.isxander.yacl3.api.Option;
import dev.isxander.yacl3.api.OptionDescription;
import dev.isxander.yacl3.api.ButtonOption;
import dev.isxander.yacl3.api.OptionGroup;
import dev.isxander.yacl3.api.YetAnotherConfigLib;
import dev.isxander.yacl3.api.controller.BooleanControllerBuilder;
import dev.isxander.yacl3.api.controller.EnumControllerBuilder;
import dev.isxander.yacl3.api.controller.StringControllerBuilder;
import dev.isxander.yacl3.gui.YACLScreen;
import dev.isxander.yacl3.gui.controllers.ActionController;
import dev.isxander.yacl3.gui.controllers.LabelController;
import net.minecraft.client.Minecraft;
import net.minecraft.client.gui.screens.Screen;
import net.minecraft.network.chat.Component;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/**
 * The per-rule editor, built on YACL.
 *
 * <p>The editing target is always the rule the user picked in the server-rules list — never
 * {@code config.getSettings()}, which reflects the currently connected server. Every option
 * binds straight into that rule's {@link SpoofSettings}, so a rule is a self-contained
 * profile; YACL applies the pending values and then runs {@code config::save}.</p>
 *
 * <p>OpSec-Enhanced builds this form on Cloth Config with an error supplier on the pattern
 * field. YACL has no error-supplier hook, so a broken regex is surfaced the other way round:
 * the pattern option's description is computed from the current value and shows the compile
 * error inline. A broken pattern is harmless by construction — {@code ServerRule} treats an
 * uncompilable regex as never-matching.</p>
 */
public final class RuleEditorScreen {

    private RuleEditorScreen() {
    }

    public static Screen create(Screen parent, ServerRule rule) {
        return create(parent, rule, false);
    }

    /**
     * Opens the editor. A new rule ({@code isNew}) lives only in this screen until its
     * pattern validates: Save Changes then adds it to the config, Cancel throws the
     * scratch away — an empty or malformed pattern can never reach the config file.
     */
    public static Screen create(Screen parent, ServerRule rule, boolean isNew) {
        OpsecConfig config = OpsecConfig.getInstance();
        ConfigCategory.Builder category = ConfigCategory.createBuilder()
                .name(OpsecLang.component(OpsecStrings.SCREEN_RULE_SETTINGS_TITLE));

        Option<String> patternOption = addIdentityEntries(category, rule);
        addAppearanceEntries(category, rule);
        addProtectionEntries(category, rule);
        addWhitelistEntries(category, rule);
        addMiscEntries(category, rule);

        Screen screen = YetAnotherConfigLib.createBuilder()
                .title(OpsecLang.component(OpsecStrings.SCREEN_RULE_SETTINGS_TITLE))
                .category(category.build())
                .save(() -> {
                    if (!rule.isAnyRule() && !ServerRule.isValidPattern(rule.getMatchType(), rule.getPattern())) {
                        return;
                    }
                    if (isNew && !config.getServerRules().contains(rule)) {
                        config.addServerRule(rule);
                    }
                    config.save();
                })
                .build()
                .generateScreen(parent);
        if (patternOption != null) {
            activeRule = rule;
            activePatternOption = patternOption;
            refreshSaveButton(ServerRule.isValidPattern(rule.getMatchType(), patternOption.pendingValue()));
        } else {
            activeRule = null;
            activePatternOption = null;
        }
        return screen;
    }

    private static Option<String> addIdentityEntries(ConfigCategory.Builder category, ServerRule rule) {
        if (rule.isAnyRule()) {
            category.option(labelOption(OpsecLang.component(OpsecStrings.RULE_ANY_DESCRIPTION)));
            return null;
        }

        category.option(Option.<String>createBuilder()
                .name(OpsecLang.component(OpsecStrings.RULES_NAME))
                .description(OptionDescription.of(OpsecLang.component(OpsecStrings.RULES_NAME_TOOLTIP)))
                .binding(
                        "",
                        rule::getName,
                        rule::setName)
                .controller(StringControllerBuilder::create)
                .build());

        category.option(Option.<ServerRule.MatchType>createBuilder()
                .name(OpsecLang.component(OpsecStrings.RULE_MATCH_TYPE))
                .description(OptionDescription.of(OpsecLang.component(OpsecStrings.RULE_MATCH_TYPE_TOOLTIP)))
                .binding(
                        ServerRule.MatchType.EXACT,
                        rule::getMatchType,
                        rule::setMatchType)
                .controller(opt -> EnumControllerBuilder.create(opt)
                        .enumClass(ServerRule.MatchType.class)
                        .valueFormatter(type -> Component.literal(type.name())))
                .build());

        Option<String> patternOption = Option.<String>createBuilder()
                .name(OpsecLang.component(OpsecStrings.RULE_APPLIES_TO))
                .description(value -> patternDescription(rule, value))
                .binding(
                        "",
                        rule::getPattern,
                        value -> {
                            if (ServerRule.isValidPattern(rule.getMatchType(), value)) {
                                rule.setPattern(value);
                            }
                        })
                .controller(StringControllerBuilder::create)
                .listener((opt, newValue) -> applySaveGating(newValue, rule))
                .build();
        category.option(patternOption);

        category.option(toggleOption(
                OpsecLang.component(OpsecStrings.RULE_ENABLED), null,
                rule::isEnabled, rule::setEnabled));
        return patternOption;
    }

    private static OptionDescription patternDescription(ServerRule rule, String value) {
        if (value == null || value.isBlank()) {
            return OptionDescription.of(
                    OpsecLang.component(OpsecStrings.RULE_APPLIES_TO_TOOLTIP),
                    OpsecLang.component(OpsecStrings.RULE_ERROR_NO_PATTERN));
        }
        if (ServerRule.isValidPattern(rule.getMatchType(), value)) {
            return OptionDescription.of(OpsecLang.component(OpsecStrings.RULE_APPLIES_TO_TOOLTIP));
        }
        if (rule.getMatchType() == ServerRule.MatchType.REGEX) {
            for (String pattern : ServerRule.splitPatterns(value)) {
                try {
                    Pattern.compile(pattern);
                } catch (PatternSyntaxException e) {
                    return OptionDescription.of(
                            OpsecLang.component(OpsecStrings.RULE_APPLIES_TO_TOOLTIP),
                            OpsecLang.component(OpsecStrings.RULE_ERROR_BAD_REGEX, pattern));
                }
            }
        }
        return OptionDescription.of(
                OpsecLang.component(OpsecStrings.RULE_APPLIES_TO_TOOLTIP),
                OpsecLang.component(OpsecStrings.RULE_ERROR_BAD_HOST));
    }

    private static void addAppearanceEntries(ConfigCategory.Builder category, ServerRule rule) {
        SpoofSettings settings = rule.getSettings();
        OptionGroup.Builder group = OptionGroup.createBuilder()
                .name(OpsecLang.component(OpsecStrings.SECTION_APPEARANCE))
                .collapsed(false);
        group.option(Option.<String>createBuilder()
                .name(OpsecLang.component(OpsecStrings.OPTION_HUD_TEXT))
                .description(OptionDescription.of(OpsecLang.component(OpsecStrings.TOOLTIP_HUD_TEXT)))
                .binding(
                        "",
                        settings::getHudText,
                        settings::setHudText)
                .controller(StringControllerBuilder::create)
                .build());
        category.group(group.build());
    }

    private static void addProtectionEntries(ConfigCategory.Builder category, ServerRule rule) {
        SpoofSettings settings = rule.getSettings();
        OptionGroup.Builder group = OptionGroup.createBuilder()
                .name(OpsecLang.component(OpsecStrings.SECTION_PROTECTION))
                .collapsed(false);

        if (OpsecConfig.EXPLOIT_PREVENTER_LOADED) {
            group.option(labelOption(OpsecLang.component(OpsecStrings.EP_MANAGED_HEADER)));
        } else {
            group.option(toggleOption(
                    OpsecLang.component(OpsecStrings.OPTION_SPOOF_AS_VANILLA),
                    OpsecLang.component(OpsecStrings.OPTION_SPOOF_AS_VANILLA_TOOLTIP),
                    settings::isSpoofAsVanilla, settings::setSpoofAsVanilla));
        }

        if (OpsecConfig.EXPLOIT_PREVENTER_LOADED) {
            group.option(labelOption(OpsecLang.component(OpsecStrings.EP_MANAGED_HEADER)));
        } else {
            if (OpsecConfig.MC_VERSION_HAS_MULTI_PACK) {
                group.option(toggleOption(
                        OpsecLang.component(OpsecStrings.OPTION_ISOLATE_PACK_CACHE),
                        OpsecLang.component(OpsecStrings.TOOLTIP_ISOLATE_PACK_CACHE),
                        settings::isIsolatePackCache, settings::setIsolatePackCache));
            }
            if (OpsecConfig.MC_VERSION_HAS_BLOCK_LOCAL_URLS) {
                group.option(toggleOption(
                        OpsecLang.component(OpsecStrings.OPTION_BLOCK_LOCAL_PACK_URLS),
                        OpsecLang.component(OpsecStrings.TOOLTIP_BLOCK_LOCAL_PACK_URLS),
                        settings::isBlockLocalPackUrls, settings::setBlockLocalPackUrls));
            }
            group.option(Option.<SpoofSettings.StripMode>createBuilder()
                    .name(OpsecLang.component(OpsecStrings.OPTION_PACK_STRIP_MODE))
                    .description(OptionDescription.of(OpsecLang.component(packStripTooltip(settings.getPackStripMode()))))
                    .binding(
                            SpoofSettings.StripMode.MANUAL,
                            settings::getPackStripMode,
                            settings::setPackStripMode)
                    .controller(opt -> EnumControllerBuilder.create(opt)
                            .enumClass(SpoofSettings.StripMode.class)
                            .valueFormatter(RuleEditorScreen::stripModeName))
                    .build());
        }

        group.option(toggleOption(
                OpsecLang.component(OpsecStrings.OPTION_STRIP_MOD_SHADERS),
                OpsecLang.component(OpsecStrings.TOOLTIP_STRIP_MOD_SHADERS),
                settings::isStripModShaders, settings::setStripModShaders));

        if (OpsecConfig.EXPLOIT_PREVENTER_LOADED) {
            group.option(labelOption(OpsecLang.component(OpsecStrings.EP_MANAGED_HEADER)));
        } else {
            group.option(toggleOption(
                    OpsecLang.component(OpsecStrings.OPTION_KEY_RESOLUTION_SPOOFING),
                    OpsecLang.component(OpsecStrings.TOOLTIP_KEY_RESOLUTION_SPOOFING),
                    settings::isTranslationProtectionEnabled, settings::setTranslationProtection));

            group.option(toggleOption(
                    OpsecLang.component(OpsecStrings.OPTION_FAKE_DEFAULT_KEYBINDS),
                    OpsecLang.component(OpsecStrings.TOOLTIP_FAKE_DEFAULT_KEYBINDS),
                    settings::isFakeDefaultKeybinds, settings::setFakeDefaultKeybinds));

            //? if <26.1 {
            group.option(toggleOption(
                    OpsecLang.component(OpsecStrings.OPTION_METEOR_FIX),
                    OpsecLang.component(OpsecStrings.TOOLTIP_METEOR_FIX),
                    settings::isMeteorFix, settings::setMeteorFix));

            if (aurick.opsec.mod.mixin.MeteorMixinCanceller.needsRestart(settings.isMeteorFix())) {
                group.option(labelOption(OpsecLang.component(OpsecStrings.SECTION_RESTART_WARNING)));
            }
            //?}
        }

        category.group(group.build());
    }

    private static void addWhitelistEntries(ConfigCategory.Builder category, ServerRule rule) {
        SpoofSettings settings = rule.getSettings();
        OptionGroup.Builder group = OptionGroup.createBuilder()
                .name(OpsecLang.component(OpsecStrings.SECTION_MOD_WHITELIST))
                .collapsed(true);

        if (OpsecConfig.EXPLOIT_PREVENTER_LOADED) {
            group.option(labelOption(OpsecLang.component(OpsecStrings.EP_MANAGED_HEADER)));
            category.group(group.build());
            return;
        }

        SpoofSettings.WhitelistMode initialMode = settings.getWhitelistMode() == SpoofSettings.WhitelistMode.CUSTOM
                ? SpoofSettings.WhitelistMode.CUSTOM
                : SpoofSettings.WhitelistMode.AUTO;
        // Declared before the mode option: its availability listener flips these.
        List<Option<Boolean>> modToggles = new ArrayList<>();
        List<ButtonOption> modeGatedButtons = new ArrayList<>();
        boolean customMode = settings.getWhitelistMode() == SpoofSettings.WhitelistMode.CUSTOM;
        group.option(Option.<SpoofSettings.WhitelistMode>createBuilder()
                .name(OpsecLang.component(OpsecStrings.OPTION_WHITELIST_MODE))
                .description(OptionDescription.of(OpsecLang.component(whitelistModeTooltip(initialMode))))
                .binding(
                        SpoofSettings.WhitelistMode.AUTO,
                        () -> settings.getWhitelistMode() == SpoofSettings.WhitelistMode.CUSTOM
                                ? SpoofSettings.WhitelistMode.CUSTOM
                                : SpoofSettings.WhitelistMode.AUTO,
                        value -> {
                            // Spoof-as-vanilla implies block-all; the mode must stay OFF there.
                            if (!settings.isSpoofAsVanilla()) {
                                settings.setWhitelistMode(value);
                            }
                        })
                .controller(opt -> EnumControllerBuilder.create(opt)
                        .enumClass(SpoofSettings.WhitelistMode.class)
                        .valueFormatter(RuleEditorScreen::whitelistModeName))
                .listener((opt, newValue) -> {
                    boolean custom = newValue == SpoofSettings.WhitelistMode.CUSTOM;
                    modToggles.forEach(toggle -> toggle.setAvailable(custom));
                    modeGatedButtons.forEach(button -> button.setAvailable(custom));
                })
                .build());

        // Bulk actions live right under the mode: they only mean something in CUSTOM
        // mode, so they follow the same availability policy as the toggles.
        ButtonOption enableAll = ButtonOption.createBuilder()
                .name(Component.empty())
                .text(OpsecLang.component(OpsecStrings.RULES_ENABLE_ALL))
                .available(customMode)
                .action(screen -> modToggles.forEach(toggle -> toggle.requestSet(true)))
                .build();
        ButtonOption reverse = ButtonOption.createBuilder()
                .name(Component.empty())
                .text(OpsecLang.component(OpsecStrings.RULES_REVERSE))
                .available(customMode)
                .action(screen -> modToggles.forEach(toggle -> toggle.requestSet(!toggle.pendingValue())))
                .build();
        modeGatedButtons.add(enableAll);
        modeGatedButtons.add(reverse);
        group.option(enableAll);
        group.option(reverse);

        List<ModRegistry.ModInfo> installed = new ArrayList<>(ModRegistry.getAllMods());
        installed.sort(Comparator.comparing(ModRegistry.ModInfo::getDisplayName, String.CASE_INSENSITIVE_ORDER));
        Set<String> recorded = new LinkedHashSet<>(settings.getWhitelistedMods());

        for (ModRegistry.ModInfo mod : installed) {
            String modId = mod.getModId();
            if (ModRegistry.isInDependencyClosure(modId)) {
                // Pulled in by another mod: it is always allowed and cannot be turned off.
                group.option(labelOption(Component.literal("§7" + mod.getDisplayName() + " "
                        + OpsecLang.tr(OpsecStrings.WHITELIST_SUFFIX_REQUIRED,
                                ModRegistry.getRequiringMod(modId)))));
                continue;
            }
            Option<Boolean> toggle = toggleOption(
                    Component.literal(mod.getDisplayName()),
                    Component.literal(modId),
                    () -> settings.getWhitelistedMods().contains(modId),
                    value -> {
                        if (value) {
                            settings.getWhitelistedMods().add(modId);
                        } else {
                            settings.getWhitelistedMods().remove(modId);
                        }
                    });
            toggle.setAvailable(customMode);
            modToggles.add(toggle);
            group.option(toggle);
        }

        category.group(group.build());
    }

    private static void addMiscEntries(ConfigCategory.Builder category, ServerRule rule) {
        SpoofSettings settings = rule.getSettings();
        OptionGroup.Builder group = OptionGroup.createBuilder()
                .name(OpsecLang.component(OpsecStrings.SECTION_MISC))
                .collapsed(true);

        if (OpsecConfig.CHAT_SIGNING_MANAGED_EXTERNALLY) {
            group.option(labelOption(Component.literal(
                    OpsecLang.tr(OpsecStrings.COMPAT_MANAGED_HEADER, OpsecConfig.chatSigningManagerName()))));
        } else {
            group.option(Option.<SpoofSettings.SigningMode>createBuilder()
                    .name(OpsecLang.component(OpsecStrings.OPTION_CHAT_SIGNING))
                    .description(OptionDescription.of(OpsecLang.component(signingTooltip(settings.getSigningMode()))))
                    .binding(
                            SpoofSettings.SigningMode.SIGN,
                            settings::getSigningMode,
                            settings::setSigningMode)
                    .controller(opt -> EnumControllerBuilder.create(opt)
                            .enumClass(SpoofSettings.SigningMode.class)
                            .valueFormatter(RuleEditorScreen::signingName))
                    .build());
        }

        if (OpsecConfig.TELEMETRY_MANAGED_EXTERNALLY) {
            group.option(labelOption(Component.literal(
                    OpsecLang.tr(OpsecStrings.COMPAT_MANAGED_HEADER, OpsecConfig.telemetryManagerName()))));
        } else {
            group.option(toggleOption(
                    OpsecLang.component(OpsecStrings.OPTION_DISABLE_TELEMETRY),
                    OpsecLang.component(OpsecStrings.TOOLTIP_DISABLE_TELEMETRY),
                    settings::isDisableTelemetry, settings::setDisableTelemetry));
        }

        //? if >=1.20.5 {
        group.option(toggleOption(
                OpsecLang.component(OpsecStrings.OPTION_BLOCK_COOKIES),
                OpsecLang.component(OpsecStrings.TOOLTIP_BLOCK_COOKIES),
                settings::isBlockCookies, settings::setBlockCookies));

        group.option(toggleOption(
                OpsecLang.component(OpsecStrings.OPTION_CONFIRM_TRANSFER),
                OpsecLang.component(OpsecStrings.TOOLTIP_CONFIRM_TRANSFER),
                settings::isConfirmTransfer, settings::setConfirmTransfer));

        group.option(toggleOption(
                OpsecLang.component(OpsecStrings.OPTION_RESELECT_RULE_ON_TRANSFER),
                OpsecLang.component(OpsecStrings.TOOLTIP_RESELECT_RULE_ON_TRANSFER),
                settings::isReselectRuleOnTransfer, settings::setReselectRuleOnTransfer));
        //?}

        group.option(toggleOption(
                OpsecLang.component(OpsecStrings.OPTION_SHOW_ALERTS),
                OpsecLang.component(OpsecStrings.TOOLTIP_SHOW_ALERTS),
                settings::isShowAlerts, settings::setShowAlerts));

        group.option(toggleOption(
                OpsecLang.component(OpsecStrings.OPTION_SHOW_TOASTS),
                OpsecLang.component(OpsecStrings.TOOLTIP_SHOW_TOASTS),
                settings::isShowToasts, settings::setShowToasts));

        group.option(toggleOption(
                OpsecLang.component(OpsecStrings.OPTION_LOG_DETECTIONS),
                OpsecLang.component(OpsecStrings.TOOLTIP_LOG_DETECTIONS),
                settings::isLogDetections, settings::setLogDetections));

        group.option(toggleOption(
                OpsecLang.component(OpsecStrings.OPTION_DEBUG_ALERTS),
                OpsecLang.component(OpsecStrings.TOOLTIP_DEBUG_ALERTS),
                settings::isDebugAlerts, settings::setDebugAlerts));

        group.option(toggleOption(
                OpsecLang.component(OpsecStrings.OPTION_DEBUG_COMMAND),
                OpsecLang.component(OpsecStrings.TOOLTIP_DEBUG_COMMAND),
                settings::isDebugCommand, settings::setDebugCommand));

        category.group(group.build());
    }

    private static ServerRule activeRule;
    private static Option<String> activePatternOption;

    private static void applySaveGating(String pendingPattern, ServerRule rule) {
        activeRule = rule;
        refreshSaveButton(ServerRule.isValidPattern(rule.getMatchType(), pendingPattern));
    }

    /**
     * Per-tick refresh: covers the frame right after the screen swap and any change
     * that flips validity without touching the pattern.
     */
    public static void tickSaveGating(net.minecraft.client.Minecraft client) {
        if (activeRule == null) {
            return;
        }
        //? if >=26.2 {
        /*var current = client.gui.screen();*/
        //?} else {
        var current = client.screen;
        //?}
        if (!(current instanceof YACLScreen)) {
            activeRule = null;
            activePatternOption = null;
            return;
        }
        String pending = activePatternOption != null ? activePatternOption.pendingValue() : activeRule.getPattern();
        refreshSaveButton(ServerRule.isValidPattern(activeRule.getMatchType(), pending));
    }

    private static void refreshSaveButton(boolean valid) {
        //? if >=26.2 {
        /*var current = Minecraft.getInstance().gui.screen();*/
        //?} else {
        var current = Minecraft.getInstance().screen;
        //?}
        if (current instanceof YACLScreen yaclScreen
                && yaclScreen.tabManager.getCurrentTab() instanceof YACLScreen.CategoryTab categoryTab) {
            categoryTab.saveFinishedButton.active = valid;
        }
    }

    // ---------------------------------------------------------------- helpers

    private static Option<Boolean> toggleOption(Component name, Component tooltip, java.util.function.Supplier<Boolean> getter, java.util.function.Consumer<Boolean> setter) {
        Option.Builder<Boolean> builder = Option.<Boolean>createBuilder()
                .name(name);
        builder.description(tooltip != null ? OptionDescription.of(tooltip) : OptionDescription.EMPTY);
        return builder
                .binding(false, getter, setter)
                .controller(opt -> BooleanControllerBuilder.create(opt).coloured(true).onOffFormatter())
                .build();
    }

    private static Option<Component> labelOption(Component text) {
        return Option.<Component>createBuilder()
                .name(text)
                .binding(dev.isxander.yacl3.api.Binding.immutable(text))
                .customController(LabelController::new)
                .build();
    }

    private static Component signingName(SpoofSettings.SigningMode mode) {
        return switch (mode) {
            case SIGN -> Component.literal("§aON");
            case OFF -> Component.literal("§eOFF");
        };
    }

    private static String signingTooltip(SpoofSettings.SigningMode mode) {
        return switch (mode) {
            case SIGN -> OpsecStrings.CHATSIGNING_SIGN_TOOLTIP;
            case OFF -> OpsecStrings.CHATSIGNING_OFF_TOOLTIP;
        };
    }

    private static Component whitelistModeName(SpoofSettings.WhitelistMode mode) {
        return switch (mode) {
            case OFF -> OpsecLang.component(OpsecStrings.WHITELIST_MODE_BLOCK_ALL);
            case AUTO -> OpsecLang.component(OpsecStrings.WHITELIST_MODE_AUTO);
            case CUSTOM -> OpsecLang.component(OpsecStrings.WHITELIST_MODE_CUSTOM);
        };
    }

    private static String whitelistModeTooltip(SpoofSettings.WhitelistMode mode) {
        return switch (mode) {
            case OFF -> OpsecStrings.WHITELIST_MODE_BLOCK_ALL_TOOLTIP;
            case AUTO -> OpsecStrings.WHITELIST_MODE_AUTO_TOOLTIP;
            case CUSTOM -> OpsecStrings.WHITELIST_MODE_CUSTOM_TOOLTIP;
        };
    }

    private static Component stripModeName(SpoofSettings.StripMode mode) {
        return switch (mode) {
            case MANUAL -> OpsecLang.component(OpsecStrings.PACKSTRIP_MODE_MANUAL);
            case ASK -> OpsecLang.component(OpsecStrings.PACKSTRIP_MODE_ASK);
            case ALWAYS_ON -> OpsecLang.component(OpsecStrings.PACKSTRIP_MODE_ALWAYS_ON);
        };
    }

    private static String packStripTooltip(SpoofSettings.StripMode mode) {
        return switch (mode) {
            case MANUAL -> OpsecStrings.PACKSTRIP_MODE_MANUAL_TOOLTIP;
            case ASK -> OpsecStrings.PACKSTRIP_MODE_ASK_TOOLTIP;
            case ALWAYS_ON -> OpsecStrings.PACKSTRIP_MODE_ALWAYS_ON_TOOLTIP;
        };
    }
}
