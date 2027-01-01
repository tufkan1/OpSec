package aurick.opsec.mod.config;

import aurick.opsec.mod.lang.OpsecLang;
import aurick.opsec.mod.lang.OpsecStrings;
import aurick.opsec.mod.mixin.MeteorMixinCanceller;
import aurick.opsec.mod.protection.ResourcePackGuard;
import aurick.opsec.mod.tracking.ModRegistry;
import net.fabricmc.loader.api.FabricLoader;
import net.fabricmc.loader.api.ModContainer;
//? if >=26.1 {
/*import net.minecraft.client.gui.GuiGraphicsExtractor;*/
//?} else {
import net.minecraft.client.gui.GuiGraphics;
//?}
import net.minecraft.client.Minecraft;
import net.minecraft.client.gui.components.AbstractWidget;
import net.minecraft.client.gui.components.Button;
import net.minecraft.client.gui.components.CycleButton;
import net.minecraft.client.gui.components.StringWidget;
import net.minecraft.client.gui.components.Tooltip;
import net.minecraft.client.gui.narration.NarrationElementOutput;
import net.minecraft.network.chat.Component;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.function.Function;

/**
 * Builds the rows shared by the global settings tabs and the per-rule editor.
 *
 * <p>Both surfaces edit a {@link SpoofSettings} instance: the global tabs edit the ANY
 * rule's settings, the rule editor edits one rule's copy. Sharing the builders is what
 * keeps the two surfaces offering the exact same options.</p>
 */
final class OpsecOptionRows {

    private OpsecOptionRows() {
    }

    static final Function<Boolean, Component> COLORED_BOOL_TO_TEXT = b -> 
        Boolean.TRUE.equals(b) 
            ? Component.literal("\u00A7aON") 
            : Component.literal("\u00A7cOFF");

    //? if >=1.21.11 {
    /*static <T> CycleButton.Builder<T> cycleBuilder(Function<T, Component> valueToText, List<T> values, T initialValue) {
        return CycleButton.<T>builder(valueToText, initialValue).withValues(values);
    }*/
    //?} else {
    static <T> CycleButton.Builder<T> cycleBuilder(Function<T, Component> valueToText, List<T> values, T initialValue) {
        return CycleButton.<T>builder(valueToText).withValues(values).withInitialValue(initialValue);
    }
    //?}

    static List<AbstractWidget> protection(SpoofSettings settings, Runnable onChange, Runnable onRefresh) {
        List<AbstractWidget> widgets = new ArrayList<>();

        // Client Brand Section
        widgets.add(createSectionHeader(OpsecLang.tr(OpsecStrings.SECTION_CLIENT_BRAND)));

        if (OpsecConfig.EXPLOIT_PREVENTER_LOADED) {
            widgets.add(createSectionHeader(OpsecLang.tr(OpsecStrings.EP_MANAGED_HEADER)));
            widgets.add(createEPManagedToggle(OpsecLang.component(OpsecStrings.OPTION_SPOOF_AS_VANILLA)));
        } else {
            widgets.add(cycleBuilder(COLORED_BOOL_TO_TEXT, List.of(Boolean.TRUE, Boolean.FALSE), settings.isSpoofAsVanilla())
                    .withTooltip(v -> Tooltip.create(OpsecLang.component(OpsecStrings.OPTION_SPOOF_AS_VANILLA_TOOLTIP)))
                    .create(0, 0, 230, 20, OpsecLang.component(OpsecStrings.OPTION_SPOOF_AS_VANILLA),
                        (button, value) -> {
                            // setSpoofAsVanilla snapshots / restores whitelistMode around
                            // the implicit Block-All override (see SpoofSettings).
                            settings.setSpoofAsVanilla(value);
                            onChange.run();
                            onRefresh.run();
                    }));
        }

        // Resource Pack Protection Section
        widgets.add(createSectionHeader(OpsecLang.tr(OpsecStrings.SECTION_RESOURCE_PACK)));

        if (OpsecConfig.EXPLOIT_PREVENTER_LOADED) {
            widgets.add(createSectionHeader(OpsecLang.tr(OpsecStrings.EP_MANAGED_HEADER)));
            if (OpsecConfig.MC_VERSION_HAS_MULTI_PACK) {
                widgets.add(createEPManagedToggle(OpsecLang.component(OpsecStrings.OPTION_ISOLATE_PACK_CACHE)));
            }
            if (OpsecConfig.MC_VERSION_HAS_BLOCK_LOCAL_URLS) {
                widgets.add(createEPManagedToggle(OpsecLang.component(OpsecStrings.OPTION_BLOCK_LOCAL_PACK_URLS)));
            }
        } else {
            if (OpsecConfig.MC_VERSION_HAS_MULTI_PACK) {
                widgets.add(cycleBuilder(COLORED_BOOL_TO_TEXT, List.of(Boolean.TRUE, Boolean.FALSE), settings.isIsolatePackCache())
                        .withTooltip(v -> Tooltip.create(OpsecLang.component(OpsecStrings.TOOLTIP_ISOLATE_PACK_CACHE)))
                        .create(0, 0, 230, 20, OpsecLang.component(OpsecStrings.OPTION_ISOLATE_PACK_CACHE),
                        (button, value) -> { settings.setIsolatePackCache(value); onChange.run(); }));
            }

            if (OpsecConfig.MC_VERSION_HAS_BLOCK_LOCAL_URLS) {
                widgets.add(cycleBuilder(COLORED_BOOL_TO_TEXT, List.of(Boolean.TRUE, Boolean.FALSE), settings.isBlockLocalPackUrls())
                    .withTooltip(v -> Tooltip.create(OpsecLang.component(OpsecStrings.TOOLTIP_BLOCK_LOCAL_PACK_URLS)))
                        .create(0, 0, 230, 20, OpsecLang.component(OpsecStrings.OPTION_BLOCK_LOCAL_PACK_URLS),
                        (button, value) -> { settings.setBlockLocalPackUrls(value); onChange.run(); }));
            }

            // Bypass Server Pack Requirement (tri-state: MANUAL / ASK / ALWAYS_ON)
            widgets.add(cycleBuilder(
                    (SpoofSettings.StripMode m) -> switch (m) {
                        case MANUAL    -> OpsecLang.component(OpsecStrings.PACKSTRIP_MODE_MANUAL);
                        case ASK       -> OpsecLang.component(OpsecStrings.PACKSTRIP_MODE_ASK);
                        case ALWAYS_ON -> OpsecLang.component(OpsecStrings.PACKSTRIP_MODE_ALWAYS_ON);
                    },
                    List.of(SpoofSettings.StripMode.values()),
                    settings.getPackStripMode())
                .withTooltip(v -> Tooltip.create(OpsecLang.component(switch (v) {
                    case MANUAL    -> OpsecStrings.PACKSTRIP_MODE_MANUAL_TOOLTIP;
                    case ASK       -> OpsecStrings.PACKSTRIP_MODE_ASK_TOOLTIP;
                    case ALWAYS_ON -> OpsecStrings.PACKSTRIP_MODE_ALWAYS_ON_TOOLTIP;
                })))
                .create(0, 0, 230, 20, OpsecLang.component(OpsecStrings.OPTION_PACK_STRIP_MODE),
                    (button, value) -> {
                        settings.setPackStripMode(value);
                        onChange.run();
                    }));
        }

        // Strip mod shader overrides — interactive even under EP (EP does not cover this attack).
        widgets.add(cycleBuilder(COLORED_BOOL_TO_TEXT, List.of(Boolean.TRUE, Boolean.FALSE), settings.isStripModShaders())
            .withTooltip(v -> Tooltip.create(OpsecLang.component(OpsecStrings.TOOLTIP_STRIP_MOD_SHADERS)))
                .create(0, 0, 230, 20, OpsecLang.component(OpsecStrings.OPTION_STRIP_MOD_SHADERS),
                (button, value) -> { settings.setStripModShaders(value); onChange.run(); }));

        widgets.add(Button.builder(OpsecLang.component(OpsecStrings.OPTION_CLEAR_CACHE), button -> {
                ResourcePackGuard.clearAllCaches();
            }).size(230, 20)
          .tooltip(Tooltip.create(OpsecLang.component(OpsecStrings.TOOLTIP_CLEAR_CACHE)))
          .build());

        // Key Resolution Protection Section
        widgets.add(createSectionHeader(OpsecLang.tr(OpsecStrings.SECTION_KEY_RESOLUTION)));

        if (OpsecConfig.EXPLOIT_PREVENTER_LOADED) {
            widgets.add(createSectionHeader(OpsecLang.tr(OpsecStrings.EP_MANAGED_HEADER)));
            widgets.add(createEPManagedToggle(OpsecLang.component(OpsecStrings.OPTION_KEY_RESOLUTION_SPOOFING)));
        } else {
            widgets.add(cycleBuilder(COLORED_BOOL_TO_TEXT, List.of(Boolean.TRUE, Boolean.FALSE), settings.isTranslationProtectionEnabled())
                .withTooltip(v -> Tooltip.create(OpsecLang.component(OpsecStrings.TOOLTIP_KEY_RESOLUTION_SPOOFING)))
                    .create(0, 0, 230, 20, OpsecLang.component(OpsecStrings.OPTION_KEY_RESOLUTION_SPOOFING),
                        (button, value) -> {
                            settings.setTranslationProtection(value);
                            onChange.run();
                            onRefresh.run();
                    }));

            // Only show sub-options when translation protection is enabled
            if (settings.isTranslationProtectionEnabled()) {
                widgets.add(cycleBuilder(COLORED_BOOL_TO_TEXT, List.of(Boolean.TRUE, Boolean.FALSE), settings.isFakeDefaultKeybinds())
                    .withTooltip(v -> Tooltip.create(OpsecLang.component(OpsecStrings.TOOLTIP_FAKE_DEFAULT_KEYBINDS)))
                        .create(0, 0, 230, 20, OpsecLang.component(OpsecStrings.OPTION_FAKE_DEFAULT_KEYBINDS),
                            (button, value) -> {
                                settings.setFakeDefaultKeybinds(value);
                                onChange.run();
                        }));

                //? if <26.1 {
                widgets.add(cycleBuilder(COLORED_BOOL_TO_TEXT, List.of(Boolean.TRUE, Boolean.FALSE), settings.isMeteorFix())
                    .withTooltip(v -> Tooltip.create(OpsecLang.component(OpsecStrings.TOOLTIP_METEOR_FIX)))
                        .create(0, 0, 230, 20, OpsecLang.component(OpsecStrings.OPTION_METEOR_FIX),
                            (button, value) -> {
                                settings.setMeteorFix(value);
                                onChange.run();
                                onRefresh.run();
                        }));

                // Show warning only when setting differs from what was applied at startup
                if (MeteorMixinCanceller.needsRestart(settings.isMeteorFix())) {
                    widgets.add(createSectionHeader(OpsecLang.tr(OpsecStrings.SECTION_RESTART_WARNING)));
                }
                //?}
            }
        }

        // Privacy & Security Section
        widgets.add(createSectionHeader(OpsecLang.tr(OpsecStrings.SECTION_PRIVACY)));

        // Tracks the "Managed by X" header most recently emitted so adjacent managed
        // controls sharing a manager don't repeat it; null once a real control breaks the run.
        String lastManagedHeader = null;

        // Chat signing \u2014 defer to No Chat Reports / No Prying Eyes when present.
        if (OpsecConfig.CHAT_SIGNING_MANAGED_EXTERNALLY) {
            String manager = OpsecConfig.chatSigningManagerName();
            widgets.add(createSectionHeader(OpsecLang.tr(OpsecStrings.COMPAT_MANAGED_HEADER, manager)));
            lastManagedHeader = manager;
            widgets.add(createManagedToggle(OpsecLang.component(OpsecStrings.OPTION_CHAT_SIGNING),
                    OpsecLang.component(OpsecStrings.COMPAT_MANAGED_TOOLTIP, manager)));
        } else {
            widgets.add(cycleBuilder(SigningModeDisplay::getDisplayName, List.of(SpoofSettings.SigningMode.values()), settings.getSigningMode())
                    .withTooltip(v -> Tooltip.create(SigningModeDisplay.getTooltip(v)))
                    .create(0, 0, 230, 20, OpsecLang.component(OpsecStrings.OPTION_CHAT_SIGNING),
                    (button, value) -> { settings.setSigningMode(value); onChange.run(); }));
        }

        // Telemetry blocking \u2014 defer to No Chat Reports / No Prying Eyes when present.
        if (OpsecConfig.TELEMETRY_MANAGED_EXTERNALLY) {
            String manager = OpsecConfig.telemetryManagerName();
            // Reuse the header above when the control directly preceding shares this manager.
            if (!manager.equals(lastManagedHeader)) {
                widgets.add(createSectionHeader(OpsecLang.tr(OpsecStrings.COMPAT_MANAGED_HEADER, manager)));
            }
            widgets.add(createManagedToggle(OpsecLang.component(OpsecStrings.OPTION_DISABLE_TELEMETRY),
                    OpsecLang.component(OpsecStrings.COMPAT_MANAGED_TOOLTIP, manager)));
        } else {
            widgets.add(cycleBuilder(COLORED_BOOL_TO_TEXT, List.of(Boolean.TRUE, Boolean.FALSE), settings.isDisableTelemetry())
                    .withTooltip(v -> Tooltip.create(OpsecLang.component(OpsecStrings.TOOLTIP_DISABLE_TELEMETRY)))
                    .create(0, 0, 230, 20, OpsecLang.component(OpsecStrings.OPTION_DISABLE_TELEMETRY),
                    (button, value) -> { settings.setDisableTelemetry(value); onChange.run(); }));
        }

        return widgets;
    }

    /** Client-local diagnostics: alerts, logging and debug switches (global settings). */
    static List<AbstractWidget> diagnostics(SpoofSettings settings, Runnable onChange, Runnable onRefresh) {
        List<AbstractWidget> widgets = new ArrayList<>();

        // Alerts & Logging Section
        widgets.add(createSectionHeader(OpsecLang.tr(OpsecStrings.SECTION_ALERTS)));

        widgets.add(cycleBuilder(COLORED_BOOL_TO_TEXT, List.of(Boolean.TRUE, Boolean.FALSE), settings.isShowAlerts())
                .withTooltip(v -> Tooltip.create(OpsecLang.component(OpsecStrings.TOOLTIP_SHOW_ALERTS)))
                .create(0, 0, 230, 20, OpsecLang.component(OpsecStrings.OPTION_SHOW_ALERTS),
                (button, value) -> { settings.setShowAlerts(value); onChange.run(); }));

        widgets.add(cycleBuilder(COLORED_BOOL_TO_TEXT, List.of(Boolean.TRUE, Boolean.FALSE), settings.isShowToasts())
                .withTooltip(v -> Tooltip.create(OpsecLang.component(OpsecStrings.TOOLTIP_SHOW_TOASTS)))
                .create(0, 0, 230, 20, OpsecLang.component(OpsecStrings.OPTION_SHOW_TOASTS),
                (button, value) -> { settings.setShowToasts(value); onChange.run(); }));

        widgets.add(cycleBuilder(COLORED_BOOL_TO_TEXT, List.of(Boolean.TRUE, Boolean.FALSE), settings.isLogDetections())
                .withTooltip(v -> Tooltip.create(OpsecLang.component(OpsecStrings.TOOLTIP_LOG_DETECTIONS)))
                .create(0, 0, 230, 20, OpsecLang.component(OpsecStrings.OPTION_LOG_DETECTIONS),
                (button, value) -> { settings.setLogDetections(value); onChange.run(); }));

        // Debug Section
        widgets.add(createSectionHeader(OpsecLang.tr(OpsecStrings.SECTION_DEBUG)));

        widgets.add(cycleBuilder(COLORED_BOOL_TO_TEXT, List.of(Boolean.TRUE, Boolean.FALSE), settings.isDebugAlerts())
                .withTooltip(v -> Tooltip.create(OpsecLang.component(OpsecStrings.TOOLTIP_DEBUG_ALERTS)))
                .create(0, 0, 230, 20, OpsecLang.component(OpsecStrings.OPTION_DEBUG_ALERTS),
                (button, value) -> { settings.setDebugAlerts(value); onChange.run(); }));

        widgets.add(cycleBuilder(COLORED_BOOL_TO_TEXT, List.of(Boolean.TRUE, Boolean.FALSE), settings.isDebugCommand())
                .withTooltip(v -> Tooltip.create(OpsecLang.component(OpsecStrings.TOOLTIP_DEBUG_COMMAND)))
                .create(0, 0, 230, 20, OpsecLang.component(OpsecStrings.OPTION_DEBUG_COMMAND),
                (button, value) -> { settings.setDebugCommand(value); onChange.run(); }));

        return widgets;
    }

    static List<AbstractWidget> misc(SpoofSettings settings, Runnable onChange, Runnable onRefresh) {
        List<AbstractWidget> widgets = new ArrayList<>();

        // Server Transfer Section
        widgets.add(createSectionHeader(OpsecLang.tr(OpsecStrings.SECTION_TRANSFER)));

        widgets.add(cycleBuilder(COLORED_BOOL_TO_TEXT, List.of(Boolean.TRUE, Boolean.FALSE), settings.isReselectRuleOnTransfer())
                .withTooltip(v -> Tooltip.create(OpsecLang.component(OpsecStrings.TOOLTIP_RESELECT_RULE_ON_TRANSFER)))
                .create(0, 0, 230, 20, OpsecLang.component(OpsecStrings.OPTION_RESELECT_RULE_ON_TRANSFER),
                (button, value) -> { settings.setReselectRuleOnTransfer(value); onChange.run(); }));

        return widgets;
    }

    static List<AbstractWidget> whitelist(SpoofSettings settings, Runnable onChange, Runnable onRefresh) {
        List<AbstractWidget> widgets = new ArrayList<>();

        // The closure that matters to this editor is the one implied by the settings being
        // edited — not the runtime snapshot, which is built from the effective settings and
        // can belong to a different rule (or the ANY baseline) while a rule editor is open.
        ModRegistry.DependencyClosure closure = ModRegistry.closureFor(settings);

        // Section header
        widgets.add(createSectionHeader(OpsecLang.tr(OpsecStrings.SECTION_MOD_WHITELIST)));

        if (OpsecConfig.EXPLOIT_PREVENTER_LOADED) {
            widgets.add(createSectionHeader(OpsecLang.tr(OpsecStrings.EP_MANAGED_HEADER)));
            CycleButton<SpoofSettings.WhitelistMode> modeButton = cycleBuilder(WhitelistModeDisplay::getDisplayName, List.of(SpoofSettings.WhitelistMode.values()), SpoofSettings.WhitelistMode.OFF)
                    .withTooltip(v -> Tooltip.create(OpsecLang.component(OpsecStrings.EP_MANAGED_TOOLTIP)))
                    .create(0, 0, 230, 20, OpsecLang.component(OpsecStrings.OPTION_WHITELIST_MODE), (b, v) -> {});
            modeButton.active = false;
            widgets.add(modeButton);
        } else if (settings.isSpoofAsVanilla()) {
            // Spoofing as vanilla blocks ALL custom payloads, so the whitelist mode
            // is moot. Pin the cycle to OFF (Block All) and grey it out with a
            // tooltip explaining how to unlock it.
            CycleButton<SpoofSettings.WhitelistMode> lockedModeButton = cycleBuilder(WhitelistModeDisplay::getDisplayName, List.of(SpoofSettings.WhitelistMode.values()), SpoofSettings.WhitelistMode.OFF)
                    .withTooltip(v -> Tooltip.create(OpsecLang.component(OpsecStrings.OPTION_WHITELIST_MODE_LOCKED_TOOLTIP)))
                    .create(0, 0, 230, 20, OpsecLang.component(OpsecStrings.OPTION_WHITELIST_MODE), (b, v) -> {});
            lockedModeButton.active = false;
            widgets.add(lockedModeButton);
        } else {
            // Two-state mode selector: AUTO <-> CUSTOM. Block All (WhitelistMode.OFF)
            // is an internal override only exercised while spoof-as-vanilla is on
            // (handled in the locked branch above), so it isn't offered here.
            widgets.add(cycleBuilder(
                        WhitelistModeDisplay::getDisplayName,
                        List.of(SpoofSettings.WhitelistMode.AUTO, SpoofSettings.WhitelistMode.CUSTOM),
                        settings.getWhitelistMode() == SpoofSettings.WhitelistMode.OFF
                            ? SpoofSettings.WhitelistMode.AUTO
                            : settings.getWhitelistMode())
                    .withTooltip(v -> Tooltip.create(WhitelistModeDisplay.getTooltip(v)))
                    .create(0, 0, 230, 20, OpsecLang.component(OpsecStrings.OPTION_WHITELIST_MODE),
                        (button, value) -> {
                            settings.setWhitelistMode(value);
                            onChange.run();
                            onRefresh.run();
                    }));

            if (settings.getWhitelistMode() == SpoofSettings.WhitelistMode.AUTO) {
                List<ModContainer> whitelistableMods = getWhitelistableMods();
                for (ModContainer mod : whitelistableMods) {
                    String modId = mod.getMetadata().getId();
                    String modName = mod.getMetadata().getName();
                    ModRegistry.ModInfo info = ModRegistry.getModInfo(modId);
                    boolean hasChannels = info != null && info.hasChannels();
                    if (hasChannels) {
                        widgets.add(createSectionHeader("\u00A7a" + modName + OpsecLang.tr(OpsecStrings.WHITELIST_SUFFIX_CHANNELS, info.getChannels().size())));
                    } else if (closure.contains(modId)) {
                        widgets.add(createSectionHeader("\u00A7a" + modName + OpsecLang.tr(OpsecStrings.WHITELIST_SUFFIX_REQUIRED)));
                    }
                }
            } else if (settings.getWhitelistMode() == SpoofSettings.WhitelistMode.CUSTOM) {
                // ON mode: existing manual toggle UI
                widgets.add(createSectionHeader(OpsecLang.tr(OpsecStrings.SECTION_INSTALLED_MODS)));

                List<ModContainer> whitelistableMods = getWhitelistableMods();
                widgets.add(new ToggleAllRowWidget(
                    () -> {
                        for (ModContainer m : whitelistableMods) {
                            settings.getWhitelistedMods().add(m.getMetadata().getId());
                        }
                        onChange.run();
                        onRefresh.run();
                    },
                    () -> {
                        settings.getWhitelistedMods().clear();
                        onChange.run();
                        onRefresh.run();
                    }
                ));

                for (ModContainer mod : whitelistableMods) {
                    String modId = mod.getMetadata().getId();
                    String modName = mod.getMetadata().getName();

                    boolean isExplicit = settings.getWhitelistedMods().contains(modId);
                    // Locked ON when pulled in via dep closure; user must release via the depender.
                    boolean isImplicit = !isExplicit && closure.contains(modId);
                    final String finalModId = modId;

                    Component tooltip = isImplicit
                        ? OpsecLang.component(OpsecStrings.WHITELIST_TOOLTIP_REQUIRED_BY,
                            finalModId, ModRegistry.resolveRequiringModName(closure, modId))
                        : Component.literal(finalModId);

                    CycleButton<Boolean> modButton = cycleBuilder(COLORED_BOOL_TO_TEXT, List.of(Boolean.TRUE, Boolean.FALSE), isExplicit || isImplicit)
                        .withTooltip(v -> Tooltip.create(tooltip))
                        .create(0, 0, 230, 20, Component.literal(modName),
                            (button, value) -> {
                                if (value) {
                                    settings.getWhitelistedMods().add(finalModId);
                                } else {
                                    settings.getWhitelistedMods().remove(finalModId);
                                }
                                onChange.run();
                                onRefresh.run();
                        });
                    if (isImplicit) modButton.active = false;
                    widgets.add(modButton);
                }
            }
        }

        return widgets;
    }

    /** Every installed top-level mod (platform mods + JIJ children excluded), listed as-is so any mod is whitelistable. */
    private static List<ModContainer> getWhitelistableMods() {
        return FabricLoader.getInstance().getAllMods().stream()
            .filter(mod -> !ModRegistry.PLATFORM_MODS.contains(mod.getMetadata().getId())
                    && mod.getContainingMod().isEmpty())
            .sorted(Comparator.comparing(mod -> mod.getMetadata().getName(), String.CASE_INSENSITIVE_ORDER))
            .toList();
    }

static CycleButton<Boolean> createEPManagedToggle(Component label) {
        return createManagedToggle(label, OpsecLang.component(OpsecStrings.EP_MANAGED_TOOLTIP));
    }

static CycleButton<Boolean> createManagedToggle(Component label, Component tooltip) {
        CycleButton<Boolean> button = cycleBuilder(COLORED_BOOL_TO_TEXT, List.of(Boolean.TRUE, Boolean.FALSE), false)
                .withTooltip(v -> Tooltip.create(tooltip))
                .create(0, 0, 230, 20, label, (b, v) -> {});
        button.active = false;
        return button;
    }

    private static class ToggleAllRowWidget extends AbstractWidget {
        private final Button enableAllButton;
        private final Button disableAllButton;
        private final Runnable onEnableAll;
        private final Runnable onDisableAll;

        public ToggleAllRowWidget(Runnable onEnableAll, Runnable onDisableAll) {
            super(0, 0, 230, 20, Component.empty());
            this.onEnableAll = onEnableAll;
            this.onDisableAll = onDisableAll;

            this.enableAllButton = Button.builder(OpsecLang.component(OpsecStrings.BUTTON_ENABLE_ALL), btn -> onEnableAll.run())
                    .size(100, 20)
                    .tooltip(Tooltip.create(OpsecLang.component(OpsecStrings.BUTTON_ENABLE_ALL_TOOLTIP)))
                    .build();

            this.disableAllButton = Button.builder(OpsecLang.component(OpsecStrings.BUTTON_DISABLE_ALL), btn -> onDisableAll.run())
                    .size(100, 20)
                    .tooltip(Tooltip.create(OpsecLang.component(OpsecStrings.BUTTON_DISABLE_ALL_TOOLTIP)))
                    .build();
        }

        @Override
        public void setX(int x) {
            super.setX(x);
            updateButtonPositions();
        }

        @Override
        public void setY(int y) {
            super.setY(y);
            updateButtonPositions();
        }

        private void updateButtonPositions() {
            int totalWidth = 100 + 5 + 100;
            int startX = getX() + (getWidth() - totalWidth) / 2;
            enableAllButton.setX(startX);
            enableAllButton.setY(getY());
            disableAllButton.setX(startX + 100 + 5);
            disableAllButton.setY(getY());
        }

        //? if >=26.4 {
        /*@Override
        protected void extractWidgetRenderState(GuiGraphicsExtractor graphics) {
            updateButtonPositions();
            enableAllButton.extractRenderState(graphics);
            disableAllButton.extractRenderState(graphics);
        }*/
        //?} elif >=26.1 {
        /*@Override
        protected void extractWidgetRenderState(GuiGraphicsExtractor graphics, int mouseX, int mouseY, float partialTick) {
            updateButtonPositions();
            enableAllButton.extractRenderState(graphics, mouseX, mouseY, partialTick);
            disableAllButton.extractRenderState(graphics, mouseX, mouseY, partialTick);
        }*/
        //?} else {
        @Override
        protected void renderWidget(GuiGraphics graphics, int mouseX, int mouseY, float partialTick) {
            updateButtonPositions();
            enableAllButton.render(graphics, mouseX, mouseY, partialTick);
            disableAllButton.render(graphics, mouseX, mouseY, partialTick);
        }
        //?}

        // Forward mouse clicks to child buttons
        //? if >=1.21.9 {
        /*@Override
        public boolean mouseClicked(net.minecraft.client.input.MouseButtonEvent event, boolean doubleClick) {
            if (event.button() == 0) { // Left click only
                if (enableAllButton.isMouseOver(event.x(), event.y())) {
                    enableAllButton.playDownSound(Minecraft.getInstance().getSoundManager());
                    onEnableAll.run();
                    return true;
                } else if (disableAllButton.isMouseOver(event.x(), event.y())) {
                    disableAllButton.playDownSound(Minecraft.getInstance().getSoundManager());
                    onDisableAll.run();
                    return true;
                }
            }
            return false;
        }*/
        //?} else {
        @Override
        public boolean mouseClicked(double mouseX, double mouseY, int button) {
            if (button == 0) { // Left click only
                if (enableAllButton.isMouseOver(mouseX, mouseY)) {
                    enableAllButton.playDownSound(Minecraft.getInstance().getSoundManager());
                    onEnableAll.run();
                    return true;
                } else if (disableAllButton.isMouseOver(mouseX, mouseY)) {
                    disableAllButton.playDownSound(Minecraft.getInstance().getSoundManager());
                    onDisableAll.run();
                    return true;
                }
            }
            return false;
        }
        //?}

        @Override
        protected void updateWidgetNarration(NarrationElementOutput output) {
            enableAllButton.updateNarration(output);
        }
    }

    private static class WhitelistModeDisplay {
        public static Component getDisplayName(SpoofSettings.WhitelistMode mode) {
            return switch (mode) {
                case OFF -> OpsecLang.component(OpsecStrings.WHITELIST_MODE_BLOCK_ALL);
                case AUTO -> OpsecLang.component(OpsecStrings.WHITELIST_MODE_AUTO);
                case CUSTOM -> OpsecLang.component(OpsecStrings.WHITELIST_MODE_CUSTOM);
            };
        }

        public static Component getTooltip(SpoofSettings.WhitelistMode mode) {
            return switch (mode) {
                case OFF -> OpsecLang.component(OpsecStrings.WHITELIST_MODE_BLOCK_ALL_TOOLTIP);
                case AUTO -> OpsecLang.component(OpsecStrings.WHITELIST_MODE_AUTO_TOOLTIP);
                case CUSTOM -> OpsecLang.component(OpsecStrings.WHITELIST_MODE_CUSTOM_TOOLTIP);
            };
        }
    }

    private static class SigningModeDisplay {
        public static Component getDisplayName(SpoofSettings.SigningMode mode) {
            return switch (mode) {
                case SIGN -> Component.literal("\u00A7aON");  // Green - default, chat works everywhere
                case OFF  -> Component.literal("\u00A7eOFF"); // Yellow - privacy at the cost of chat on strict servers
            };
        }

        public static Component getTooltip(SpoofSettings.SigningMode mode) {
            return switch (mode) {
                case SIGN -> OpsecLang.component(OpsecStrings.CHATSIGNING_SIGN_TOOLTIP);
                case OFF  -> OpsecLang.component(OpsecStrings.CHATSIGNING_OFF_TOOLTIP);
            };
        }
    }

    static StringWidget createSectionHeader(String text) {
        //? if >=1.21.6 {
        Component component = Component.literal(text);
        // Calculate actual text width and use that for the widget
        int textWidth = Minecraft.getInstance().font.width(component);
        return new StringWidget(textWidth, 20, component, Minecraft.getInstance().font);
        //?} else
        /*return new StringWidget(230, 20, Component.literal(text), Minecraft.getInstance().font);*/
    }
}
