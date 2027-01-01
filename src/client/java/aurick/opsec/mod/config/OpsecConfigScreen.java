package aurick.opsec.mod.config;

import aurick.opsec.mod.Opsec;
import aurick.opsec.mod.accounts.AccountManager;
import aurick.opsec.mod.accounts.Account;
import aurick.opsec.mod.accounts.SessionAccount;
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
import net.minecraft.client.gui.components.ContainerObjectSelectionList;
import net.minecraft.client.gui.components.CycleButton;
import net.minecraft.client.gui.components.EditBox;
import net.minecraft.client.gui.components.StringWidget;
import net.minecraft.client.gui.components.Tooltip;
import net.minecraft.client.gui.components.events.GuiEventListener;
//? if <1.21.6
/*import net.minecraft.client.gui.components.tabs.GridLayoutTab;*/
import net.minecraft.client.gui.components.tabs.Tab;
import net.minecraft.client.gui.components.tabs.TabManager;
import net.minecraft.client.gui.components.tabs.TabNavigationBar;
import net.minecraft.client.gui.layouts.HeaderAndFooterLayout;
import net.minecraft.client.gui.layouts.LinearLayout;
import net.minecraft.client.gui.narration.NarratableEntry;
import net.minecraft.client.gui.narration.NarrationElementOutput;
import net.minecraft.client.gui.navigation.ScreenRectangle;
import net.minecraft.client.gui.screens.Screen;
import net.minecraft.network.chat.CommonComponents;
import net.minecraft.network.chat.Component;

import org.lwjgl.PointerBuffer;
import org.lwjgl.system.MemoryStack;
import org.lwjgl.util.tinyfd.TinyFileDialogs;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.function.Function;

public class OpsecConfigScreen extends Screen implements OpsecScreens.Marker {
    
    // Track which account is currently logging in (null = none)
    private static volatile String loggingInAccountUuid = null;
    // Track if we're currently logging out
    private static volatile boolean isLoggingOut = false;
    // Animation ticks for loading indicators - volatile for thread safety
    private static volatile int animationTicks = 0;
    
    // Helper method to create CycleButton builder with values in correct order
    // API changed in 1.21.11 - builder() now requires a default value parameter and doesn't have withInitialValue()
    // IMPORTANT: withValues() must be called BEFORE withInitialValue() for the initial value to work (pre-1.21.11)
    
    private final Screen parent;
    private final OpsecConfig config;
    
    public Screen getParent() {
        return parent;
    }
    
    //? if >=26.2 {
    /*private net.minecraft.client.gui.components.tabs.MenuTabBar tabWidget;*/
    //?} else {
    private TabNavigationBar tabWidget;
    //?}
    private final TabManager tabManager = new TabManager(this::addRenderableWidget, this::removeWidget);
    private final HeaderAndFooterLayout layout = new HeaderAndFooterLayout(this);
    
    private Button doneButton;
    private Button resetButton;
    private StringWidget versionLabel;
    private boolean versionOutdated;
    private int currentTab = 0;
    private double scrollOffset = 0;
    /** Index of the Accounts tab in the global settings layout, or -1 in rule-editor mode. */
    private int accountsTabIndex = -1;
    private List<Tab> tabs;
    // Rule-editor mode: while scratchRule is non-null the tabs edit this working copy
    // and Done writes it back to editingRule (or adds it when newRule).
    private final ServerRule editingRule;
    private final ServerRule scratchRule;
    private final boolean newRule;
    private StringWidget rulePatternError;

    //? if <1.20.3 {
    /*// 1.20.1 / 1.20.2: Tab.visitChildren only accepts AbstractWidget, but
    // ScrollableWidgetList is a ContainerObjectSelectionList (Renderable + GuiEventListener
    // + NarratableEntry, not AbstractWidget). The screen registers the active tab's body
    // itself, bypassing the tab-manager pipeline. Also tracks the last-known current tab so
    // a click on a tab strip swaps the active body on the next render frame.
    private ScrollableWidgetList managedBody;
    *///?}

    public OpsecConfigScreen(Screen parent) {
        this(parent, 0, 0);
    }

    public OpsecConfigScreen(Screen parent, int initialTab) {
        this(parent, initialTab, 0);
    }

    public OpsecConfigScreen(Screen parent, int initialTab, double scrollOffset) {
        this(parent, initialTab, scrollOffset, null, null, false);
    }

    public OpsecConfigScreen(Screen parent, int initialTab, double scrollOffset,
            ServerRule editingRule, ServerRule scratchRule, boolean newRule) {
        super(OpsecLang.component(OpsecStrings.CONFIG_TITLE));
        this.parent = parent;
        this.config = OpsecConfig.getInstance();
        this.currentTab = initialTab;
        this.scrollOffset = scrollOffset;
        this.editingRule = editingRule;
        this.scratchRule = scratchRule;
        this.newRule = newRule;
    }
    
    @Override
    protected void init() {
        boolean editMode = scratchRule != null;
        // In edit mode the tabs edit the scratch rule; in normal mode they edit the
        // global baseline (the ANY rule).
        SpoofSettings settings = editMode ? scratchRule.getSettings() : config.getGlobalSettings();

        this.accountsTabIndex = -1;
        if (editMode) {
            // The ANY (Basic) rule has no editable identity, so it gets only the option tabs.
            List<Tab> ruleTabs = new ArrayList<>();
            if (!scratchRule.isAnyRule()) {
                ruleTabs.add(createRuleIdentityTab(scratchRule));
            }
            ruleTabs.add(createProtectionTab(settings));
            ruleTabs.add(createWhitelistTab(settings));
            ruleTabs.add(createMiscTab(settings));
            this.tabs = List.copyOf(ruleTabs);
        } else {
            // Global settings only: per-rule options live in the rule editor.
            this.tabs = List.of(
                createDiagnosticsTab(settings),
                createAccountsTab()
            );
            this.accountsTabIndex = 1;
        }
        
        //? if >=26.4 {
        /*net.minecraft.client.gui.components.tabs.MenuTabBar.Builder tabBarBuilder =
                net.minecraft.client.gui.components.tabs.MenuTabBar.builder(this.tabManager, this.width);
        for (Tab tab : this.tabs) {
            tabBarBuilder.addTab(((WidgetTab) tab).getTabTitle(), tab);
        }
        this.tabWidget = tabBarBuilder.build();*/
        //?} elif >=26.2 {
        /*this.tabWidget = net.minecraft.client.gui.components.tabs.MenuTabBar.builder(this.tabManager, this.width)
                .addTabs(this.tabs.toArray(new Tab[0]))
                .build();*/
        //?} else {
        this.tabWidget = TabNavigationBar.builder(this.tabManager, this.width)
                .addTabs(this.tabs.toArray(new Tab[0]))
                .build();
        //?}
        this.addRenderableWidget(this.tabWidget);
        this.tabWidget.selectTab(this.currentTab, false);
        
        // Create footer buttons
        if (editMode) {
            this.resetButton = Button.builder(CommonComponents.GUI_CANCEL, button -> exitRuleEditor())
                    .width(150)
                    .build();
            this.doneButton = Button.builder(OpsecLang.component(OpsecStrings.RULES_SAVE), button -> saveRuleEdit())
                    .width(150)
                    .build();
        } else {
            // Reset doesn't apply to the Accounts tab
            boolean isAccountsTab = this.currentTab == this.accountsTabIndex;
            this.resetButton = Button.builder(Component.translatable("controls.reset"), button -> {
                SpoofSettings defaults = new SpoofSettings();
                settings.copyFrom(defaults);
                config.save();
                UpdateChecker.resetShown();
                JarIntegrityChecker.resetShown();
                refreshScreen();
            }).width(150)
              .tooltip(Tooltip.create(OpsecLang.component(isAccountsTab
                      ? OpsecStrings.BUTTON_RESET_DISABLED_TOOLTIP
                      : OpsecStrings.BUTTON_RESET_TOOLTIP)))
              .build();

            // Disable reset button on Accounts tab
            this.resetButton.active = !isAccountsTab;

            this.doneButton = Button.builder(CommonComponents.GUI_DONE, button -> this.onClose())
                    .width(150)
                    .build();
        }
        
        //? if >=1.20.3 {
        LinearLayout footer = this.layout.addToFooter(LinearLayout.horizontal().spacing(8));
        //?} else {
        /*// 1.20.1 / 1.20.2: LinearLayout.horizontal() static factory not yet present —
        // construct directly with explicit position + orientation.
        LinearLayout footer = this.layout.addToFooter(new LinearLayout(0, 0, LinearLayout.Orientation.HORIZONTAL));
        *///?}
        footer.addChild(this.resetButton);
        footer.addChild(this.doneButton);
        
        this.layout.visitWidgets(widget -> {
            widget.setTabOrderGroup(1);
            this.addRenderableWidget(widget);
        });

        this.repositionElements();

        // Version label in bottom-left corner, vertically centered in the 36px footer
        String currentVersion = "v" + UpdateChecker.getCurrentVersion();
        this.versionOutdated = UpdateChecker.getLatestVersion() != null
                && !UpdateChecker.getLatestVersion().equals(UpdateChecker.getCurrentVersion());
        String color = versionOutdated ? "\u00A7c" : "\u00A7a";
        Component versionText = Component.literal(color + currentVersion);
        int textWidth = this.font.width(currentVersion);
        int labelHeight = 10;
        int footerY = this.height - 36;
        int labelY = footerY + (36 - labelHeight) / 2;

        this.versionLabel = new StringWidget(textWidth, labelHeight, versionText, this.font);
        this.versionLabel.setX(6);
        this.versionLabel.setY(labelY + 2);
        if (versionOutdated) {
            this.versionLabel.setTooltip(Tooltip.create(OpsecLang.component(
                    OpsecStrings.VERSION_TOOLTIP_OUTDATED, UpdateChecker.getLatestVersion())));
        } else {
            this.versionLabel.setTooltip(Tooltip.create(OpsecLang.component(OpsecStrings.VERSION_TOOLTIP_UPTODATE)));
        }
        this.addRenderableWidget(this.versionLabel);
        validateRulePattern();
    }
    
    
    
    private Tab createProtectionTab(SpoofSettings settings) {
        return new WidgetTab(OpsecLang.component(OpsecStrings.TAB_PROTECTION),
                OpsecOptionRows.protection(settings, config::save, this::refreshScreen));
    }

    private Tab createMiscTab(SpoofSettings settings) {
        return new WidgetTab(OpsecLang.component(OpsecStrings.TAB_MISC),
                OpsecOptionRows.misc(settings, config::save, this::refreshScreen));
    }

    private Tab createDiagnosticsTab(SpoofSettings settings) {
        return new WidgetTab(OpsecLang.component(OpsecStrings.TAB_DIAGNOSTICS),
                OpsecOptionRows.diagnostics(settings, config::save, this::refreshScreen));
    }

    private Tab createWhitelistTab(SpoofSettings settings) {
        return new WidgetTab(OpsecLang.component(OpsecStrings.TAB_WHITELIST),
                OpsecOptionRows.whitelist(settings, config::save, this::refreshScreen));
    }

    private Tab createRuleIdentityTab(ServerRule scratch) {
        List<AbstractWidget> widgets = new ArrayList<>();
        if (scratch.isAnyRule()) {
            widgets.add(createSectionHeader(OpsecLang.tr(OpsecStrings.RULES_ANY_DESCRIPTION)));
            return new WidgetTab(OpsecLang.component(OpsecStrings.RULES_EDIT_TITLE), widgets);
        }

        widgets.add(createSectionHeader(OpsecLang.tr(OpsecStrings.RULE_NAME)));
        EditBox nameBox = new EditBox(this.font, 0, 0, 230, 20, OpsecLang.component(OpsecStrings.RULE_NAME));
        nameBox.setMaxLength(64);
        nameBox.setValue(scratch.getName());
        nameBox.setResponder(scratch::setName);
        widgets.add(nameBox);

        widgets.add(OpsecOptionRows.cycleBuilder(
                    (ServerRule.MatchType t) -> Component.literal(t.name()),
                    List.of(ServerRule.MatchType.EXACT, ServerRule.MatchType.REGEX),
                    scratch.getMatchType())
                .withTooltip(v -> Tooltip.create(OpsecLang.component(OpsecStrings.RULE_MATCH_TYPE_TOOLTIP)))
                .create(0, 0, 230, 20, OpsecLang.component(OpsecStrings.RULE_MATCH_TYPE),
                    (button, value) -> {
                        scratch.setMatchType(value);
                        validateRulePattern();
                    }));

        widgets.add(createSectionHeader(OpsecLang.tr(OpsecStrings.RULE_PATTERN)));
        EditBox patternBox = new EditBox(this.font, 0, 0, 230, 20, OpsecLang.component(OpsecStrings.RULE_PATTERN));
        patternBox.setMaxLength(512);
        patternBox.setValue(scratch.getPattern());
        patternBox.setResponder(value -> {
            scratch.setPattern(value);
            validateRulePattern();
        });
        patternBox.setTooltip(Tooltip.create(OpsecLang.component(OpsecStrings.RULE_PATTERN_TOOLTIP)));
        widgets.add(patternBox);

        this.rulePatternError = new StringWidget(230, 20, Component.literal(""), this.font);
        widgets.add(this.rulePatternError);

        widgets.add(OpsecOptionRows.cycleBuilder(OpsecOptionRows.COLORED_BOOL_TO_TEXT,
                    List.of(Boolean.TRUE, Boolean.FALSE), scratch.isEnabled())
                .create(0, 0, 230, 20, OpsecLang.component(OpsecStrings.RULE_ENABLED),
                    (button, value) -> scratch.setEnabled(value)));

        if (!newRule && editingRule != null) {
            widgets.add(Button.builder(OpsecLang.component(OpsecStrings.RULES_MOVE_UP), button -> {
                config.moveServerRule(config.getServerRules().indexOf(editingRule), -1);
                exitRuleEditor();
            }).size(230, 20).build());
            widgets.add(Button.builder(OpsecLang.component(OpsecStrings.RULES_MOVE_DOWN), button -> {
                config.moveServerRule(config.getServerRules().indexOf(editingRule), 1);
                exitRuleEditor();
            }).size(230, 20).build());
            widgets.add(Button.builder(OpsecLang.component(OpsecStrings.RULES_DELETE), button -> {
                config.removeServerRule(editingRule);
                exitRuleEditor();
            }).size(230, 20).build());
        }

        return new WidgetTab(OpsecLang.component(OpsecStrings.RULES_EDIT_TITLE), widgets);
    }

    private Tab createAccountsTab() {
        List<AbstractWidget> widgets = new ArrayList<>();
        AccountManager accountManager = AccountManager.getInstance();
        
        // Section header
        widgets.add(createSectionHeader(OpsecLang.tr(OpsecStrings.SECTION_ACCOUNTS)));
        
        // Current account info
        String currentUser = Minecraft.getInstance().getUser().getName();
        widgets.add(createSectionHeader(OpsecLang.tr(OpsecStrings.ACCOUNT_CURRENT, currentUser)));
        
        // List saved accounts
        if (!accountManager.getAccounts().isEmpty()) {
            widgets.add(createSectionHeader(OpsecLang.tr(OpsecStrings.SECTION_SAVED_ACCOUNTS)));
            
            for (Account account : accountManager.getAccounts()) {
                String displayName = account.getUsername() + (account.isCracked() ? " \u00A77(offline)" : "");
                // Check if this account is actually the current logged-in user (not just stored as active)
                boolean isLoggedIn = currentUser.equals(account.getUsername());
                boolean isValid = account.isValid();
                
                // Create account row with both buttons side by side
                // Check if this account is currently logging in
                boolean isLoggingIn = account.getUuid() != null && account.getUuid().equals(loggingInAccountUuid);
                
                // Green only if actually logged in, red if invalid, yellow if logging in/out, white otherwise
                String buttonText;
                if (isLoggingIn) {
                    // Animated "Logging in" text
                    String dots = ".".repeat((animationTicks / 5) % 4);
                    buttonText = "\u00A7e" + displayName + " \u00A77(logging in" + dots + ")";
                } else if (isLoggedIn && isLoggingOut) {
                    // Animated "Logging out" text
                    String dots = ".".repeat((animationTicks / 5) % 4);
                    buttonText = "\u00A7e" + displayName + " \u00A77(logging out" + dots + ")";
                } else if (!isValid) {
                    buttonText = "\u00A7c" + displayName + " \u00A78(invalid)";
                } else if (isLoggedIn) {
                    buttonText = "\u00A7a" + displayName;
                } else {
                    buttonText = displayName;
                }
                
                String refreshInfo = (account instanceof SessionAccount sa && sa.hasRefreshToken()) ? "\n\u00A72Auto-refresh enabled" : "";
                String tooltip;
                if (!isValid) {
                    String errorMsg = account.getLastError();
                    if (errorMsg != null && !errorMsg.isEmpty()) {
                        tooltip = "\u00A7c" + errorMsg + "\n\u00A77Click to try login anyway" + refreshInfo;
                    } else {
                        tooltip = "\u00A7cToken expired or invalid\n\u00A77Click to try login anyway" + refreshInfo;
                    }
                } else if (isLoggedIn) {
                    tooltip = "Currently logged in\nClick to logout to original account" + refreshInfo;
                } else {
                    String errorMsg = account.getLastError();
                    if (errorMsg != null && !errorMsg.isEmpty()) {
                        tooltip = "\u00A7cLast error: " + errorMsg + "\n\u00A77Click to login as " + displayName + refreshInfo;
                    } else {
                        tooltip = "Click to login as " + displayName + refreshInfo;
                    }
                }
                
                widgets.add(new AccountRowWidget(
                        buttonText,
                        tooltip,
                        isLoggedIn,
                        // Login/logout action
                        () -> {
                            if (isLoggingIn || isLoggingOut) {
                                return; // Already logging in/out
                            }
                            if (isLoggedIn) {
                                // Logout to original account in background thread
                                isLoggingOut = true;
                                Opsec.LOGGER.info("[OpSec] Logging out of account: {}", account.getUsername());
                                
                                CompletableFuture.runAsync(() -> {
                                    accountManager.logout();
                                }).whenComplete((result, error) -> {
                                    // Update UI on main thread
                                    Minecraft.getInstance().execute(() -> {
                                        isLoggingOut = false;
                                        refreshScreen();
                                    });
                                });
                            } else {
                                // Login to this account in background thread
                                loggingInAccountUuid = account.getUuid();
                                Opsec.LOGGER.info("[OpSec] Logging into account: {}", account.getUsername());
                                
                                CompletableFuture.runAsync(() -> {
                                    boolean success = account.login();
                                    if (success) {
                                        accountManager.setActiveAccountUuid(account.getUuid());
                                    }
                                }).whenComplete((result, error) -> {
                                    // Update UI on main thread
                                    Minecraft.getInstance().execute(() -> {
                                        loggingInAccountUuid = null;
                                        refreshScreen();
                                    });
                                });
                            }
                        },
                        // Remove action
                        () -> {
                            if (isLoggingIn || isLoggingOut) {
                                return; // Don't remove while logging in/out
                            }
                            // If removing the currently active account, logout first (async)
                            if (isLoggedIn) {
                                isLoggingOut = true;
                                CompletableFuture.runAsync(() -> {
                                    accountManager.logout();
                                }).whenComplete((result, error) -> {
                                    Minecraft.getInstance().execute(() -> {
                                        isLoggingOut = false;
                                        accountManager.remove(account);
                                        refreshScreen();
                                    });
                                });
                            } else {
                                accountManager.remove(account);
                                refreshScreen();
                            }
                        }
                ));
            }
            
            // Refresh button to revalidate all accounts
            Button refreshButton = Button.builder(OpsecLang.component(
                    accountManager.isRefreshing() ? OpsecStrings.BUTTON_REFRESHING : OpsecStrings.BUTTON_REFRESH_ALL
            ), button -> {
                if (accountManager.isRefreshing()) {
                    return; // Already refreshing
                }
                button.setMessage(OpsecLang.component(OpsecStrings.BUTTON_REFRESHING));
                button.active = false;
                accountManager.refreshAllAccounts((valid, invalid) -> {
                    refreshScreen();
                });
            }).size(230, 20)              .tooltip(Tooltip.create(OpsecLang.component(OpsecStrings.BUTTON_REFRESH_TOOLTIP)))

              .build();
            
            // Disable button if already refreshing
            if (accountManager.isRefreshing()) {
                refreshButton.active = false;
            }
            
            widgets.add(refreshButton);
        }
        
        // Add account section
        widgets.add(createSectionHeader(OpsecLang.tr(OpsecStrings.SECTION_ADD_ACCOUNT)));
        
        // Add button to open add account dialog
        widgets.add(Button.builder(OpsecLang.component(OpsecStrings.ACCOUNT_ADD_SESSION), button -> {
            //? if >=26.2 {
            /*this.minecraft.setScreenAndShow(new AddAccountScreen(this));*/
            //?} else {
            this.minecraft.setScreen(new AddAccountScreen(this));
            //?}
        }).size(230, 20)
          .tooltip(Tooltip.create(OpsecLang.component(OpsecStrings.ACCOUNT_ADD_SESSION_TOOLTIP)))
          .build());

        widgets.add(Button.builder(OpsecLang.component(OpsecStrings.ACCOUNT_ADD_OFFLINE), button -> {
            //? if >=26.2 {
            /*this.minecraft.setScreenAndShow(new AddCrackedAccountScreen(this));*/
            //?} else {
            this.minecraft.setScreen(new AddCrackedAccountScreen(this));
            //?}
        }).size(230, 20)
          .tooltip(Tooltip.create(OpsecLang.component(OpsecStrings.ACCOUNT_ADD_OFFLINE_TOOLTIP)))
          .build());
        
        // Import/Export buttons
        widgets.add(new ImportExportRowWidget(
                // Import action
                () -> {
                    openImportDialog();
                },
                // Export action
                () -> {
                    openExportDialog();
                }
        ));
        
        return new WidgetTab(OpsecLang.component(OpsecStrings.TAB_ACCOUNTS), widgets);
    }
    
    private void openImportDialog() {
        new Thread(() -> {
            try (MemoryStack stack = MemoryStack.stackPush()) {
                PointerBuffer filters = stack.mallocPointer(1);
                filters.put(stack.UTF8("*.json"));
                filters.flip();
                
                String result = TinyFileDialogs.tinyfd_openFileDialog(
                    "Import Accounts",
                    "",
                    filters,
                    "JSON Files (*.json)",
                    false
                );
                
                if (result == null) return;
                
                File file = new File(result);
                String content = Files.readString(file.toPath(), StandardCharsets.UTF_8);
                int imported = AccountManager.getInstance().importFromJson(content);
                
                // Refresh UI on main thread
                Minecraft.getInstance().execute(() -> {
                    if (imported > 0) {
                        Opsec.LOGGER.info("[OpSec] Imported {} accounts from {}", imported, file.getName());
                    }
                    refreshScreen();
                });
            } catch (Exception e) {
                Opsec.LOGGER.error("[OpSec] Failed to import accounts: {}", e.getMessage());
            }
        }, "OpSec-Import-Thread").start();
    }
    
    private void openExportDialog() {
        new Thread(() -> {
            try (MemoryStack stack = MemoryStack.stackPush()) {
                PointerBuffer filters = stack.mallocPointer(1);
                filters.put(stack.UTF8("*.json"));
                filters.flip();
                
                String result = TinyFileDialogs.tinyfd_saveFileDialog(
                    "Export Accounts",
                    "opsec-accounts-export.json",
                    filters,
                    "JSON Files (*.json)"
                );
                
                if (result == null) return;
                
                File file = new File(result);
                if (!file.getName().toLowerCase().endsWith(".json")) {
                    file = new File(file.getParentFile(), file.getName() + ".json");
                }
                
                String json = AccountManager.getInstance().exportToJson();
                Files.write(file.toPath(), json.getBytes(StandardCharsets.UTF_8),
                    StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING);
                    
                Opsec.LOGGER.info("[OpSec] Exported accounts to {}", file.getPath());
            } catch (Exception e) {
                Opsec.LOGGER.error("[OpSec] Failed to export accounts: {}", e.getMessage());
            }
        }, "OpSec-Export-Thread").start();
    }
    
    // Custom widget for account row (account button + remove button side by side)
    private static class AccountRowWidget extends AbstractWidget {
        private final Button accountButton;
        private final Button removeButton;
        private final Runnable onAccountClick;
        private final Runnable onRemoveClick;
        //? if >=1.21.9 {
        /*private boolean wasMouseDown = false;*/
        //?}
        
        public AccountRowWidget(String accountName, String tooltip, boolean isActive, Runnable onAccountClick, Runnable onRemoveClick) {
            super(0, 0, 230, 20, Component.empty());
            this.onAccountClick = onAccountClick;
            this.onRemoveClick = onRemoveClick;
            
            this.accountButton = Button.builder(Component.literal(accountName), btn -> onAccountClick.run())
                    .size(150, 20)
                    .tooltip(Tooltip.create(Component.literal(tooltip)))
                    .build();
            
            this.removeButton = Button.builder(OpsecLang.component(OpsecStrings.BUTTON_REMOVE), btn -> onRemoveClick.run())
                    .size(55, 20)
                    .tooltip(Tooltip.create(OpsecLang.component(OpsecStrings.BUTTON_REMOVE_TOOLTIP)))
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
            // Center the pair of buttons
            int totalWidth = 150 + 5 + 55; // account button + gap + remove button
            int startX = getX() + (getWidth() - totalWidth) / 2;
            accountButton.setX(startX);
            accountButton.setY(getY());
            removeButton.setX(startX + 150 + 5);
            removeButton.setY(getY());
        }
        
        //? if >=26.4 {
        /*@Override
        protected void extractWidgetRenderState(GuiGraphicsExtractor graphics) {
            updateButtonPositions();
            accountButton.extractRenderState(graphics);
            removeButton.extractRenderState(graphics);
        }*/
        //?} elif >=26.1 {
        /*@Override
        protected void extractWidgetRenderState(GuiGraphicsExtractor graphics, int mouseX, int mouseY, float partialTick) {
            updateButtonPositions();
            accountButton.extractRenderState(graphics, mouseX, mouseY, partialTick);
            removeButton.extractRenderState(graphics, mouseX, mouseY, partialTick);
        }*/
        //?} else {
        @Override
        protected void renderWidget(GuiGraphics graphics, int mouseX, int mouseY, float partialTick) {
            updateButtonPositions();
            accountButton.render(graphics, mouseX, mouseY, partialTick);
            removeButton.render(graphics, mouseX, mouseY, partialTick);
        }
        //?}
        
        // Forward mouse clicks to child buttons
        //? if >=1.21.9 {
        /*@Override
        public boolean mouseClicked(net.minecraft.client.input.MouseButtonEvent event, boolean doubleClick) {
            if (event.button() == 0) { // Left click only
                if (accountButton.isMouseOver(event.x(), event.y())) {
                    onAccountClick.run();
                    return true;
                } else if (removeButton.isMouseOver(event.x(), event.y())) {
                    onRemoveClick.run();
                    return true;
                }
            }
            return false;
        }*/
        //?} else {
        @Override
        public boolean mouseClicked(double mouseX, double mouseY, int button) {
            if (button == 0) { // Left click only
                if (accountButton.isMouseOver(mouseX, mouseY)) {
                    onAccountClick.run();
                    return true;
                } else if (removeButton.isMouseOver(mouseX, mouseY)) {
                    onRemoveClick.run();
                    return true;
                }
            }
            return false;
        }
        //?}
        
        @Override
        protected void updateWidgetNarration(NarrationElementOutput output) {
            accountButton.updateNarration(output);
        }
    }
    
    // Custom widget for import/export row
    private static class ImportExportRowWidget extends AbstractWidget {
        private final Button importButton;
        private final Button exportButton;
        private final Runnable onImportAction;
        private final Runnable onExportAction;
        
        public ImportExportRowWidget(Runnable onImport, Runnable onExport) {
            super(0, 0, 230, 20, Component.empty());
            this.onImportAction = onImport;
            this.onExportAction = onExport;
            
            this.importButton = Button.builder(OpsecLang.component(OpsecStrings.BUTTON_IMPORT), btn -> onImport.run())
                    .size(100, 20)
                    .tooltip(Tooltip.create(OpsecLang.component(OpsecStrings.BUTTON_IMPORT_TOOLTIP)))
                    .build();
            
            this.exportButton = Button.builder(OpsecLang.component(OpsecStrings.BUTTON_EXPORT), btn -> onExport.run())
                    .size(100, 20)
                    .tooltip(Tooltip.create(OpsecLang.component(OpsecStrings.BUTTON_EXPORT_TOOLTIP)))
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
            importButton.setX(startX);
            importButton.setY(getY());
            exportButton.setX(startX + 100 + 5);
            exportButton.setY(getY());
        }
        
        //? if >=26.4 {
        /*@Override
        protected void extractWidgetRenderState(GuiGraphicsExtractor graphics) {
            updateButtonPositions();
            importButton.extractRenderState(graphics);
            exportButton.extractRenderState(graphics);
        }*/
        //?} elif >=26.1 {
        /*@Override
        protected void extractWidgetRenderState(GuiGraphicsExtractor graphics, int mouseX, int mouseY, float partialTick) {
            updateButtonPositions();
            importButton.extractRenderState(graphics, mouseX, mouseY, partialTick);
            exportButton.extractRenderState(graphics, mouseX, mouseY, partialTick);
        }*/
        //?} else {
        @Override
        protected void renderWidget(GuiGraphics graphics, int mouseX, int mouseY, float partialTick) {
            updateButtonPositions();
            importButton.render(graphics, mouseX, mouseY, partialTick);
            exportButton.render(graphics, mouseX, mouseY, partialTick);
        }
        //?}
        
        // Forward mouse clicks to child buttons
        //? if >=1.21.9 {
        /*@Override
        public boolean mouseClicked(net.minecraft.client.input.MouseButtonEvent event, boolean doubleClick) {
            if (event.button() == 0) { // Left click only
                if (importButton.isMouseOver(event.x(), event.y())) {
                    onImportAction.run();
                    return true;
                } else if (exportButton.isMouseOver(event.x(), event.y())) {
                    onExportAction.run();
                    return true;
                }
            }
            return false;
        }*/
        //?} else {
        @Override
        public boolean mouseClicked(double mouseX, double mouseY, int button) {
            if (button == 0) { // Left click only
                if (importButton.isMouseOver(mouseX, mouseY)) {
                    onImportAction.run();
                    return true;
                } else if (exportButton.isMouseOver(mouseX, mouseY)) {
                    onExportAction.run();
                    return true;
                }
            }
            return false;
        }
        //?}
        
        @Override
        protected void updateWidgetNarration(NarrationElementOutput output) {
            importButton.updateNarration(output);
        }
    }
    
    // Custom widget for toggle all on/off row in whitelist

    

    
    /** A greyed-out, inactive toggle standing in for a feature another mod manages. */
    
    private StringWidget createSectionHeader(String text) {
        //? if >=1.21.6 {
        Component component = Component.literal(text);
        // Calculate actual text width and use that for the widget
        int textWidth = Minecraft.getInstance().font.width(component);
        return new StringWidget(textWidth, 20, component, Minecraft.getInstance().font);
        //?} else
        /*return new StringWidget(230, 20, Component.literal(text), Minecraft.getInstance().font);*/
    }
    
    private int getCurrentTabIndex() {
        if (this.tabs != null && this.tabManager.getCurrentTab() != null) {
            for (int i = 0; i < this.tabs.size(); i++) {
                if (this.tabs.get(i) == this.tabManager.getCurrentTab()) {
                    return i;
                }
            }
        }
        return this.currentTab;
    }
    
    private double getCurrentScrollOffset() {
        Tab currentTab = this.tabManager.getCurrentTab();
        if (currentTab instanceof WidgetTab widgetTab) {
            return widgetTab.getScrollAmount();
        }
        return 0;
    }

    private void refreshScreen() {
        int tabIndex = getCurrentTabIndex();
        double scroll = getCurrentScrollOffset();
        OpsecConfigScreen next = new OpsecConfigScreen(this.parent, tabIndex, scroll,
                this.editingRule, this.scratchRule, this.newRule);
        //? if >=26.2 {
        /*this.minecraft.setScreenAndShow(next);*/
        //?} else {
        this.minecraft.setScreen(next);
        //?}
    }

    //? if <1.20.2 {
    /*@Override
    public void render(GuiGraphics graphics, int mouseX, int mouseY, float partialTick) {
        // 1.20.1: Screen.render does NOT auto-invoke renderBackground and does NOT
        // route Tab body widgets through the renderables list — handle both here.
        // (renderBackground is 1-arg on 1.20.1; gained mouseX/mouseY/partialTick in 1.20.2.)
        syncManagedBody();
        this.renderBackground(graphics);
        super.render(graphics, mouseX, mouseY, partialTick);
    }
    *///?} elif <1.20.3 {
    /*@Override
    public void render(GuiGraphics graphics, int mouseX, int mouseY, float partialTick) {
        // 1.20.2: same need as 1.20.1 (Tab body widgets aren't auto-routed since
        // ScrollableWidgetList isn't an AbstractWidget yet), but renderBackground
        // now takes the full (graphics, mouseX, mouseY, partialTick) signature.
        syncManagedBody();
        this.renderBackground(graphics, mouseX, mouseY, partialTick);
        super.render(graphics, mouseX, mouseY, partialTick);
    }
    *///?}

    //? if <1.20.3 {
    /*private void syncManagedBody() {
        ScrollableWidgetList desired = null;
        Tab current = this.tabManager.getCurrentTab();
        if (current instanceof WidgetTab wt) desired = wt.scrollableList;
        if (this.managedBody == desired) return;
        if (this.managedBody != null) this.removeWidget(this.managedBody);
        this.managedBody = desired;
        if (this.managedBody != null) {
            sizeManagedBody();
            this.managedBody.setScrollAmount(this.scrollOffset);
            this.addRenderableWidget(this.managedBody);
        }
    }

    private void sizeManagedBody() {
        if (this.managedBody == null || this.tabWidget == null) return;
        int tabBottom = this.tabWidget.getRectangle().bottom();
        int bodyHeight = this.height - 36 - tabBottom;
        this.managedBody.updateSize(this.width, bodyHeight, tabBottom, tabBottom + bodyHeight);
    }
    *///?}

    @Override
    protected void repositionElements() {
        if (this.tabWidget != null) {
            //? if >=26.2 {
            /*this.tabWidget.arrangeElements(this.width);*/
            //?} else if >=26.1 {
            /*this.tabWidget.updateWidth(this.width);
            this.tabWidget.arrangeElements();*/
            //?} else {
            this.tabWidget.setWidth(this.width);
            this.tabWidget.arrangeElements();
            //?}
            int tabBottom = this.tabWidget.getRectangle().bottom();
            ScreenRectangle screenRect = new ScreenRectangle(0, tabBottom, this.width, this.height - 36 - tabBottom);
            this.tabManager.setTabArea(screenRect);
            this.layout.setHeaderHeight(tabBottom);
            this.layout.arrangeElements();
            //? if <1.20.3 {
            /*sizeManagedBody();
            *///?}
        }
        // Reposition version label to match current screen height
        if (this.versionLabel != null) {
            int labelHeight = 10;
            int footerY = this.height - 36;
            int labelY = footerY + (36 - labelHeight) / 2;
            this.versionLabel.setX(6);
            this.versionLabel.setY(labelY + 2);
        }
    }

    @Override
    public void tick() {
        super.tick();
        // Update reset button state based on current tab
        if (this.resetButton != null) {
            int currentTabIndex = getCurrentTabIndex();
            boolean isAccountsTab = this.accountsTabIndex >= 0 && currentTabIndex == this.accountsTabIndex;
            this.resetButton.active = !isAccountsTab;
        }
        
        // Animate login/logout loading text
        if (loggingInAccountUuid != null || isLoggingOut) {
            animationTicks++;
            // Refresh every 5 ticks to update the animated dots
            if (animationTicks % 5 == 0) {
                refreshScreen();
            }
        } else {
            animationTicks = 0;
        }
    }

    //? if >=1.21.9 {
    /*@Override
    public boolean mouseClicked(net.minecraft.client.input.MouseButtonEvent event, boolean doubleClick) {
        if (event.button() == 0 && isOverVersionLabel(event.x(), event.y())) {
            openReleaseUrl();
            return true;
        }
        return super.mouseClicked(event, doubleClick);
    }*/
    //?} else {
    @Override
    public boolean mouseClicked(double mouseX, double mouseY, int button) {
        if (button == 0 && isOverVersionLabel(mouseX, mouseY)) {
            openReleaseUrl();
            return true;
        }
        return super.mouseClicked(mouseX, mouseY, button);
    }
    //?}

    private boolean isOverVersionLabel(double mouseX, double mouseY) {
        if (!versionOutdated || versionLabel == null) return false;
        return mouseX >= versionLabel.getX() && mouseX < versionLabel.getX() + versionLabel.getWidth()
                && mouseY >= versionLabel.getY() && mouseY < versionLabel.getY() + versionLabel.getHeight();
    }

    private void openReleaseUrl() {
        try {
            //? if >=26.3 {
            /*com.mojang.blaze3d.Blaze3D.openUri(java.net.URI.create(UpdateChecker.getReleaseUrl()));*/
            //?} elif >=1.21.11 {
            /*net.minecraft.util.Util.getPlatform().openUri(UpdateChecker.getReleaseUrl());*/
            //?} else {
            net.minecraft.Util.getPlatform().openUri(UpdateChecker.getReleaseUrl());
            //?}
        } catch (Exception e) {
            Opsec.LOGGER.warn("[OpSec] Failed to open release URL: {}", e.getMessage());
        }
    }

    @Override
    public void onClose() {
        if (scratchRule != null) {
            // Leaving the rule editor without pressing Save discards the scratch copy.
            exitRuleEditor();
            return;
        }
        config.save();
        //? if >=26.2 {
        /*this.minecraft.setScreenAndShow(parent);*/
        //?} else {
        this.minecraft.setScreen(parent);
        //?}
    }

    private void exitRuleEditor() {
        //? if >=26.2 {
        /*this.minecraft.setScreenAndShow(parent);*/
        //?} else {
        this.minecraft.setScreen(parent);
        //?}
    }

    private void openRuleEditor(ServerRule editingRule, ServerRule scratchRule, boolean isNew) {
        OpsecConfigScreen next = new OpsecConfigScreen(this.parent, 0, 0, editingRule, scratchRule, isNew);
        //? if >=26.2 {
        /*this.minecraft.setScreenAndShow(next);*/
        //?} else {
        this.minecraft.setScreen(next);
        //?}
    }

    private void saveRuleEdit() {
        if (scratchRule == null) {
            return;
        }
        if (!scratchRule.isAnyRule()
                && !ServerRule.isValidPattern(scratchRule.getMatchType(), scratchRule.getPattern())) {
            validateRulePattern();
            return;
        }
        if (editingRule == null) {
            config.addServerRule(scratchRule);
        } else {
            editingRule.setName(scratchRule.getName());
            editingRule.setMatchType(scratchRule.getMatchType());
            editingRule.setPattern(scratchRule.getPattern());
            editingRule.setEnabled(scratchRule.isEnabled());
            editingRule.copySettingsFrom(scratchRule.getSettings());
            config.save();
        }
        exitRuleEditor();
    }

    private void validateRulePattern() {
        if (scratchRule == null || scratchRule.isAnyRule()) {
            return;
        }
        boolean valid = ServerRule.isValidPattern(scratchRule.getMatchType(), scratchRule.getPattern());
        if (this.doneButton != null) {
            this.doneButton.active = valid;
        }
        if (this.rulePatternError != null) {
            if (valid) {
                this.rulePatternError.setMessage(Component.empty());
            } else {
                this.rulePatternError.setMessage(OpsecLang.component(
                        scratchRule.getPattern().isBlank()
                                ? OpsecStrings.RULE_ERROR_NO_PATTERN
                                : OpsecStrings.RULE_ERROR_BAD_HOST));
            }
        }
    }
    
    //? if >=1.21.6 {
    // === Scrollable Tab implementation ===
    private class WidgetTab implements Tab {
        private final Component title;
        private final ScrollableWidgetList scrollableList;

        public WidgetTab(Component title, List<AbstractWidget> widgets) {
            this.title = title;
            // Create the scrollable list immediately with the widgets
            // Initial dimensions will be set by doLayout
            this.scrollableList = new ScrollableWidgetList(Minecraft.getInstance(), 300, 200, 0, widgets);
        }

        //? if <26.4 {
        @Override
        //?}
        public Component getTabTitle() {
            return title;
        }

        @Override
        public void visitChildren(java.util.function.Consumer<AbstractWidget> consumer) {
            consumer.accept(scrollableList);
        }

        @Override
        public void doLayout(ScreenRectangle rectangle) {
            // Update the scrollable list's size and position
            scrollableList.setSize(rectangle.width(), rectangle.height());
            scrollableList.setPosition(rectangle.left(), rectangle.top());
            // Apply saved scroll offset instead of resetting
            scrollableList.setScrollAmount(scrollOffset);
        }
        
        @Override
        public Component getTabExtraNarration() {
            return Component.empty();
        }
        
        public double getScrollAmount() {
            return scrollableList.currentScrollAmount();
        }

        //? if >=26.2 {
        /*@Override
        public net.minecraft.client.gui.layouts.Layout getLayout() {
            net.minecraft.client.gui.layouts.FrameLayout frameLayout = new net.minecraft.client.gui.layouts.FrameLayout();
            frameLayout.addChild(scrollableList);
            return frameLayout;
        }*/
        //?}
    }
    //?} else if >=1.20.3 {
    /*// === Scrollable Tab implementation extending GridLayoutTab for compatibility ===
    // GridLayoutTab provides default getTabExtraNarration() implementation
    private class WidgetTab extends GridLayoutTab {
        private final ScrollableWidgetList scrollableList;

        public WidgetTab(Component title, List<AbstractWidget> widgets) {
            super(title);
            this.scrollableList = new ScrollableWidgetList(Minecraft.getInstance(), 300, 200, 0, widgets);
        }

        @Override
        public void visitChildren(java.util.function.Consumer<AbstractWidget> consumer) {
            consumer.accept(scrollableList);
        }

        @Override
        public void doLayout(ScreenRectangle rectangle) {
            scrollableList.setSize(rectangle.width(), rectangle.height());
            scrollableList.setPosition(rectangle.left(), rectangle.top());
            scrollableList.setScrollAmount(scrollOffset);
        }

        public double getScrollAmount() {
            return scrollableList.currentScrollAmount();
        }
    }*/
    //?} else {
    /*// === 1.20.1 / 1.20.2: AbstractSelectionList lacks setSize/setPosition and is not an
    // AbstractWidget. The visitChildren signature accepts a raw widget consumer that
    // we can no-op (no widget is added — content is drawn manually via doLayout).
    private class WidgetTab extends GridLayoutTab {
        private final ScrollableWidgetList scrollableList;

        public WidgetTab(Component title, List<AbstractWidget> widgets) {
            super(title);
            this.scrollableList = new ScrollableWidgetList(Minecraft.getInstance(), 300, 200, 0, widgets);
        }

        @Override
        public void visitChildren(java.util.function.Consumer<AbstractWidget> consumer) {
            // 1.20.1: ScrollableWidgetList is not an AbstractWidget — skip child visit.
            // Tab content still renders via the scrollableList field directly.
        }

        @Override
        public void doLayout(ScreenRectangle rectangle) {
            // 1.20.1: setSize/setPosition were inlined as field assignments; use the
            // protected fields on AbstractSelectionList directly via reflection-free
            // helper. Since the list will be rendered manually, we just record offset.
            scrollableList.setScrollAmount(scrollOffset);
        }

        public double getScrollAmount() {
            return scrollableList.currentScrollAmount();
        }
    }
    *///?}

    // === Scrollable Widget List ===
    private static class ScrollableWidgetList extends ContainerObjectSelectionList<ScrollableWidgetList.WidgetEntry> {
        public ScrollableWidgetList(Minecraft minecraft, int width, int height, int top, List<AbstractWidget> widgets) {
            //? if >=1.20.3 {
            super(minecraft, width, height, top, 25);
            //?} else {
            /*// 1.20.1 / 1.20.2: 6-arg constructor including y1 (top + height).
            super(minecraft, width, height, top, top + height, 25);
            *///?}
            this.centerListVertically = false;
            //? if <1.20.2 {
            /*// AbstractSelectionList draws fading dark strips above y0 and below y1
            // by default. Above y0 = tabBottom would obscure the TabNavigationBar's
            // header bar; disable so the header and footer render unobscured.
            this.setRenderTopAndBottom(false);
            *///?}

            for (AbstractWidget widget : widgets) {
                //? if >=1.21.6
                this.addEntry(new WidgetEntry(widget, this));
                //? if <1.21.6
                /*this.addEntry(new WidgetEntry(widget));*/
            }
        }

        //? if <1.21.6 {
        /*private double trackedScroll = 0;

        @Override
        public void setScrollAmount(double scrollAmount) {
            super.setScrollAmount(scrollAmount);
            this.trackedScroll = scrollAmount;
        }*/
        //?}

        public double currentScrollAmount() {
            //? if >=1.21.6
            return this.scrollAmount();
            //? if <1.21.6
            /*return this.trackedScroll;*/
        }

        @Override
        public int getRowWidth() {
            return 220;
        }

        //? if >=1.21.2 {
        @Override
        protected int scrollBarX() {
            return this.getX() + this.getWidth() / 2 + 124;
        }
        //?} else if >=1.20.3 {
        /*@Override
        protected int getScrollbarPosition() {
            return this.getX() + this.getWidth() / 2 + 124;
        }*/
        //?} else {
        /*@Override
        protected int getScrollbarPosition() {
            // 1.20.1 / 1.20.2: AbstractSelectionList uses protected x0/width fields directly,
            // not getX()/getWidth() accessors (those came in 1.20.3 with the AbstractWidget
            // layout API alignment).
            return this.x0 + this.width / 2 + 124;
        }
        *///?}
        

        public static class WidgetEntry extends ContainerObjectSelectionList.Entry<WidgetEntry> {
            private final AbstractWidget widget;

            //? if >=1.21.6 {
            public WidgetEntry(AbstractWidget widget, ScrollableWidgetList parentList) {
                this.widget = widget;
            }
            //?} else {
            /*WidgetEntry(AbstractWidget widget) {
                this.widget = widget;
            }*/
            //?}

            //? if >=26.4 {
            /*@Override
            public void extractContent(GuiGraphicsExtractor graphics, boolean hovered) {
                // Center the widget horizontally on the screen
                int screenWidth = Minecraft.getInstance().getWindow().getGuiScaledWidth();
                int centerX = (screenWidth - widget.getWidth()) / 2;
                widget.setX(centerX);
                widget.setY(this.getContentY());
                widget.extractRenderState(graphics);
            }*/
            //?} elif >=26.1 {
            /*@Override
            public void extractContent(GuiGraphicsExtractor graphics, int mouseX, int mouseY, boolean hovered, float partialTick) {
                // Center the widget horizontally on the screen
                int screenWidth = Minecraft.getInstance().getWindow().getGuiScaledWidth();
                int centerX = (screenWidth - widget.getWidth()) / 2;
                widget.setX(centerX);
                widget.setY(this.getContentY());
                widget.extractRenderState(graphics, mouseX, mouseY, partialTick);
            }*/
            //?} elif >=1.21.9 {
            /*@Override
            public void renderContent(GuiGraphics graphics, int mouseX, int mouseY, boolean hovered, float partialTick) {
                // Center the widget horizontally on the screen
                int screenWidth = Minecraft.getInstance().getWindow().getGuiScaledWidth();
                int centerX = (screenWidth - widget.getWidth()) / 2;
                widget.setX(centerX);
                widget.setY(this.getContentY());
                widget.render(graphics, mouseX, mouseY, partialTick);
            }*/
            //?} else {
            @Override
            public void render(GuiGraphics graphics, int index, int top, int left, int width, int height, int mouseX, int mouseY, boolean hovered, float partialTick) {
                widget.setX(left + (width - widget.getWidth()) / 2);
                widget.setY(top);
                widget.render(graphics, mouseX, mouseY, partialTick);
            }
            //?}

            @Override
            public List<? extends NarratableEntry> narratables() {
                return List.of(widget);
            }

            @Override
            public List<? extends GuiEventListener> children() {
                return List.of(widget);
            }

            //? if >=1.21.9 {
            /*@Override
            public boolean mouseClicked(net.minecraft.client.input.MouseButtonEvent event, boolean doubleClick) {
                return widget.mouseClicked(event, doubleClick);
            }
            
            @Override
            public boolean keyPressed(net.minecraft.client.input.KeyEvent event) {
                return widget.keyPressed(event);
            }
            
            @Override
            public boolean charTyped(net.minecraft.client.input.CharacterEvent event) {
                return widget.charTyped(event);
            }*/
            //?} else {
            @Override
            public boolean mouseClicked(double mouseX, double mouseY, int button) {
                return widget.mouseClicked(mouseX, mouseY, button);
            }
            
            @Override
            public boolean keyPressed(int keyCode, int scanCode, int modifiers) {
                return widget.keyPressed(keyCode, scanCode, modifiers);
            }
            
            @Override
            public boolean charTyped(char chr, int modifiers) {
                return widget.charTyped(chr, modifiers);
            }
            //?}
        }
    }
    
    /**
     * Display helper for WhitelistMode enum.
     */

    /**
     * Display helper for SigningMode enum.
     * Controls whether chat messages are cryptographically signed.
     */
}