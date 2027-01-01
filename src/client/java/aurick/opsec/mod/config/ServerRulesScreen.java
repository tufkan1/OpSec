package aurick.opsec.mod.config;

import aurick.opsec.mod.lang.OpsecLang;
import aurick.opsec.mod.lang.OpsecStrings;
import net.minecraft.client.Minecraft;
import net.minecraft.client.gui.components.Button;
import net.minecraft.client.gui.components.Tooltip;
import net.minecraft.client.gui.components.StringWidget;
import net.minecraft.client.gui.screens.Screen;
import net.minecraft.network.chat.CommonComponents;
import net.minecraft.network.chat.Component;

import java.util.ArrayList;
import java.util.List;

/**
 * The server-rule list: pick a rule, edit it, add, delete or reorder.
 *
 * <p>List order is the match priority — the first rule whose matcher accepts the address
 * the player typed wins — so the move buttons are the priority control and the list is
 * drawn top-down in evaluation order.</p>
 *
 * <p>Clicking a row selects it; the button row acts on the selection. The connection line
 * at the bottom is read-only: it says which server the currently effective rule applies to
 * without making this screen an editing surface for the connection itself.</p>
 */
public class ServerRulesScreen extends Screen implements OpsecScreens.Marker {

    private final Screen parent;
    private final OpsecConfig config;


    public ServerRulesScreen(Screen parent) {
        super(Component.literal(OpsecLang.tr(OpsecStrings.RULES_SCREEN_TITLE)));
        this.parent = parent;
        this.config = OpsecConfig.getInstance();
    }

    @Override
    protected void init() {
        List<ServerRule> rules = config.getServerRules();
        int centerX = this.width / 2;
        int listWidth = Math.max(200, Math.min(300, this.width - 40));
        int listX = centerX - listWidth / 2;

        addCenteredStringWidget(this.title, centerX, 14);

        // Add sits on the title row; every row carries its own move/delete controls,
        // so there is no selection state at all — clicking a rule opens it, the row
        // buttons act on their own row.
        this.addRenderableWidget(Button.builder(Component.literal("+"), button -> {
            ServerRule scratch = new ServerRule(ServerRule.MatchType.EXACT, "");
            scratch.copySettingsFrom(config.getGlobalSettings());
            OpsecScreens.show(new RuleEditorScreen(this, null, scratch, true));
        }).bounds(listX, 10, 20, 20).tooltip(Tooltip.create(OpsecLang.component(OpsecStrings.RULES_ADD))).build());

        int y = 34;
        int rowHeight = 22;
        int sideWidth = 20;
        int rowButtonWidth = listWidth - 3 * sideWidth - 12;
        for (ServerRule rule : rules) {
            int index = config.getServerRules().indexOf(rule);
            if (rule.isAnyRule()) {
                // The fallback rule is always last: it never moves and can never be
                // deleted, so its row is just the button.
                this.addRenderableWidget(Button.builder(ruleLabel(rule, rule == config.getActiveRule()), button ->
                        OpsecScreens.show(editorFor(rule)))
                        .bounds(listX, y, listWidth, 20).build());
            } else {
                this.addRenderableWidget(Button.builder(ruleLabel(rule, rule == config.getActiveRule()), button ->
                        OpsecScreens.show(editorFor(rule)))
                        .bounds(listX, y, rowButtonWidth, 20).build());
                this.addRenderableWidget(Button.builder(Component.literal("▲"), button -> {
                    config.moveServerRule(index, -1);
                    this.rebuildWidgets();
                }).bounds(listX + rowButtonWidth + 4, y, sideWidth, 20).build());
                this.addRenderableWidget(Button.builder(Component.literal("▼"), button -> {
                    config.moveServerRule(index, 1);
                    this.rebuildWidgets();
                }).bounds(listX + rowButtonWidth + 8 + sideWidth, y, sideWidth, 20).build());
                this.addRenderableWidget(Button.builder(Component.literal("✕"), button -> {
                    config.removeServerRule(rule);
                    this.rebuildWidgets();
                }).bounds(listX + rowButtonWidth + 12 + 2 * sideWidth, y, sideWidth, 20)
                        .tooltip(Tooltip.create(OpsecLang.component(OpsecStrings.RULES_DELETE))).build());
            }
            y += rowHeight;
        }

        this.addRenderableWidget(Button.builder(CommonComponents.GUI_DONE, button -> this.onClose())
                .bounds(centerX - 100, this.height - 28, 200, 20)
                .build());
    }

    private RuleEditorScreen editorFor(ServerRule rule) {
        ServerRule scratch = new ServerRule(rule.getMatchType(), rule.getPattern());
        scratch.setName(rule.getName());
        scratch.setEnabled(rule.isEnabled());
        scratch.copySettingsFrom(rule.getSettings());
        return new RuleEditorScreen(this, rule, scratch, false);
    }

    private Component ruleLabel(ServerRule rule, boolean active) {
        String text = ruleLabelText(rule);
        if (!rule.isEnabled() && !rule.isAnyRule()) {
            text = OpsecLang.tr(OpsecStrings.RULES_DISABLED_PREFIX) + text;
        }
        // Italic marks the rule currently in effect for the connected server.
        return Component.literal(("§f") + (active ? "§o" : "") + text);
    }

    private static String ruleLabelText(ServerRule rule) {
        if (rule.isAnyRule()) {
            return OpsecLang.tr(OpsecStrings.RULES_ANY_LABEL);
        }
        String tail = rule.getName();
        if (tail.isEmpty()) {
            tail = rule.getPattern();
        }
        if (tail.length() > 24) {
            tail = tail.substring(0, 23) + "…";
        }
        return rule.getMatchType().name() + "  " + tail;
    }

    private void addCenteredStringWidget(Component text, int centerX, int y) {
        int textWidth = this.font.width(text);
        this.addRenderableWidget(new StringWidget(centerX - textWidth / 2, y, textWidth, 10, text, this.font));
    }

    //? if <1.20.2 {
    /*@Override
    public void render(net.minecraft.client.gui.GuiGraphics graphics, int mouseX, int mouseY, float partialTick) {
        // 1.20.1 Screen.render does not auto-call renderBackground.
        this.renderBackground(graphics);
        super.render(graphics, mouseX, mouseY, partialTick);
    }
    *///?}

    @Override
    public void onClose() {
        config.save();
        //? if >=26.2 {
        /*this.minecraft.setScreenAndShow(parent);*/
        //?} else {
        this.minecraft.setScreen(parent);
        //?}
    }

    /** The Minecraft client, for callers that need it. */
    static Minecraft client() {
        return Minecraft.getInstance();
    }
}
