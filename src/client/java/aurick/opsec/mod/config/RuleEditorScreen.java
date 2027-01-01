package aurick.opsec.mod.config;

import net.minecraft.client.gui.screens.Screen;

/**
 * The per-rule editor: the same tabbed surface as the config screen, opened on a
 * scratch copy of one rule. Done validates and writes it back; Cancel discards it.
 */
public class RuleEditorScreen extends OpsecConfigScreen {

    public RuleEditorScreen(Screen parent, ServerRule editingRule, ServerRule scratchRule, boolean isNew) {
        super(parent, 0, 0, editingRule, scratchRule, isNew);
    }
}
