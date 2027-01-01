package aurick.opsec.mod.config;

import net.minecraft.client.Minecraft;
import net.minecraft.client.gui.screens.Screen;

/**
 * Recognises the screens this mod owns.
 *
 * <p>The pre-1.20.5 tab header fill is suppressed on OpSec screens, so that mixin
 * needs to know "an OpSec screen is open" without depending on one concrete class.</p>
 */
public final class OpsecScreens {

    /** Marker implemented by the screens this mod writes itself. */
    public interface Marker {
    }

    private OpsecScreens() {
    }

    public static boolean isOpsecScreen(Screen screen) {
        return screen instanceof Marker;
    }

    /** Opens a screen, through the 26.2+ API that also re-adds it to the screen stack. */
    public static void show(Screen screen) {
        //? if >=26.2 {
        /*Minecraft.getInstance().setScreenAndShow(screen);*/
        //?} else {
        Minecraft.getInstance().setScreen(screen);
        //?}
    }
}
