package aurick.opsec.mod.mixin.client;

//? if >=1.20.5 {
import aurick.opsec.mod.detection.PacketContext;
import aurick.opsec.mod.protection.ClientSpoofer;
import com.llamalad7.mixinextras.injector.wrapoperation.Operation;
import com.llamalad7.mixinextras.injector.wrapoperation.WrapOperation;
import net.fabricmc.fabric.impl.networking.PayloadTypeRegistryImpl;
import net.minecraft.network.protocol.PacketFlow;
//? if >=1.21.11 {
/*import net.minecraft.resources.Identifier;*/
//?} else {
import net.minecraft.resources.ResourceLocation;
//?}
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.injection.At;

import java.util.Map;

/**
 * Inbound half of the channel-fingerprint defense (decode stage); see also
 * {@link AbstractChanneledNetworkAddonMixin} (dispatch stage) and the outbound
 * {@link ClientConnectionMixin}.
 *
 * <p>Fabric resolves the codec for an inbound custom payload via this registry; when the lookup
 * returns null it falls back to vanilla's DiscardedPayload (silently ignored). Returning null for
 * non-whitelisted channels while spoofing makes us decode like vanilla instead of running Fabric's
 * strict codec (which throws a DecoderException on a malformed probe, e.g. empty
 * {@code fabric:registry/sync}, betraying that Fabric is present).
 *
 * <p>Anchored on the {@code java/util/Map.get} lookup inside the {@code get} family, not on any
 * single {@code get} overload: fabric-networking-api 6.4.3+ (MC 26.3, Fabric API 0.168+) moved the
 * decode path to {@code get(Identifier, boolean)}, which does not delegate to the 1-param
 * {@code get(Identifier)} — an overload-level injection is silently bypassed there. The map lookup
 * is byte-identical across every networking-api version and is the terminal step of every overload
 * shape, and the lookup key is the channel id in all of them ({@code get(Identifier)},
 * {@code get(Type)} passes {@code type.id()}, {@code get(Identifier, boolean)}). {@code "get*"}
 * matches every {@code get} overload present in the loaded Fabric version (zero or more targets);
 * the static {@code get(ProtocolInfo)} factory is excluded automatically because the handler is
 * not static. {@code require = 1} fails hard when not a single {@code Map.get} call was wrapped,
 * so a future reshape of the lookup still breaks loudly instead of silently disabling the gate.
 *
 * <p>Gated {@code >=1.20.5}: the typed payload system doesn't exist on earlier MC, where unknown
 * channels are already ignored.
 */
@Mixin(PayloadTypeRegistryImpl.class)
public class PayloadTypeRegistryImplMixin {

    // remap = false: nothing here is an MC reference — the target class is Fabric's and
    // the anchor is java/util/Map. With remapping on, the annotation processor resolves
    // the name-only "get*" selector to ONE overload and writes that full descriptor into
    // the refmap, which silently narrows the runtime match back to a single get and trips
    // the require = 1 check.
    @WrapOperation(
        method = "get*",
        remap = false,
        require = 1,
        at = @At(value = "INVOKE",
            target = "Ljava/util/Map;get(Ljava/lang/Object;)Ljava/lang/Object;")
    )
    private Object opsec$gateInboundChannel(Map<Object, Object> packetTypes, Object key, Operation<Object> original) {
        Object result = original.call(packetTypes, key);

        // Act ONLY while decoding an inbound payload. The same lookups run when mods register
        // receivers (assertPayloadType / get(Type)) — including the play-phase receivers
        // registered during the config->play transition, which runs inside finish_configuration's
        // handle(). isProcessingPacket() is also true there (PacketProcessorMixin wraps handle),
        // so gating on it would null a legitimately-registered channel and crash registration
        // ("Cannot register handler as no payload type has been registered"). isDecodingPayload()
        // is set only inside StreamCodec.decode, which is the only place we want to gate.
        if (!PacketContext.isDecodingPayload()) return result;

        // Inbound (client-decoded) registries only; never touch outbound (C2S) encoding or the
        // integrated server's serverbound decode.
        PayloadTypeRegistryImpl<?> self = (PayloadTypeRegistryImpl<?>) (Object) this;
        //? if >=26.1 {
        /*if (self.getFlow() != PacketFlow.CLIENTBOUND) return result;*/
        //?} else {
        if (self.getSide() != PacketFlow.CLIENTBOUND) return result;
        //?}

        // Returning null falls back to vanilla's DiscardedPayload (silent ignore).
        //? if >=1.21.11 {
        /*if (key instanceof Identifier id && ClientSpoofer.shouldDropInboundChannel(id)) {
            return null;
        }*/
        //?} else {
        if (key instanceof ResourceLocation id && ClientSpoofer.shouldDropInboundChannel(id)) {
            return null;
        }
        //?}
        return result;
    }
}
//?} else {
/*public class PayloadTypeRegistryImplMixin {}
*///?}
