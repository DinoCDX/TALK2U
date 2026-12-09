package org.example.p2ptest

import android.content.Context
import uniffi.p2p_core.FfiBody
import uniffi.p2p_core.FfiFlushReport
import uniffi.p2p_core.FfiIdentity
import uniffi.p2p_core.FfiMessenger
import uniffi.p2p_core.FfiSendOptions
import uniffi.p2p_core.QrModules
import uniffi.p2p_core.inviteQrModules
import java.security.SecureRandom

/**
 * Thin wrapper over the Rust core, for testing only.
 *
 * SECURITY: the vault master key and identity secret live in plain SharedPreferences. That's fine
 * for a test build and not acceptable for real use. Real builds must keep them in the Android Keystore.
 *
 * The core keeps contacts, their addresses, sessions, and messages in its encrypted vault. It doesn't
 * persist relay settings, so this wrapper saves them and re-applies them on every start.
 */
class Core(context: Context) {
    private val prefs = context.getSharedPreferences("p2p-test", Context.MODE_PRIVATE)
    private val dbPath = context.filesDir.resolve("p2p.db").absolutePath

    private val identity: ByteArray = loadHex("identity")
        ?: FfiIdentity.generate().secretKey().also { saveHex("identity", it) }
    private val master: ByteArray = loadHex("master")
        ?: ByteArray(32).also { SecureRandom().nextBytes(it); saveHex("master", it) }

    private val messenger: FfiMessenger = FfiMessenger.open(dbPath, master, identity, emptyList())

    val publicKey: ByteArray = messenger.myPublicKey()

    init {
        // The core doesn't persist the relay, so apply the saved one on every start.
        val relayKey = loadHex("relayKey")
        val relayAddr = prefs.getString("relayAddr", null)
        if (relayKey != null && relayAddr != null) {
            messenger.setRelay(relayKey, relayAddr)
        }
    }

    /** Public keys of every saved contact. Addresses stay in the core. */
    fun contacts(): List<ByteArray> = messenger.contactKeys()

    /** Starts accepting connections. Returns the bound address. */
    fun listenOn(bind: String): String = messenger.startListener(bind)

    /** Creates an invite to show as a QR code. `address` must be reachable from the scanning device. */
    fun createInvite(address: String): String =
        messenger.createInvite(address, loadHex("relayKey"), prefs.getString("relayAddr", null))

    /** Accepts a pasted or scanned invite. Both sides then message automatically once bundles arrive. */
    fun acceptInvite(invite: String, myAddress: String): ByteArray =
        messenger.acceptInvite(invite, myAddress)

    /** Adds a contact by hand, for example on a LAN, without an invite. */
    fun addContactByHand(key: ByteArray, address: String) {
        messenger.addContact(key)
        messenger.setAddress(key, address)
    }

    fun setRelay(keyHex: String, address: String) {
        val key = keyHex.unhex()
        require(key.size == 32) { "a relay key is 32 bytes (64 hex digits)" }
        saveHex("relayKey", key)
        prefs.edit().putString("relayAddr", address).apply()
        messenger.setRelay(key, address)
    }

    fun flush(): FfiFlushReport = messenger.flush()

    /** Fetches and stores anything waiting at the relay. Returns how many arrived. */
    fun pollRelay(): ULong = messenger.pollRelay()

    /** Shares this device's key bundles with every contact. Needed before messages can be sent. */
    fun publishBundles(): Int {
        val keys = contacts()
        keys.forEach { messenger.publishBundleToContact(it) }
        return keys.size
    }

    fun sendText(to: ByteArray, text: String, disappearOnLock: Boolean): ByteArray =
        messenger.sendTextToContact(to, text, FfiSendOptions(0uL, false, disappearOnLock))

    /** Call when the screen locks. Returns how many messages disappeared. */
    fun onScreenLock(): ULong = messenger.onScreenLock()

    /** Recently received messages, newest first, rendered for display. */
    fun recentMessages(): List<String> =
        messenger.recentMessageIds(20u).map { id -> render(messenger.fetchBody(id)) }

    fun qrModules(text: String): QrModules = inviteQrModules(text)

    fun close() {
        messenger.stopListener()
    }

    private fun render(body: FfiBody?): String = when (body) {
        is FfiBody.Text -> body.text
        is FfiBody.Emoji -> body.text
        is FfiBody.Media -> "[${body.mime}, ${body.data.size} bytes]"
        null -> "(gone)"
    }

    private fun loadHex(name: String): ByteArray? = prefs.getString(name, null)?.unhex()

    private fun saveHex(name: String, value: ByteArray) {
        prefs.edit().putString(name, value.hex()).apply()
    }
}
