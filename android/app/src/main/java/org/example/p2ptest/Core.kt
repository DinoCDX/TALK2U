package org.example.p2ptest

import android.content.Context
import uniffi.p2p_core.FfiBody
import uniffi.p2p_core.FfiFlushReport
import uniffi.p2p_core.FfiIdentity
import uniffi.p2p_core.FfiMessenger
import uniffi.p2p_core.FfiSendOptions
import java.security.SecureRandom

/**
 * Thin wrapper over the Rust core, for testing only.
 *
 * SECURITY: the vault master key and identity secret are kept in plain SharedPreferences.
 * That's fine for a test build and unacceptable for real use. Real builds must keep them in
 * the Android Keystore.
 */
class Core(context: Context) {
    private val prefs = context.getSharedPreferences("p2p-test", Context.MODE_PRIVATE)
    private val dbPath = context.filesDir.resolve("p2p.db").absolutePath

    private val identity: ByteArray = loadHex("identity")
        ?: FfiIdentity.generate().secretKey().also { saveHex("identity", it) }
    private val master: ByteArray = loadHex("master")
        ?: ByteArray(32).also { SecureRandom().nextBytes(it); saveHex("master", it) }

    private val messenger: FfiMessenger = FfiMessenger.open(
        dbPath,
        master,
        identity,
        contactEntries().map { it.first },
    )

    val publicKey: ByteArray = messenger.myPublicKey()
    private var listenAddress: String? = null

    /** Contacts as (public key, address) pairs. */
    fun contacts(): List<Pair<ByteArray, String>> = contactEntries()

    fun addContact(key: ByteArray, address: String) {
        messenger.addContact(key)
        messenger.setAddress(key, address)
        val entries = contactEntries().filterNot { it.first.contentEquals(key) } + (key to address)
        prefs.edit().putString("contacts", entries.joinToString("\n") { "${it.first.hex()}@${it.second}" }).apply()
    }

    fun startListener(bind: String): String {
        listenAddress = messenger.startListener(bind)
        return listenAddress!!
    }

    /** Shares this device's bundles so contacts can message it. Run after adding contacts. */
    fun publishBundles() {
        for ((key, address) in contactEntries()) messenger.publishBundle(key, address)
    }

    fun sendText(to: ByteArray, text: String, disappearOnLock: Boolean) {
        val address = contactEntries().firstOrNull { it.first.contentEquals(to) }?.second
            ?: throw IllegalArgumentException("unknown contact")
        messenger.sendText(to, address, text, null, FfiSendOptions(0uL, false, disappearOnLock))
    }

    fun flush(): FfiFlushReport = messenger.flush()

    /** Call when the screen locks. Returns how many messages disappeared. */
    fun onScreenLock(): ULong = messenger.onScreenLock()

    /** Recent received messages, newest first, rendered for display. */
    fun recentMessages(): List<String> = messenger.recentMessageIds(20u).map { id ->
        when (val body = messenger.fetchBody(id)) {
            is FfiBody.Text -> body.text
            is FfiBody.Emoji -> body.text
            is FfiBody.Media -> "[${body.mime}, ${body.data.size} bytes]"
            null -> "(gone)"
        }
    }

    fun close() {
        messenger.stopListener()
    }

    private fun contactEntries(): List<Pair<ByteArray, String>> =
        (prefs.getString("contacts", "") ?: "")
            .lines()
            .filter { it.contains("@") }
            .map { line ->
                val (hex, address) = line.split("@", limit = 2)
                hex.unhex() to address
            }

    private fun loadHex(name: String): ByteArray? = prefs.getString(name, null)?.unhex()

    private fun saveHex(name: String, value: ByteArray) {
        prefs.edit().putString(name, value.hex()).apply()
    }
}
